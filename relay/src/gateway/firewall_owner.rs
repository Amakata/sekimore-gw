//! One owner for the gateway's own tables (0.3.0 plan, "守る性質" S3; closed Issue #54).
//!
//! In Python the config watcher's thread and the DNS loop both reached `FirewallManager`, and
//! `_rules_lock` (an `RLock` around every method) kept them from crossing: `setup_domain` takes
//! the NFLOG rule out, changes the ACCEPTs and puts it back, and two of those brackets crossing
//! leave it ahead of the ACCEPTs or drop it. The core will run on a multi-threaded tokio runtime,
//! with DNS answering concurrently, so "one place at a time" cannot rest on there being one loop.
//!
//! Here it is a property of the types. [`Firewall`] and [`StaticIps`] issue commands only from
//! `&mut self` methods and are not `Clone`; [`spawn`] moves them into one thread and hands back a
//! [`FirewallHandle`], the only thing that can be shared. Every call through it is a job sent to
//! that thread and run to its end before the next one starts, so two callers' commands never
//! interleave, and nothing outside the thread can issue a command. A job is a whole call —
//! `setup_domain` with its bracket, or a reload's withdrawal (`tracked_domains` and every
//! `remove_domain` it decides on) — never half of one.
//!
//! The caller awaits the job's answer, and the answer is sent after the last command has
//! returned: DNS awaits `setup_domain` before it sends its answer, so the client never connects
//! before the address is admitted (`dns_server.py` calls it before replying, too).
//!
//! The static sets are in the same owner: the firewall's rules reference them, and a reload
//! flushes and refills them while DNS may be admitting names.
//!
//! The host-side rules are not: they are in the host's tables, not ours, and one watcher task
//! owns them (`HostEnforcement` takes `&mut self` the same way).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use tokio::sync::{mpsc, oneshot};

use super::firewall::{Firewall, Removal};
use super::static_ips::{RangeError, StaticIps, ALLOW_SET, BLOCK_SET};

/// The gateway's own tables: everything that issues `iptables-legacy` / `ipset` commands.
pub struct Netfilter {
    pub firewall: Firewall,
    pub static_ips: StaticIps,
}

type Job = Box<dyn FnOnce(&mut Netfilter) + Send>;

/// The owner thread has ended (it never does while a handle is alive, unless it was killed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerGone;

impl std::fmt::Display for OwnerGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the firewall's owner thread is gone")
    }
}

/// What a reload's withdrawal did with one admitted domain that is refused now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawal {
    pub domain: String,
    /// Why a query would not admit it now
    pub reason: String,
    pub removal: Removal,
}

/// The way to the owner thread. Cheap to clone; every clone reaches the same owner.
#[derive(Clone)]
pub struct FirewallHandle {
    jobs: mpsc::UnboundedSender<Job>,
    /// Set by [`FirewallHandle::cleanup`]'s job. Read and written only in the owner thread, so
    /// every job sent after the cleanup sees it: nothing is admitted once the rules are flushed
    closed: Arc<AtomicBool>,
}

/// Moves the tables into their owner thread. The thread ends when the last handle is dropped,
/// and gives the tables back through the join handle.
pub fn spawn(mut tables: Netfilter) -> std::io::Result<(FirewallHandle, JoinHandle<Netfilter>)> {
    // Unbounded: every caller waits for its own answer, so the queue never holds more jobs than
    // there are callers waiting.
    let (jobs, mut rx) = mpsc::unbounded_channel::<Job>();
    let thread = std::thread::Builder::new()
        .name("firewall".into())
        .spawn(move || {
            while let Some(job) = rx.blocking_recv() {
                job(&mut tables);
            }
            tables
        })?;
    Ok((
        FirewallHandle {
            jobs,
            closed: Arc::new(AtomicBool::new(false)),
        },
        thread,
    ))
}

impl FirewallHandle {
    /// Runs `f` in the owner thread, after every job sent before it, and waits for its answer.
    /// A caller that stops waiting (a cancelled task) does not stop the job: it runs to its end,
    /// so no bracket is left half done.
    async fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Netfilter) -> R + Send + 'static,
    ) -> Result<R, OwnerGone> {
        let (tx, rx) = oneshot::channel();
        self.jobs
            .send(Box::new(move |t: &mut Netfilter| {
                let _ = tx.send(f(t));
            }))
            .map_err(|_| OwnerGone)?;
        rx.await.map_err(|_| OwnerGone)
    }

    /// `initialize_firewall`.
    pub async fn initialize(&self) -> Result<bool, OwnerGone> {
        self.call(|t| t.firewall.initialize()).await
    }

    /// `StaticIPManager.setup_static_ips` (start-up and reload).
    pub async fn setup_static_ips(
        &self,
        allow_ips: Vec<String>,
        block_ips: Vec<String>,
    ) -> Result<Result<bool, RangeError>, OwnerGone> {
        self.call(move |t| t.static_ips.setup_static_ips(&allow_ips, &block_ips))
            .await
    }

    /// `setup_static_ip_rules(allow_static_ips, block_static_ips)`.
    pub async fn setup_static_ip_rules(&self) -> Result<bool, OwnerGone> {
        self.call(|t| t.firewall.setup_static_ip_rules(ALLOW_SET, BLOCK_SET))
            .await
    }

    /// `enable_block_logging`.
    pub async fn enable_block_logging(&self) -> Result<bool, OwnerGone> {
        self.call(|t| t.firewall.enable_block_logging()).await
    }

    /// `setup_domain`: what DNS calls for a name it admits, and awaits before it answers.
    ///
    /// After [`FirewallHandle::cleanup`] it admits nothing and answers false: a DNS query or a
    /// seeding lookup still out when the core shuts down must not put a rule back after the
    /// flush (Python's one loop could not run one then).
    pub async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone> {
        let closed = self.closed.clone();
        self.call(move |t| {
            if closed.load(Ordering::SeqCst) {
                log::error!("Firewall rule not added for {domain}: the gateway is shutting down");
                return false;
            }
            t.firewall.setup_domain(&domain, &ips)
        })
        .await
    }

    /// `remove_domain`.
    pub async fn remove_domain(&self, domain: String) -> Result<Removal, OwnerGone> {
        self.call(move |t| t.firewall.remove_domain(&domain)).await
    }

    /// `tracked_domains`.
    pub async fn tracked_domains(&self) -> Result<Vec<String>, OwnerGone> {
        self.call(|t| t.firewall.tracked_domains()).await
    }

    /// `admitted_addresses`.
    pub async fn admitted_addresses(&self, domain: String) -> Result<Vec<String>, OwnerGone> {
        self.call(move |t| t.firewall.admitted_addresses(&domain))
            .await
    }

    /// `_withdraw_refused_admissions`, as one job: every tracked domain that `refused` names a
    /// reason for — asked with the addresses its set was programmed with (#530) — is removed, in
    /// the order they were admitted. A removal that fails keeps the domain tracked, so the next
    /// reload tries it again. Nothing is admitted in between.
    ///
    /// `refused` runs in the owner thread: it must not wait on anything that may itself be
    /// waiting on the firewall.
    pub async fn withdraw(
        &self,
        refused: impl Fn(&str, &[String]) -> Option<String> + Send + 'static,
    ) -> Result<Vec<Withdrawal>, OwnerGone> {
        self.call(move |t| {
            let mut out = Vec::new();
            for domain in t.firewall.tracked_domains() {
                let addresses = t.firewall.admitted_addresses(&domain);
                if let Some(reason) = refused(&domain, &addresses) {
                    let removal = t.firewall.remove_domain(&domain);
                    out.push(Withdrawal {
                        domain,
                        reason,
                        removal,
                    });
                }
            }
            out
        })
        .await
    }

    /// The orchestrator's cleanup of the tables: the firewall's, then the static sets'.
    pub async fn cleanup(&self) -> Result<(), OwnerGone> {
        let closed = self.closed.clone();
        self.call(move |t| {
            closed.store(true, Ordering::SeqCst);
            t.firewall.cleanup();
            t.static_ips.cleanup();
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use crate::gateway::runner::testing::{failed, Recording};
    use crate::gateway::runner::Output;
    use std::time::Duration;

    /// Every command is recorded, with a pause that widens the window two crossing callers
    /// would need (Python's test does the same).
    fn slow_recording() -> Recording {
        Recording::new(|cmd| {
            std::thread::sleep(Duration::from_micros(300));
            if cmd.get(1).is_some_and(|a| a == "-D") && cmd.iter().any(|a| a == "NFLOG") {
                Ok(failed(
                    "iptables: Bad rule (does a matching rule exist in that chain?).",
                ))
            } else {
                Ok(Output::default())
            }
        })
    }

    fn tables(rec: &Recording) -> Netfilter {
        Netfilter {
            firewall: Firewall::new("eth0", "eth1", &[], &[], Box::new(rec.clone())),
            static_ips: StaticIps::new(Box::new(rec.clone())),
        }
    }

    /// The set a command is about, or "" for the NFLOG rule.
    fn subject(cmd: &[String]) -> String {
        if let Some(i) = cmd.iter().position(|a| a == "--match-set") {
            return cmd[i + 1].clone();
        }
        if cmd[0] == "ipset" {
            return cmd[2].clone();
        }
        String::new()
    }

    /// Checks that every call's commands are contiguous: a `setup_domain` from its first command
    /// to the NFLOG rule it puts back, a `remove_domain` from its first delete to the destroy of
    /// the set (one not followed by the create of `setup_domain`) — nothing about another set in
    /// between. Counts the `setup_domain`s.
    fn brackets_are_contiguous(calls: &[Vec<String>]) -> Result<usize, String> {
        let mut open: Option<String> = None;
        let mut count = 0;
        for (i, cmd) in calls.iter().enumerate() {
            let s = subject(cmd);
            let nflog_back = cmd[1] == "-A" && cmd.iter().any(|a| a == "NFLOG");
            match (&open, s.is_empty()) {
                (None, false) => open = Some(s.clone()),
                (Some(o), false) if *o != s => {
                    return Err(format!("{} inside the bracket of {o}", cmd.join(" ")))
                }
                (None, true) if nflog_back => return Err("an NFLOG rule outside a bracket".into()),
                _ => {}
            }
            let removal_done = cmd[0] == "ipset"
                && cmd[1] == "destroy"
                && !calls
                    .get(i + 1)
                    .is_some_and(|n| n[0] == "ipset" && n[1] == "create" && n[2] == s);
            if nflog_back {
                count += 1;
            }
            if nflog_back || removal_done {
                open = None;
            }
        }
        match open {
            Some(o) => Err(format!("the bracket of {o} never closed")),
            None => Ok(count),
        }
    }

    #[test]
    fn the_check_catches_crossing_brackets() {
        let rec = Recording::ok();
        let mut a = Firewall::new("eth0", "eth1", &[], &[], Box::new(rec.clone()));
        a.setup_domain("a.example.com", &["192.0.2.1".into()]);
        let mut calls = rec.calls();
        let b: Vec<Vec<String>> = calls
            .iter()
            .map(|c| {
                c.iter()
                    .map(|x| x.replace("allow_a_example_com", "allow_b_example_com"))
                    .collect()
            })
            .collect();
        assert_eq!(brackets_are_contiguous(&calls), Ok(1));
        calls.insert(3, b[0].clone());
        assert!(brackets_are_contiguous(&calls).is_err());
    }

    #[test]
    fn concurrent_callers_never_interleave() {
        let rec = slow_recording();
        let (fw, thread) = spawn(tables(&rec)).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut tasks = Vec::new();
            for i in 0..16 {
                let fw = fw.clone();
                tasks.push(tokio::spawn(async move {
                    let d = format!("d{i}.example.com");
                    assert!(fw
                        .setup_domain(d.clone(), vec![format!("192.0.2.{i}")])
                        .await
                        .unwrap());
                    if i % 3 == 0 {
                        assert_eq!(fw.remove_domain(d.clone()).await.unwrap(), Removal::Removed);
                        assert!(fw
                            .setup_domain(d, vec!["198.51.100.1".into()])
                            .await
                            .unwrap());
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
        });
        drop(fw);
        let tables = thread.join().unwrap();
        // 16 setups and 6 more after the removals
        assert_eq!(brackets_are_contiguous(&rec.calls()), Ok(22));
        assert_eq!(tables.firewall.tracked_domains().len(), 16);
    }

    #[test]
    fn setup_domain_answers_after_the_address_is_admitted() {
        let rec = slow_recording();
        let (fw, _thread) = spawn(tables(&rec)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert!(fw
                .setup_domain("example.com".into(), vec!["192.0.2.1".into()])
                .await
                .unwrap());
        });
        let lines = rec.lines();
        assert!(lines.contains(
            &"iptables-legacy -A FORWARD -i eth1 -o eth0 -m set --match-set allow_example_com dst -j ACCEPT".to_string()
        ));
        assert!(lines.contains(&"ipset add allow_example_com 192.0.2.1".to_string()));
    }

    #[test]
    fn a_withdrawal_removes_what_is_refused_and_keeps_a_failed_one() {
        // the first withdrawal's destroy of b's set fails
        let mut destroys = 0;
        let rec = Recording::new(move |cmd| {
            if cmd.get(1).is_some_and(|a| a == "-D") && cmd.iter().any(|a| a == "NFLOG") {
                return Ok(failed(
                    "iptables: Bad rule (does a matching rule exist in that chain?).",
                ));
            }
            if cmd[..2] == ["ipset", "destroy"] && cmd[2] == "allow_b_example_com" {
                destroys += 1;
                // the first is setup_domain's own, of a set not there yet
                match destroys {
                    1 => return Ok(failed("The set with the given name does not exist")),
                    2 => {
                        return Ok(failed(
                            "Set cannot be destroyed: it is in use by a kernel component",
                        ))
                    }
                    _ => {}
                }
            }
            Ok(Output::default())
        });
        let (fw, _thread) = spawn(tables(&rec)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for d in ["a.example.com", "b.example.com", "c.example.com"] {
                fw.setup_domain(d.into(), vec!["192.0.2.1".into()])
                    .await
                    .unwrap();
            }
            let refuse = |d: &str, _: &[String]| {
                (d != "a.example.com").then(|| "not in allowlist".to_string())
            };
            let w = fw.withdraw(refuse).await.unwrap();
            assert_eq!(
                w.iter()
                    .map(|w| (w.domain.as_str(), w.removal.succeeded()))
                    .collect::<Vec<_>>(),
                [("b.example.com", false), ("c.example.com", true)]
            );
            assert_eq!(
                fw.tracked_domains().await.unwrap(),
                ["a.example.com", "b.example.com"]
            );
            // the next reload tries again
            let w = fw.withdraw(refuse).await.unwrap();
            assert_eq!(w.len(), 1);
            assert_eq!(w[0].removal, Removal::Removed);
            assert_eq!(fw.tracked_domains().await.unwrap(), ["a.example.com"]);
        });
    }

    /// After the cleanup nothing is admitted: a DNS query still out when the core shuts down
    /// cannot put a rule back after the flush.
    #[test]
    fn nothing_is_admitted_after_the_cleanup() {
        let rec = Recording::ok();
        let (fw, _thread) = spawn(tables(&rec)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert!(fw
                .setup_domain("a.example.com".into(), vec!["192.0.2.1".into()])
                .await
                .unwrap());
            fw.cleanup().await.unwrap();
            rec.clear();
            let late = fw.clone();
            assert!(!late
                .setup_domain("b.example.com".into(), vec!["192.0.2.2".into()])
                .await
                .unwrap());
            assert!(rec.calls().is_empty(), "{:?}", rec.lines());
            assert!(fw.tracked_domains().await.unwrap().is_empty());
        });
    }

    #[test]
    fn a_gone_owner_is_reported() {
        let rec = Recording::ok();
        let (fw, thread) = spawn(tables(&rec)).unwrap();
        let fw2 = FirewallHandle {
            jobs: fw.jobs.clone(),
            closed: fw.closed.clone(),
        };
        drop(fw);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // a job that panics would end the thread; here the receiver is closed by hand
        let (tx, _) = mpsc::unbounded_channel::<Job>();
        let gone = FirewallHandle {
            jobs: tx,
            closed: Arc::default(),
        };
        rt.block_on(async {
            assert_eq!(gone.tracked_domains().await, Err(OwnerGone));
            assert_eq!(fw2.tracked_domains().await, Ok(vec![]));
        });
        drop(fw2);
        thread.join().unwrap();
    }
}
