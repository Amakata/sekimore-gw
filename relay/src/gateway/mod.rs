//! `sekimore-relay gateway`: the gateway's own process, apart from `serve` (0.3.0 plan, "α5").
//!
//! In this step it holds the two log followers that were tasks of the Python orchestrator
//! (`src/firewall_monitor.py`, `src/proxy_monitor.py`); the core — DNS, the firewall, Squid's
//! management, start-up and reload — joins it in the next step and the orchestrator goes. It is a
//! process of its own, never part of `serve`: the relay and the Web UI can fail without taking the
//! gateway's own work with them (S8), and the other way round.
//!
//! `entrypoint.sh` starts it in the background, beside the orchestrator, through
//! `scripts/start-gateway.sh`, which starts it again if it exits. The followers read what
//! the orchestrator read: `database_path` and `proxy.enabled` from `config.yml`, once, at the
//! start (a reload never changed them), with the same reading (`crate::settings`). The proxy
//! follower runs only when the proxy is enabled, as before.
//!
//! Also here, for the operator: `maint` (`src/maint.py`: the reload window and the log database)
//! and `ready` (does the Web UI answer; what `sgw` waits on after a recreate).
//!
//! The core's parts are here too (0.3.0 plan, "α6"; Issue #511):
//! the firewall (`firewall`, owned by one thread: `firewall_owner`), the static addresses
//! (`static_ips`) and the host-side rules (`host_enforcement`), driving the same binaries as the
//! Python ones through `runner`.
//!
//! The DNS server is here too (`dns`, with its codec `dns_wire`, its cache `dns_cache` and the
//! address filter `resolved_ips`; Issue #523): it decides through `Rules`,
//! admits through the firewall's owner, and writes the same rows as the Python server.
//!
//! Squid's management is here too (`squid`; Issue #531): `squid.conf` from the template, Squid
//! driven through `runner`, the upstream proxy's credential read over the relay's control socket
//! (never from the store itself: its key stays in `serve`), and the two watches.
//!
//! The core (`core`; Issue #547) drives them: start-up in the orchestrator's order, the seeding,
//! the config watcher with the reload window, the reload, the watchers and the cleanup. It runs
//! with `gateway --core`, which is how the image starts it (`scripts/start-gateway.sh`). Without
//! `--core` this process holds the log followers alone: the shape it had beside the Python core,
//! which nothing starts since that core was removed (0.3.0-alpha.8).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod approvals;
pub mod config_versions;
pub mod core;
pub mod dns;
pub mod dns_cache;
pub mod dns_wire;
pub mod firewall;
pub mod firewall_log;
pub mod firewall_owner;
pub mod host_enforcement;
pub mod logdb;
pub mod maint;
pub mod proxy_log;
pub mod pyfmt;
pub mod pytext;
pub mod ready;
pub mod reload_window;
pub mod resolved_ips;
pub mod runner;
pub mod squid;
pub mod static_ips;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// `time.time()`.
pub fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Runs the gateway's process until it is told to stop (SIGTERM / SIGINT). With `core`, the core
/// runs in it too ([`core`]) and its exit code is the process's.
pub async fn run(config: &Path, core: bool) -> anyhow::Result<i32> {
    let settings = crate::settings::load(config)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", config.display()))?;
    let db = PathBuf::from(&settings.database_path);
    let stop = Arc::new(AtomicBool::new(false));

    let mut threads = Vec::new();
    threads.push(spawn("firewall-log", {
        let (db, stop) = (db.clone(), stop.clone());
        move || {
            let mut conn = match logdb::open(&db).and_then(|c| {
                logdb::init_firewall(&c)?;
                Ok(c)
            }) {
                Ok(c) => c,
                Err(e) => {
                    // Python: init_db raised and the monitor's task ended with it
                    log::error!("Firewall monitor: cannot open {}: {e}", db.display());
                    return;
                }
            };
            log::info!(
                "Firewall monitor database initialized db_path={}",
                db.display()
            );
            firewall_log::follow(&mut conn, &firewall_log::ulog_path(), &|| {
                stop.load(Ordering::SeqCst)
            });
        }
    })?);
    if settings.proxy.enabled {
        threads.push(spawn("proxy-log", {
            let (db, stop) = (db.clone(), stop.clone());
            move || {
                let mut conn = match logdb::open(&db).and_then(|mut c| {
                    if let Some(n) = logdb::init_proxy(&mut c)? {
                        log::info!("Migrated proxy_blocks to proxy_logs count={n}");
                    }
                    Ok(c)
                }) {
                    Ok(c) => c,
                    Err(e) => {
                        log::error!("Proxy monitor: cannot open {}: {e}", db.display());
                        return;
                    }
                };
                log::info!(
                    "Proxy monitor database initialized db_path={}",
                    db.display()
                );
                proxy_log::follow(&mut conn, Path::new(proxy_log::ACCESS_LOG), &|| {
                    stop.load(Ordering::SeqCst)
                });
            }
        })?);
    }
    log::info!(
        "gateway {} running: firewall log{}{}",
        env!("CARGO_PKG_VERSION"),
        if settings.proxy.enabled {
            ", proxy log"
        } else {
            ""
        },
        if core { ", the core" } else { "" }
    );

    let code = if core {
        run_core(config).await
    } else {
        wait_for_signal().await;
        0
    };
    stop.store(true, Ordering::SeqCst);
    // The followers block in reads; they are not waited for. The process ends here, and the
    // database is left as every committed row left it.
    drop(threads);
    Ok(code)
}

/// The core with its real parts, until SIGTERM / SIGINT: its exit code.
async fn run_core(config: &Path) -> i32 {
    use self::core::{Core, LiveParts, Surroundings, Timing};
    let journal = squid::Journal::default();
    let path = config.to_path_buf();
    // `__init__` waits on child processes (`docker inspect`, `ip`) and sleeps
    let built = tokio::task::spawn_blocking(move || {
        Core::build(
            path,
            Surroundings::live(),
            Box::new(runner::ProcessRunner::default()),
            Box::new(LiveParts {
                journal: journal.clone(),
                owner: None,
            }),
            Timing::default(),
            journal,
        )
    })
    .await;
    match built {
        Ok(Ok(core)) => Arc::new(core).run(wait_for_signal()).await,
        Ok(Err(e)) => {
            log::error!("Fatal error: {e}");
            1
        }
        Err(e) => {
            log::error!("Fatal error: {e}");
            1
        }
    }
}

fn spawn(
    name: &str,
    f: impl FnOnce() + Send + 'static,
) -> anyhow::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .map_err(|e| anyhow::anyhow!("cannot start the {name} thread: {e}"))
}

async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}
