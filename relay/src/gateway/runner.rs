//! Running the firewall's commands: `iptables-legacy`, `ipset`, and `nsenter` / `docker` for the
//! host-side rules (0.3.0 plan, "iptables / ipset: 子プロセスのまま").
//!
//! The firewall stays on child processes, as in Python, so that what it does is a sequence of
//! command lines that can be recorded and compared. [`Runner`] is where a command leaves the
//! process: [`ProcessRunner`] spawns the binary from `PATH`, as `subprocess.run` does; a test
//! puts a recording runner (or a fake binary first on `PATH`) in its place.

use std::ffi::OsString;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What a finished command left: `subprocess.CompletedProcess` with `text=True`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// The exit status; a command killed by a signal counts as -1 (never zero either)
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Why a command did not run to its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// The binary is not on `PATH` (`FileNotFoundError`)
    NotFound,
    /// It could not be started for another reason (another `OSError`)
    Spawn(String),
    /// It ran past its timeout and was killed (`subprocess.TimeoutExpired`)
    Timeout,
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::NotFound => write!(f, "command not found"),
            RunError::Spawn(e) => write!(f, "{e}"),
            RunError::Timeout => write!(f, "timed out"),
        }
    }
}

/// Runs one command line to its end.
pub trait Runner: Send {
    fn run(&mut self, argv: &[String], timeout: Option<Duration>) -> Result<Output, RunError>;

    /// Starts one command line and does not wait for it: `subprocess.Popen(cmd, stdout=PIPE,
    /// stderr=PIPE)`, as Squid is started in the foreground (`squid -N`).
    fn spawn(&mut self, argv: &[String]) -> Result<(), RunError>;
}

/// Spawns the binary, as `subprocess.run(cmd, capture_output=True, text=True)` does.
#[derive(Debug, Clone, Default)]
pub struct ProcessRunner {
    /// Variables set on every child on top of this process's environment (the harness points
    /// `PATH` at its fakes here, without changing this process's own)
    env: Vec<(OsString, OsString)>,
}

impl ProcessRunner {
    pub fn with_env(env: Vec<(OsString, OsString)>) -> ProcessRunner {
        ProcessRunner { env }
    }
}

impl Runner for ProcessRunner {
    fn run(&mut self, argv: &[String], timeout: Option<Duration>) -> Result<Output, RunError> {
        let Some((program, args)) = argv.split_first() else {
            return Err(RunError::Spawn("an empty command".into()));
        };
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => RunError::NotFound,
            _ => RunError::Spawn(e.to_string()),
        })?;
        // Both pipes are read on their own threads, so a child that fills one cannot stall
        let out = child.stdout.take().map(drain);
        let err = child.stderr.take().map(drain);
        let status = match timeout {
            None => child.wait().map_err(|e| RunError::Spawn(e.to_string()))?,
            Some(limit) => {
                let deadline = Instant::now() + limit;
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break status,
                        Ok(None) if Instant::now() >= deadline => {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(RunError::Timeout);
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                        Err(e) => return Err(RunError::Spawn(e.to_string())),
                    }
                }
            }
        };
        let collect = |h: Option<std::thread::JoinHandle<Vec<u8>>>| {
            h.and_then(|h| h.join().ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        };
        Ok(Output {
            status: status.code().unwrap_or(-1),
            stdout: collect(out),
            stderr: collect(err),
        })
    }

    fn spawn(&mut self, argv: &[String]) -> Result<(), RunError> {
        let child = self
            .command(argv)?
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => RunError::NotFound,
                _ => RunError::Spawn(e.to_string()),
            })?;
        reap(child);
        Ok(())
    }
}

impl ProcessRunner {
    fn command(&self, argv: &[String]) -> Result<Command, RunError> {
        let Some((program, args)) = argv.split_first() else {
            return Err(RunError::Spawn("an empty command".into()));
        };
        let mut cmd = Command::new(program);
        cmd.args(args);
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        Ok(cmd)
    }
}

/// The child of [`Runner::spawn`]: its pipes are kept open and never read, as the `Popen` object
/// Python dropped kept them (CPython keeps a running child's `Popen` alive until it is reaped),
/// and it is reaped when it exits.
fn reap(mut child: std::process::Child) {
    let _ = std::thread::Builder::new()
        .name("reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
}

fn drain(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = r.read_to_end(&mut buf);
        buf
    })
}

#[cfg(test)]
pub mod testing {
    //! A runner for unit tests: records every command and answers from a closure.

    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::sync::{Arc, Mutex};

    type Answer = Box<dyn FnMut(&[String]) -> Result<Output, RunError> + Send>;

    #[derive(Clone)]
    pub struct Recording {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
        answer: Arc<Mutex<Answer>>,
    }

    impl Recording {
        pub fn new(
            answer: impl FnMut(&[String]) -> Result<Output, RunError> + Send + 'static,
        ) -> Self {
            Recording {
                calls: Arc::default(),
                answer: Arc::new(Mutex::new(Box::new(answer))),
            }
        }

        /// Every command succeeds, except deleting the NFLOG rule, which says there is none (so
        /// the loop that deletes it ends)
        pub fn ok() -> Self {
            Self::new(|cmd| {
                if cmd.get(1).is_some_and(|a| a == "-D") && cmd.iter().any(|a| a == "NFLOG") {
                    Ok(failed(
                        "iptables: Bad rule (does a matching rule exist in that chain?).",
                    ))
                } else {
                    Ok(Output::default())
                }
            })
        }

        pub fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }

        pub fn lines(&self) -> Vec<String> {
            self.calls().iter().map(|c| c.join(" ")).collect()
        }

        pub fn clear(&self) {
            self.calls.lock().unwrap().clear();
        }
    }

    pub fn failed(stderr: &str) -> Output {
        Output {
            status: 1,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    pub fn printed(stdout: &str) -> Output {
        Output {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    impl Runner for Recording {
        fn run(&mut self, argv: &[String], _: Option<Duration>) -> Result<Output, RunError> {
            self.calls.lock().unwrap().push(argv.to_vec());
            (self.answer.lock().unwrap())(argv)
        }

        /// Recorded like `run`; the answer's status is ignored, its error is not
        fn spawn(&mut self, argv: &[String]) -> Result<(), RunError> {
            self.run(argv, None).map(|_| ())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_process_runner_captures_both_streams_and_the_status() {
        let out = ProcessRunner::default()
            .run(&argv(&["sh", "-c", "echo out; echo err >&2; exit 3"]), None)
            .unwrap();
        assert_eq!(
            out,
            Output {
                status: 3,
                stdout: "out\n".into(),
                stderr: "err\n".into()
            }
        );
    }

    #[test]
    fn a_missing_binary_is_not_found() {
        assert_eq!(
            ProcessRunner::default().run(&argv(&["sekimore-no-such-binary"]), None),
            Err(RunError::NotFound)
        );
    }

    #[test]
    fn a_command_past_its_timeout_is_killed() {
        let start = Instant::now();
        assert_eq!(
            ProcessRunner::default().run(&argv(&["sleep", "5"]), Some(Duration::from_millis(100))),
            Err(RunError::Timeout)
        );
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn the_extra_environment_reaches_the_child_only() {
        let out = ProcessRunner::with_env(vec![("SEKIMORE_RUNNER_TEST".into(), "x".into())])
            .run(
                &argv(&["sh", "-c", "printf %s \"$SEKIMORE_RUNNER_TEST\""]),
                None,
            )
            .unwrap();
        assert_eq!(out.stdout, "x");
        assert!(std::env::var_os("SEKIMORE_RUNNER_TEST").is_none());
    }
}
