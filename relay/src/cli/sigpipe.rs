//! #495: what a write to a reader that has gone away does to this process.
//!
//! Rust starts every program with SIGPIPE ignored, so such a write returns EPIPE instead of
//! killing the process. That is what the long-running side needs: `serve` writes to sockets and
//! to the pipes of the ssh and git children it relays, and a peer that hangs up must cost one
//! session, not the gateway. But `println!` panics on EPIPE, so a command whose output goes to
//! `head` or `grep -m1` died with a panic message and SIGABRT (`panic = "abort"`), after it had
//! already delivered what was wanted.
//!
//! So the disposition is chosen per command, after its arguments are parsed: a command whose
//! only writes are its own output, and requests over TCP, takes the default and ends the way
//! `ls | head` does — killed by SIGPIPE, which a shell reports as 141. Everything else keeps it
//! ignored. TCP is safe either way, since std sends with `MSG_NOSIGNAL` (or sets `SO_NOSIGPIPE`);
//! what is not are Unix sockets (the store's control socket, the ssh-agent check) and a child's
//! stdin (`docker exec -i` carrying a passphrase), where a peer that closed first has to come
//! back as an error the command can report, not as a silent death.
//!
//! Children are unaffected: std resets SIGPIPE to the default in every process it spawns.

/// Let a write to a closed stdout end the process the way it ends `ls`.
pub fn end_quietly_on_broken_pipe() {
    #[cfg(unix)]
    // SAFETY: the disposition is process-wide and SIG_DFL installs no handler, so no handler
    // code runs and no thread's state is touched.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// Whether SIGPIPE is ignored in this process right now.
#[cfg(unix)]
pub fn sigpipe_ignored() -> bool {
    // SAFETY: a query only (`act` is null); `old` is a plain struct the call fills in.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    }
}

/// For the integration tests: with `SEKIMORE_TEST_SIGPIPE_PROBE` set, say on stderr which
/// disposition the command was given and stop before it runs, so a test can ask `serve` without
/// starting a server.
#[cfg(all(unix, feature = "test-hooks"))]
pub fn probe() {
    if std::env::var_os("SEKIMORE_TEST_SIGPIPE_PROBE").is_some() {
        let word = if sigpipe_ignored() {
            "ignored"
        } else {
            "default"
        };
        eprintln!("sigpipe: {word}");
        std::process::exit(0);
    }
}

#[cfg(not(all(unix, feature = "test-hooks")))]
pub fn probe() {}
