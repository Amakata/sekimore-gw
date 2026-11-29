//! Squid's management, moved to Rust beside the Python and held to it by the equivalence harness
//! (0.3.0 plan, "α6"; Issue #531). Not yet run by anything: the Python orchestrator keeps managing
//! Squid until the core switches over.
//!
//! | here | Python |
//! |---|---|
//! | [`proxy::Squid`] | `src/proxy_manager.py` `ProxyManager`: `squid.conf` from the template, `squid -z` / `-N` / `-k reconfigure` / `-k shutdown`, and the hold's error page |
//! | [`store`] | `src/secret_store.py`: the client of the relay's control socket, and the reading of the upstream proxy's credential |
//! | [`manager::SquidManager`] | the proxy part of `src/orchestrator.py`: what `__init__` decides (the credential, the hold), `initialize`'s and `start`'s and `cleanup`'s steps for Squid, the credential watcher's tick, `_log_egress_mode` |
//! | [`watch`] | the upstream proxy's name watcher (`_watch_upstream_proxy_dns`, #456) and `_SquidPeerLog` |
//! | [`pyformat`] | `str.format`, which fills the template |
//!
//! **The password.** It is in one place only, as in Python: the generated `squid.conf`
//! (`SEKIMORE_SQUID_CONFIG`, `/etc/squid/squid.conf`), inside the gateway's container, written with
//! the process's umask like Python's `open(…, "w")`, `%XX`-escaped in `cache_peer … login=`. Squid
//! is never given it on its command line or in its environment, the log lines name the user at
//! most, and what Squid prints is masked (`login=***`, the password raw and escaped) before it is
//! logged. The values are held as [`Secret`](crate::settings::Secret), whose `Debug` hides them.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod manager;
pub mod proxy;
pub mod pyformat;
pub mod store;
pub mod watch;

use std::path::Path;
use std::sync::{Arc, Mutex};

/// One log line, as the Python gateway wrote it: the level, the message and its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub level: log::Level,
    pub message: String,
    pub fields: Vec<(String, String)>,
}

/// Where Squid's management logs: every line goes to `log`; a recording journal also keeps it for
/// the tests and the harness. Clones share the record.
#[derive(Debug, Clone, Default)]
pub struct Journal(Option<Arc<Mutex<Vec<Event>>>>);

impl Journal {
    /// A journal that keeps what it is given, for [`Journal::take`].
    pub fn recording() -> Journal {
        Journal(Some(Arc::default()))
    }

    /// The lines kept since the last call.
    pub fn take(&self) -> Vec<Event> {
        match &self.0 {
            Some(r) => std::mem::take(&mut *r.lock().unwrap_or_else(|e| e.into_inner())),
            None => Vec::new(),
        }
    }

    fn emit(&self, level: log::Level, message: &str, fields: &[(&str, String)]) {
        let mut line = message.to_string();
        for (k, v) in fields {
            line.push_str(&format!(" {k}={v}"));
        }
        log::log!(level, "{line}");
        if let Some(r) = &self.0 {
            r.lock().unwrap_or_else(|e| e.into_inner()).push(Event {
                level,
                message: message.to_string(),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect(),
            });
        }
    }

    /// `log_system_event`
    pub(crate) fn info(&self, message: &str, fields: &[(&str, String)]) {
        self.emit(log::Level::Info, message, fields);
    }

    /// `log_warning`
    pub(crate) fn warning(&self, message: &str, fields: &[(&str, String)]) {
        self.emit(log::Level::Warn, message, fields);
    }

    /// `log_error`
    pub(crate) fn error(&self, message: &str) {
        self.emit(log::Level::Error, message, &[]);
    }
}

/// An exception the Python code let out of the method (an `OSError` it did not catch, say): the
/// caller's own handler decides, as it did in Python. Holds `str(e)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raised(pub String);

impl std::fmt::Display for Raised {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `strerror(errno)`, as Rust's own `Display` spells it, without its ` (os error N)`.
fn strerror(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.rfind(" (os error ") {
        Some(i) => text.get(..i).unwrap_or_default().to_string(),
        None => text,
    }
}

/// `str(OSError)` without a file name: `[Errno 2] No such file or directory`.
pub(crate) fn py_oserror(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => format!("[Errno {n}] {}", strerror(e)),
        None => e.to_string(),
    }
}

/// `str(OSError)` with the file name Python puts in it: `[Errno 13] Permission denied: '/x'`.
pub(crate) fn py_oserror_at(e: &std::io::Error, path: &Path) -> String {
    match e.raw_os_error() {
        Some(n) => format!(
            "[Errno {n}] {}: {}",
            strerror(e),
            pyformat::repr(&path.to_string_lossy())
        ),
        None => e.to_string(),
    }
}

/// Text read in Python's text mode: universal newlines (`\r\n` and a lone `\r` are `\n`).
pub(crate) fn universal_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// The bytes of a file read with `open(path).read()` (UTF-8, strict): the text, or the
/// `UnicodeDecodeError` message.
pub(crate) fn decode_utf8(bytes: Vec<u8>) -> Result<String, String> {
    match String::from_utf8(bytes) {
        Ok(s) => Ok(universal_newlines(&s)),
        Err(e) => {
            let bytes = e.as_bytes();
            let u = e.utf8_error();
            let at = u.valid_up_to();
            let first = bytes.get(at).copied().unwrap_or(0);
            let (end, reason) = match u.error_len() {
                Some(n) => (
                    at + n,
                    if (0xc2..=0xf4).contains(&first) {
                        "invalid continuation byte"
                    } else {
                        "invalid start byte"
                    },
                ),
                None => (bytes.len(), "unexpected end of data"),
            };
            Err(if end - at == 1 {
                format!("'utf-8' codec can't decode byte 0x{first:02x} in position {at}: {reason}")
            } else {
                format!(
                    "'utf-8' codec can't decode bytes in position {at}-{}: {reason}",
                    end - 1
                )
            })
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn decoding_errors_read_as_pythons() {
        assert_eq!(
            decode_utf8(b"ab\xffc".to_vec()).unwrap_err(),
            "'utf-8' codec can't decode byte 0xff in position 2: invalid start byte"
        );
        assert_eq!(
            decode_utf8(b"a\xc3(".to_vec()).unwrap_err(),
            "'utf-8' codec can't decode byte 0xc3 in position 1: invalid continuation byte"
        );
        assert_eq!(
            decode_utf8(b"a\xe2\x82".to_vec()).unwrap_err(),
            "'utf-8' codec can't decode bytes in position 1-2: unexpected end of data"
        );
        assert_eq!(decode_utf8(b"a\r\nb\rc".to_vec()).unwrap(), "a\nb\nc");
    }

    #[test]
    fn os_errors_read_as_pythons() {
        let e = std::io::Error::from_raw_os_error(13);
        assert_eq!(
            py_oserror_at(&e, Path::new("/x")),
            "[Errno 13] Permission denied: '/x'"
        );
        assert_eq!(
            py_oserror(&std::io::Error::from_raw_os_error(2)),
            "[Errno 2] No such file or directory"
        );
    }
}
