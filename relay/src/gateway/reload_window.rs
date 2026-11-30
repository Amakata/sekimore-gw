//! The reload window as `maint` sees it: the port of `ReloadWindow` (`src/orchestrator.py`) for the
//! operator's commands, which read and write `/data/reload-window.json` (`SEKIMORE_RELOAD_STATE`).
//!
//! The file is the boundary with the Python orchestrator, which reads it on every check
//! (0.3.0 plan, "α5"). What is written here is byte for byte what Python wrote — `{"frozen": true}`,
//! or `{"until": <time.time() + seconds, as repr() writes a float>}` — through a `.tmp` file
//! renamed over it, and it is read the way Python reads it.
//!
//! S7: `freeze` reports a failure to write as a failure. Nothing here says the window is shut
//! unless the file that shuts it was written.
//!
//! A window of a duration (`reload: 30m`) opens when the gateway starts. A command could not see
//! that moment, so `reload-status` measured the window from its own start and said "open" after
//! the gateway's had closed (#510). The gateway now writes the window it opened —
//! `{"until": <time>, "opened_by": "gateway"}` — and a command reads it like any other `until`;
//! once it has passed, the window is closed, whatever the config says. At its next start the
//! gateway drops its predecessor's file: that window was the old process's, not an override.
//!
//! The operator's `reload-follow` / `reload-freeze` can land at any moment, also while the gateway
//! starts. The gateway never removes or overwrites a file it has not read and decided on (#587):
//! it holds that file open (so its inode cannot be reused), moves whatever is at the path aside,
//! and puts it back if it is not the one it held; its own window goes in with a hard link, which
//! does not replace a file that appeared meanwhile. The operator's write wins every race.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::now;
use crate::settings::py::float_repr;
use crate::settings::PyInt;

/// `constants.RELOAD_STATE_PATH`.
pub fn state_path() -> PathBuf {
    PathBuf::from(
        std::env::var("SEKIMORE_RELOAD_STATE")
            .unwrap_or_else(|_| "/data/reload-window.json".into()),
    )
}

/// An exception Python's `ReloadWindow` let out (the process ended with a traceback).
#[derive(Debug, PartialEq, Eq)]
pub struct Raised(pub String);

/// `ReloadWindow`, for one command's lifetime.
#[derive(Debug)]
pub struct ReloadWindow {
    pub mode: String,
    pub window_seconds: Option<PyInt>,
    opened_at: Option<f64>,
    frozen: bool,
    state_path: PathBuf,
    /// `_state_mtime`: the file's mtime when it was last read
    state_mtime: Option<std::time::SystemTime>,
    /// The window was taken from the state file's `until`
    adopted: bool,
    /// What Python logged through `log_error` (structlog's default prints it on stdout)
    pub logged: Vec<String>,
}

impl ReloadWindow {
    /// `ReloadWindow(mode, window_seconds, state_path)`: reads the override at once, as Python's
    /// constructor does. Like Python's, a window of a duration opens now — this process's now.
    pub fn new(
        mode: &str,
        window_seconds: Option<PyInt>,
        state_path: &Path,
    ) -> Result<Self, Raised> {
        let mut w = ReloadWindow {
            mode: mode.to_string(),
            window_seconds,
            opened_at: window_seconds.filter(|s| *s != 0).map(|_| now()),
            frozen: false,
            state_path: state_path.to_path_buf(),
            state_mtime: None,
            adopted: false,
            logged: Vec::new(),
        };
        w.refresh()?;
        Ok(w)
    }

    /// The gateway's own window, at its start: [`ReloadWindow::new`] after its predecessor's
    /// window is dropped, and then, for a window of a duration opened here, that window written
    /// for the commands to read. A failure to write is logged; the window is unchanged. A file
    /// the operator writes meanwhile is kept, and read.
    pub fn for_gateway(
        mode: &str,
        window_seconds: Option<PyInt>,
        state_path: &Path,
    ) -> Result<Self, Raised> {
        Self::for_gateway_with(mode, window_seconds, state_path, &mut |_| {})
    }

    /// [`ReloadWindow::for_gateway`], calling `between` where an operator's write would race it.
    fn for_gateway_with(
        mode: &str,
        window_seconds: Option<PyInt>,
        state_path: &Path,
        between: &mut dyn FnMut(Step),
    ) -> Result<Self, Raised> {
        let mut failed = None;
        if let Some(held) = Held::open(state_path) {
            if held.value().is_some_and(|v| opened_by_gateway(&v)) {
                between(Step::BeforeDrop);
                failed = drop_if_same(state_path, &held).err();
            }
        }
        // what `new` is about to read (or something written after it, which is then kept)
        let held = Held::open(state_path);
        let mut w = Self::new(mode, window_seconds, state_path)?;
        if let Some(e) = failed {
            w.log(format!("Cannot record the reload window: {e}"));
        }
        if w.mode == "windowed" && !w.frozen && !w.adopted {
            if let (Some(at), Some(secs)) = (w.opened_at, w.window_seconds) {
                let until = at + secs as f64;
                let payload = format!(
                    "{{\"until\": {}, \"{OPENED_BY}\": \"gateway\"}}",
                    float_repr(until)
                );
                between(Step::BeforeWrite);
                match install(state_path, held.as_ref(), &payload) {
                    Ok(true) => w.state_mtime = None,
                    // the operator wrote meanwhile: that file stands, and is what counts
                    Ok(false) => {
                        w.state_mtime = None;
                        w.refresh()?;
                    }
                    Err(e) => w.log(format!("Cannot record the reload window: {e}")),
                }
            }
        }
        Ok(w)
    }

    fn log(&mut self, msg: String) {
        self.logged.push(msg);
    }

    /// `_refresh_locked`: picks up an override `maint reload-*` wrote. Stats the file first, and
    /// reads it only when its mtime changed since the last read, so a window that lives as long
    /// as the gateway (the core's config watcher) costs one stat per look. A command reads once.
    pub fn refresh(&mut self) -> Result<(), Raised> {
        let Ok(meta) = std::fs::metadata(&self.state_path) else {
            return Ok(());
        };
        let mtime = meta.modified().ok();
        if mtime.is_some() && mtime == self.state_mtime {
            return Ok(());
        }
        self.state_mtime = mtime;
        let text = match std::fs::read(&self.state_path)
            .map_err(|e| e.to_string())
            .and_then(|b| String::from_utf8(b).map_err(|e| e.to_string()))
        {
            Ok(t) => t,
            Err(e) => {
                self.log(format!("Cannot read the reload window state: {e}"));
                return Ok(());
            }
        };
        let raw: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                self.log(format!("Cannot read the reload window state: {e}"));
                return Ok(());
            }
        };
        let Some(obj) = raw.as_object() else {
            let p = self.state_path.display().to_string();
            self.log(format!("Reload window state is not an object: {p}"));
            return Ok(());
        };
        if obj.get("frozen").is_some_and(truthy) {
            self.frozen = true;
            return Ok(());
        }
        let Some(until) = obj.get("until").and_then(to_float) else {
            let p = self.state_path.display().to_string();
            self.log(format!("Reload window state has no usable 'until': {p}"));
            return Ok(());
        };
        let left = until - now();
        if left > 0.0 {
            self.frozen = false;
            self.window_seconds = Some(int(left)?);
            self.opened_at = Some(now());
            self.mode = "windowed".into();
            self.adopted = true;
        } else if opened_by_gateway(&raw) {
            // the gateway's own window, and it has run out
            self.frozen = false;
            self.window_seconds = Some(0);
            self.opened_at = Some(now());
            self.mode = "windowed".into();
            self.adopted = true;
        }
        Ok(())
    }

    /// `is_open()`.
    pub fn is_open(&self) -> bool {
        if self.frozen {
            return false;
        }
        match self.mode.as_str() {
            "auto" => true,
            "manual" => false,
            _ => match (self.opened_at, self.window_seconds) {
                (Some(at), Some(w)) => (now() - at) < w as f64,
                _ => false,
            },
        }
    }

    /// `seconds_left()`.
    pub fn seconds_left(&self) -> Result<Option<PyInt>, Raised> {
        if self.frozen {
            return Ok(None);
        }
        match (self.opened_at, self.window_seconds) {
            (Some(at), Some(w)) => Ok(Some(int(w as f64 - (now() - at))?.max(0))),
            _ => Ok(None),
        }
    }

    /// `describe()`.
    pub fn describe(&self) -> Result<String, Raised> {
        let open_now = self.is_open();
        if self.mode == "auto" && !self.frozen {
            return Ok("auto (applies on save)".into());
        }
        if self.frozen {
            return Ok("frozen (does not apply on save; reload-follow to reopen)".into());
        }
        if self.window_seconds.is_none() {
            return Ok("manual (does not apply on save)".into());
        }
        let left = self.seconds_left()?.unwrap_or(0);
        if !open_now || left <= 0 {
            return Ok("window closed (does not apply on save; reload-follow to reopen)".into());
        }
        Ok(format!(
            "open for {}m {}s (applies on save)",
            left / 60,
            left % 60
        ))
    }

    /// `follow(seconds)`: false when the file could not be written.
    pub fn follow(&mut self, seconds: PyInt) -> bool {
        self.frozen = false;
        self.window_seconds = Some(seconds);
        self.opened_at = Some(now());
        if self.mode == "manual" {
            self.mode = "windowed".into();
        }
        let until = now() + seconds as f64;
        self.write_state(&format!("{{\"until\": {}}}", float_repr(until)))
    }

    /// `freeze()`: false when the file could not be written, and then nothing says it is shut.
    pub fn freeze(&mut self) -> bool {
        self.frozen = true;
        self.write_state("{\"frozen\": true}")
    }

    /// `is_open()` as the running gateway asks it: the state file read again first when it
    /// changed (a `reload-freeze` takes effect at the next save, not at the next restart).
    pub fn is_open_now(&mut self) -> Result<bool, Raised> {
        self.refresh()?;
        Ok(self.is_open())
    }

    /// `describe()` as the running gateway asks it (see [`ReloadWindow::is_open_now`]).
    pub fn describe_now(&mut self) -> Result<String, Raised> {
        self.refresh()?;
        self.describe()
    }

    /// The lines Python's `log_error` wrote since the last call.
    pub fn take_logged(&mut self) -> Vec<String> {
        std::mem::take(&mut self.logged)
    }

    /// `_write_state`: the parent made, a `.tmp` beside the file written and renamed over it.
    fn write_state(&mut self, payload: &str) -> bool {
        let result = (|| -> std::io::Result<()> {
            if let Some(parent) = self.state_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let tmp = with_suffix_tmp(&self.state_path);
            std::fs::write(&tmp, payload)?;
            std::fs::rename(&tmp, &self.state_path)
        })();
        match result {
            Ok(()) => {
                // force the next read to pick this up
                self.state_mtime = None;
                true
            }
            Err(e) => {
                self.log(format!("Cannot record the reload window: {e}"));
                false
            }
        }
    }
}

/// `Path.with_suffix(".tmp")` as Python 3.14 has it: the last suffix replaced (`a.` has the
/// suffix `.`), or `.tmp` added to a name without one (`.a`, `..`).
fn with_suffix_tmp(p: &Path) -> PathBuf {
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = match name.rfind('.') {
        Some(i) if i > 0 && !name.trim_start_matches('.').is_empty() => &name[..i],
        _ => name.as_str(),
    };
    p.with_file_name(format!("{stem}.tmp"))
}

/// Where [`ReloadWindow::for_gateway`] can be raced by an operator's write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The predecessor's file was read, and is about to be dropped
    BeforeDrop,
    /// The gateway's window is about to be written
    BeforeWrite,
}

/// The file at the state path, held open: while it is, its inode cannot be given to another file,
/// so finding that inode at the path again means finding this file.
struct Held {
    file: File,
    id: (u64, u64),
}

impl Held {
    fn open(path: &Path) -> Option<Held> {
        let file = File::open(path).ok()?;
        let m = file.metadata().ok()?;
        Some(Held {
            file,
            id: (m.dev(), m.ino()),
        })
    }

    /// What it holds, if that is JSON.
    fn value(&self) -> Option<serde_json::Value> {
        let mut text = Vec::new();
        (&self.file).read_to_end(&mut text).ok()?;
        serde_json::from_slice(&text).ok()
    }
}

/// `<name>.<what>` beside `path`: the gateway's own names, never the `.tmp` the commands write.
fn beside(path: &Path, what: &str) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!("{name}.{what}"))
}

/// Moves what is at `path` aside. Some(true) when it was `held`, now dropped; Some(false) when it
/// was another file, which is put back (unless a newer one is there already, which then stands);
/// None when nothing was there.
fn take_if_same(path: &Path, held: &Held) -> std::io::Result<Option<bool>> {
    let aside = beside(path, "gateway-old");
    match std::fs::rename(path, &aside) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let m = std::fs::symlink_metadata(&aside)?;
    if (m.dev(), m.ino()) == held.id {
        std::fs::remove_file(&aside)?;
        return Ok(Some(true));
    }
    match std::fs::hard_link(&aside, path) {
        Ok(()) => std::fs::remove_file(&aside)?,
        // a newer write is there: it supersedes the one moved aside
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::fs::remove_file(&aside)?,
        // no hard links here: put it back the plain way
        Err(_) => std::fs::rename(&aside, path)?,
    }
    Ok(Some(false))
}

/// Removes the predecessor's window, `held`, unless the path names another file by now.
fn drop_if_same(path: &Path, held: &Held) -> std::io::Result<()> {
    take_if_same(path, held).map(|_| ())
}

/// Puts `payload` at `path` in place of `held` (or where nothing was): true when written, false
/// when another file is at the path, which is kept.
fn install(path: &Path, held: Option<&Held>, payload: &str) -> std::io::Result<bool> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = beside(path, "gateway.tmp");
    std::fs::write(&tmp, payload)?;
    let result = (|| {
        if let Some(held) = held {
            if take_if_same(path, held)? == Some(false) {
                return Ok(false);
            }
        }
        match std::fs::hard_link(&tmp, path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// The key that marks the window the gateway opened at its start.
const OPENED_BY: &str = "opened_by";

/// Whether the state file holds the window the gateway opened at its start.
fn opened_by_gateway(v: &serde_json::Value) -> bool {
    v.get(OPENED_BY).and_then(|o| o.as_str()) == Some("gateway")
}

/// `bool(v)` of a JSON value.
fn truthy(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `float(v)`: a number, a bool, or a string Python's `float()` reads. None where Python raised
/// TypeError or ValueError.
fn to_float(v: &serde_json::Value) -> Option<f64> {
    use serde_json::Value;
    match v {
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Number(n) => n.as_f64(),
        Value::String(s) => super::pyfmt::float(s),
        _ => None,
    }
}

/// `int(f)`: toward zero. Infinity raised OverflowError (and NaN ValueError) out of Python.
fn int(f: f64) -> Result<PyInt, Raised> {
    if f.is_nan() {
        return Err(Raised("cannot convert float NaN to integer".into()));
    }
    if f.is_infinite() {
        return Err(Raised("cannot convert float infinity to integer".into()));
    }
    // beyond i128 Python's int is exact and this saturates (difference ledger)
    Ok(f.trunc() as PyInt)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn state(dir: &tempfile::TempDir, text: Option<&str>) -> PathBuf {
        let p = dir.path().join("reload-window.json");
        if let Some(t) = text {
            std::fs::write(&p, t).unwrap();
        }
        p
    }

    #[test]
    fn the_modes_describe_themselves_as_python_did() {
        let d = tempfile::tempdir().unwrap();
        let p = state(&d, None);
        let w = |m: &str, s: Option<i128>| ReloadWindow::new(m, s, &p).unwrap();
        assert_eq!(
            w("auto", None).describe().unwrap(),
            "auto (applies on save)"
        );
        assert!(w("auto", None).is_open());
        assert_eq!(
            w("manual", None).describe().unwrap(),
            "manual (does not apply on save)"
        );
        assert!(!w("manual", None).is_open());
        // a window opens with the process, as Python's constructor opened it
        let d1800 = w("windowed", Some(1800)).describe().unwrap();
        assert!(
            d1800 == "open for 29m 59s (applies on save)"
                || d1800 == "open for 30m 0s (applies on save)",
            "{d1800}"
        );
        assert_eq!(
            w("windowed", Some(0)).describe().unwrap(),
            "window closed (does not apply on save; reload-follow to reopen)"
        );
    }

    #[test]
    fn what_freeze_and_follow_write_is_what_python_wrote() {
        let d = tempfile::tempdir().unwrap();
        let p = state(&d, None);
        let mut w = ReloadWindow::new("auto", None, &p).unwrap();
        assert!(w.freeze());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{\"frozen\": true}");
        assert!(!d.path().join("reload-window.tmp").exists());
        let later = ReloadWindow::new("auto", None, &p).unwrap();
        assert!(!later.is_open());
        assert_eq!(
            later.describe().unwrap(),
            "frozen (does not apply on save; reload-follow to reopen)"
        );

        let mut w = ReloadWindow::new("manual", None, &p).unwrap();
        let before = now();
        assert!(w.follow(600));
        let text = std::fs::read_to_string(&p).unwrap();
        let until: f64 = text
            .strip_prefix("{\"until\": ")
            .and_then(|t| t.strip_suffix('}'))
            .unwrap()
            .parse()
            .unwrap();
        assert!((until - before - 600.0).abs() < 5.0, "{text}");
        // a follow narrows auto to a window, as in Python
        let later = ReloadWindow::new("auto", None, &p).unwrap();
        assert_eq!(later.mode, "windowed");
        assert!(later.is_open());
        assert!(later.describe().unwrap().starts_with("open for 9m 5"));
    }

    #[test]
    fn a_failed_write_says_so() {
        let d = tempfile::tempdir().unwrap();
        // the parent is a file: nothing can be written under it
        let blocker = d.path().join("f");
        std::fs::write(&blocker, "").unwrap();
        let p = blocker.join("reload-window.json");
        let mut w = ReloadWindow::new("auto", None, &p).unwrap();
        assert!(!w.freeze());
        assert!(
            w.logged[0].starts_with("Cannot record the reload window: "),
            "{:?}",
            w.logged
        );
        assert!(!w.follow(60));
    }

    #[test]
    fn it_reads_the_file_as_python_read_it() {
        let d = tempfile::tempdir().unwrap();
        let read = |t: &str| ReloadWindow::new("manual", None, &state(&d, Some(t)));
        // frozen is truthiness
        for t in [
            r#"{"frozen": 1}"#,
            r#"{"frozen": "no"}"#,
            r#"{"frozen": [0]}"#,
        ] {
            assert_eq!(
                read(t).unwrap().describe().unwrap(),
                "frozen (does not apply on save; reload-follow to reopen)",
                "{t}"
            );
        }
        // until: a number, a numeric string, a bool (1.0: long past)
        let future = format!(r#"{{"frozen": 0, "until": " {} "}}"#, now() + 120.0);
        assert!(read(&future).unwrap().is_open());
        let w = read(r#"{"until": true}"#).unwrap();
        assert!(w.logged.is_empty());
        assert!(!w.is_open());
        // the ones Python logged
        for (t, msg) in [
            ("[1]", "Reload window state is not an object"),
            ("{}", "Reload window state has no usable 'until'"),
            (
                r#"{"until": null}"#,
                "Reload window state has no usable 'until'",
            ),
            (
                r#"{"until": "soon"}"#,
                "Reload window state has no usable 'until'",
            ),
            ("not json", "Cannot read the reload window state"),
        ] {
            let w = read(t).unwrap();
            assert!(w.logged[0].starts_with(msg), "{t}: {:?}", w.logged);
            assert!(!w.is_open());
        }
        // an infinite window made Python raise
        assert!(read(r#"{"until": "inf"}"#).is_err());
        // NaN is never in the future
        assert!(!read(r#"{"until": "nan"}"#).unwrap().is_open());
    }

    #[test]
    fn with_suffix_is_pythons() {
        let t = |n: &str| {
            with_suffix_tmp(Path::new(&format!("/x/{n}")))
                .display()
                .to_string()
        };
        assert_eq!(t("reload-window.json"), "/x/reload-window.tmp");
        assert_eq!(t("a"), "/x/a.tmp");
        assert_eq!(t("a.b.json"), "/x/a.b.tmp");
        assert_eq!(t("a."), "/x/a.tmp");
        assert_eq!(t(".a"), "/x/.a.tmp");
    }

    fn written(p: &Path) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    /// #510: the gateway writes the window of a duration it opens, and drops its predecessor's
    #[test]
    fn the_gateway_writes_the_window_it_opens() {
        let d = tempfile::tempdir().unwrap();
        let p = state(&d, None);
        let before = now();
        let w = ReloadWindow::for_gateway("windowed", Some(1800), &p).unwrap();
        assert!(w.logged.is_empty(), "{:?}", w.logged);
        assert!(w.is_open());
        let v = written(&p);
        assert_eq!(v["opened_by"], "gateway");
        let until = v["until"].as_f64().unwrap();
        assert!((until - before - 1800.0).abs() < 5.0, "{v}");
        // a command reads it; once it has run out, the window is closed whatever the mode
        assert!(ReloadWindow::new("auto", None, &p)
            .unwrap()
            .describe()
            .unwrap()
            .starts_with("open for 29m 5"));
        std::fs::write(
            &p,
            format!(r#"{{"until": {}, "opened_by": "gateway"}}"#, now() - 60.0),
        )
        .unwrap();
        for mode in ["windowed", "auto", "manual"] {
            let w = ReloadWindow::new(mode, Some(1800), &p).unwrap();
            assert!(!w.is_open(), "{mode}");
            assert_eq!(
                w.describe().unwrap(),
                "window closed (does not apply on save; reload-follow to reopen)",
                "{mode}"
            );
        }
        // the next gateway does not take the old one's window, expired or not
        std::fs::write(
            &p,
            format!(r#"{{"until": {}, "opened_by": "gateway"}}"#, now() + 60.0),
        )
        .unwrap();
        let w = ReloadWindow::for_gateway("auto", None, &p).unwrap();
        assert_eq!(w.describe().unwrap(), "auto (applies on save)");
        assert!(!p.exists(), "auto writes nothing and leaves no old window");
        std::fs::write(
            &p,
            format!(r#"{{"until": {}, "opened_by": "gateway"}}"#, now() - 60.0),
        )
        .unwrap();
        let w = ReloadWindow::for_gateway("windowed", Some(600), &p).unwrap();
        assert!(w.describe().unwrap().starts_with("open for 9m 5"));
        assert!(written(&p)["until"].as_f64().unwrap() > now() + 590.0);
    }

    /// An override the operator wrote is kept: a follow (adopted, not rewritten) and a freeze
    #[test]
    fn the_gateway_keeps_the_operators_override() {
        let d = tempfile::tempdir().unwrap();
        let follow = format!(r#"{{"until": {}}}"#, now() + 300.0);
        let p = state(&d, Some(&follow));
        let w = ReloadWindow::for_gateway("windowed", Some(1800), &p).unwrap();
        assert!(w.describe().unwrap().starts_with("open for 4m 5"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), follow);
        let p = state(&d, Some("{\"frozen\": true}"));
        let w = ReloadWindow::for_gateway("windowed", Some(1800), &p).unwrap();
        assert!(!w.is_open());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{\"frozen\": true}");
        // an expired follow is not an override: the gateway's own window replaces it
        let p = state(&d, Some(r#"{"until": 1.0}"#));
        let w = ReloadWindow::for_gateway("windowed", Some(1800), &p).unwrap();
        assert!(w.is_open());
        assert_eq!(written(&p)["opened_by"], "gateway");
    }

    fn others(d: &tempfile::TempDir) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "reload-window.json")
            .collect();
        v.sort();
        v
    }

    /// #587: a `reload-freeze` that lands while the gateway drops its predecessor's window is kept
    /// and honoured, whatever the mode
    #[test]
    fn a_freeze_while_the_old_window_is_dropped_is_kept() {
        for (mode, secs) in [("auto", None), ("windowed", Some(1800))] {
            let d = tempfile::tempdir().unwrap();
            let old = format!(r#"{{"until": {}, "opened_by": "gateway"}}"#, now() + 60.0);
            let p = state(&d, Some(&old));
            let mut raced = 0;
            let w = ReloadWindow::for_gateway_with(mode, secs, &p, &mut |step| {
                if step == Step::BeforeDrop {
                    raced += 1;
                    assert!(ReloadWindow::new("auto", None, &p).unwrap().freeze());
                }
            })
            .unwrap();
            assert_eq!(raced, 1);
            assert!(p.exists(), "{mode}: the operator's freeze was removed");
            assert_eq!(std::fs::read_to_string(&p).unwrap(), "{\"frozen\": true}");
            assert!(!w.is_open(), "{mode}");
            assert!(w.logged.is_empty(), "{:?}", w.logged);
            assert!(others(&d).is_empty(), "{:?}", others(&d));
        }
    }

    /// #587: a `reload-freeze` that lands just before the gateway writes its window is not
    /// overwritten, and the gateway's window is closed
    #[test]
    fn a_freeze_before_the_window_is_written_is_kept() {
        // nothing there before; and an expired follow the gateway would replace
        for before in [None, Some(r#"{"until": 1.0}"#)] {
            let d = tempfile::tempdir().unwrap();
            let p = state(&d, before);
            let w = ReloadWindow::for_gateway_with("windowed", Some(1800), &p, &mut |step| {
                if step == Step::BeforeWrite {
                    assert!(ReloadWindow::new("auto", None, &p).unwrap().freeze());
                }
            })
            .unwrap();
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                "{\"frozen\": true}",
                "{before:?}"
            );
            assert!(!w.is_open(), "{before:?}");
            assert!(others(&d).is_empty(), "{:?}", others(&d));
        }
    }

    /// #587: a `reload-follow` that lands then is kept too, and is the window the gateway keeps
    #[test]
    fn a_follow_before_the_window_is_written_is_kept() {
        let d = tempfile::tempdir().unwrap();
        let p = state(&d, Some(r#"{"until": 1.0}"#));
        let mut wrote = String::new();
        let w = ReloadWindow::for_gateway_with("windowed", Some(1800), &p, &mut |step| {
            if step == Step::BeforeWrite {
                assert!(ReloadWindow::new("manual", None, &p).unwrap().follow(300));
                wrote = std::fs::read_to_string(&p).unwrap();
            }
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), wrote);
        assert!(w.describe().unwrap().starts_with("open for 4m 5"));
        assert!(others(&d).is_empty(), "{:?}", others(&d));
    }
}
