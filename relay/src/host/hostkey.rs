//! #741: the key only the host keeps, and what sgw signs with it.
//!
//! Everything in a project (sgw.toml, the compose files, the gateway's data volume) is in reach
//! of dev: the workspace is mounted into it, and a Dev Containers Rebuild runs compose.local.yml
//! without sgw. What sgw must be able to trust later is therefore signed with a key that never
//! leaves the host: `~/.config/sgw/approvals.key` (`$XDG_CONFIG_HOME/sgw/` when set), mode 0600,
//! made the first time it is needed and mounted nowhere.
//!
//! - an approval of compose settings is the hash of the settings, signed for the project's root
//!   on this host (`approval_mac`); a row in the gateway's database without that signature is no
//!   approval, whichever volume it was read from
//! - the record of the files sgw wrote for a project (`Record`), kept beside the key by the
//!   project's root, and signed: what was confirmed on this host is compared with it, not with
//!   files dev can write to match (sgw.toml is the project's: dev can rewrite it together with
//!   devcontainer.json, and an older signed copy of it could be put back)

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};

const KEY_FILE: &str = "approvals.key";
const RECORDS_DIR: &str = "projects";
const KEY_LEN: usize = 32;

/// sgw's directory on the host: `$XDG_CONFIG_HOME/sgw`, else `~/.config/sgw`.
pub fn config_dir() -> Option<PathBuf> {
    let abs = |v: std::ffi::OsString| Some(PathBuf::from(v)).filter(|p| p.is_absolute());
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").and_then(abs) {
        return Some(x.join("sgw"));
    }
    std::env::var_os("HOME")
        .and_then(abs)
        .map(|h| h.join(".config").join("sgw"))
}

/// The host's key.
pub struct Key(Vec<u8>);

impl Key {
    /// A short tag of a value not to be shown: it moves with the value, and without the key
    /// it says nothing of it.
    pub fn tag(&self, value: &str) -> String {
        let m = self.mac(&[b"sgw-hidden-v1", value.as_bytes()]);
        m.get(..12).unwrap_or(&m).to_string()
    }

    fn mac(&self, parts: &[&[u8]]) -> String {
        use hmac::{Hmac, KeyInit, Mac};
        let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&self.0)
            .expect("hmac takes any key length");
        // each part with its length, so no two lists of parts sign the same bytes
        for p in parts {
            m.update(&(p.len() as u64).to_be_bytes());
            m.update(p);
        }
        hex::encode(m.finalize().into_bytes())
    }
}

/// The canonical form of a project's root: what the signatures are bound to.
pub fn root_id(root: &Path) -> String {
    root.canonicalize()
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string()
}

/// sgw's directory, refused where dev could write it: under the project, or through a link.
fn safe_dir(root: &Path) -> anyhow::Result<PathBuf> {
    let Some(dir) = config_dir() else {
        bail!(
            "neither XDG_CONFIG_HOME nor HOME is an absolute path: sgw has nowhere to keep its key"
        )
    };
    let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut probe = dir.clone();
    // the nearest directory that is there says where the rest would be made
    while !probe.exists() {
        if !probe.pop() {
            break;
        }
    }
    let probe = probe.canonicalize().unwrap_or(probe);
    if probe.starts_with(&canon_root) || dir.starts_with(root) {
        bail!(
            "{} is in the project, which dev can write: set XDG_CONFIG_HOME to a directory of the host's",
            dir.display()
        );
    }
    Ok(dir)
}

fn refuse_link(path: &Path) -> anyhow::Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!(
            "{} is a link: sgw keeps its key and records in files of their own",
            path.display()
        );
    }
    Ok(())
}

fn make_dir(dir: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    refuse_link(dir)?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))
}

/// The host's key; made (0600) when there is none and `create`. None: there is none yet.
pub fn key(root: &Path, create: bool) -> anyhow::Result<Option<Key>> {
    let dir = safe_dir(root)?;
    let path = dir.join(KEY_FILE);
    refuse_link(&dir)?;
    refuse_link(&path)?;
    match std::fs::read(&path) {
        Ok(k) if k.len() == KEY_LEN => return Ok(Some(Key(k))),
        Ok(_) => bail!(
            "{} is not a key of sgw's ({KEY_LEN} bytes): move it away, and approve again",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    }
    if !create {
        return Ok(None);
    }
    make_dir(&dir)?;
    let mut k = vec![0u8; KEY_LEN];
    getrandom::fill(&mut k).map_err(|e| anyhow::anyhow!("random bytes for the key: {e}"))?;
    // written whole beside it, then linked in: a key is never seen half written
    let tmp = private_tmp(&path, &k)?;
    let linked = std::fs::hard_link(&tmp, &path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(Some(Key(k))),
        // another sgw made it first: that one is the key
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => key(root, false),
        Err(e) => Err(e).with_context(|| format!("create {}", path.display())),
    }
}

/// `content` in a new file (0600) beside `path`, by a name of this process's.
fn private_tmp(path: &Path, content: &[u8]) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}.new", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(content)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("write {}", tmp.display()))?;
    Ok(tmp)
}

/// The signature of an approval of the settings whose hash is `hash`, for the project at `root`.
pub fn approval_mac(key: &Key, root: &Path, hash: &str) -> String {
    key.mac(&[
        b"sgw-approval-v1",
        root_id(root).as_bytes(),
        hash.as_bytes(),
    ])
}

/// `mac` is `approval_mac` of `hash` for `root`, compared in constant time.
pub fn approval_holds(key: &Key, root: &Path, hash: &str, mac: &str) -> bool {
    let want = approval_mac(key, root, hash);
    want.len() == mac.len()
        && want
            .bytes()
            .zip(mac.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// What sgw wrote for a project on this host, and what the person confirmed there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The project's root, as the record is filed by
    pub root: String,
    /// The `DEVCONTAINER_ID` sgw's own files were first read with: the names of the volumes,
    /// the gateway's data among them, follow it, and `.env` (which dev can write) does not
    /// move it afterwards
    #[serde(default)]
    pub devcontainer_id: Option<String>,
    /// sha256 of each file of sgw's as it wrote it
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// The devcontainer.local.json the person last confirmed devcontainer.json from (`sgw
    /// update`, `sgw init`); None: none, or nothing confirmed. What a new one changes is shown
    /// against what this one gives, whatever devcontainer.json on disk says
    #[serde(default)]
    pub accepted_local: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    record: Record,
    mac: String,
}

fn record_path(dir: &Path, root: &Path) -> PathBuf {
    let id = crate::gateway::approvals::hash_of(&[root_id(root)]);
    dir.join(RECORDS_DIR)
        .join(format!("{}.json", id.get(..32).unwrap_or(&id)))
}

fn record_mac(key: &Key, r: &Record) -> anyhow::Result<String> {
    Ok(key.mac(&[b"sgw-record-v1", serde_json::to_string(r)?.as_bytes()]))
}

/// The record of the project at `root`. None when there is none on this host, or it is not one
/// sgw signed for this root (then nothing of it is believed).
pub fn load_record(root: &Path) -> Option<Record> {
    match record_state(root) {
        RecordState::Good(r) => Some(r),
        _ => None,
    }
}

/// What this host keeps for a project.
pub enum RecordState {
    /// No record (a new host, a new clone)
    None,
    /// A file there, not one sgw signed for this root: nothing of it is believed
    Bad,
    Good(Record),
}

/// The record of the project at `root`, said apart from a record that does not hold.
pub fn record_state(root: &Path) -> RecordState {
    let Ok(dir) = safe_dir(root) else {
        return RecordState::None;
    };
    let path = record_path(&dir, root);
    if std::fs::symlink_metadata(&path).is_err() {
        return RecordState::None;
    }
    signed_record(root, &path).map_or(RecordState::Bad, RecordState::Good)
}

fn signed_record(root: &Path, path: &Path) -> Option<Record> {
    let key = key(root, false).ok()??;
    refuse_link(path).ok()?;
    let text = std::fs::read_to_string(path).ok()?;
    let s: Signed = serde_json::from_str(&text).ok()?;
    let want = record_mac(&key, &s.record).ok()?;
    let same = want.len() == s.mac.len()
        && want
            .bytes()
            .zip(s.mac.bytes())
            .fold(0u8, |a, (x, y)| a | (x ^ y))
            == 0;
    (same && s.record.root == root_id(root)).then_some(s.record)
}

/// Keeps `r` as the record of the project at `root`, signed (the key is made if need be).
pub fn save_record(root: &Path, mut r: Record) -> anyhow::Result<()> {
    let key = key(root, true)?.context("no key")?;
    let dir = safe_dir(root)?;
    let path = record_path(&dir, root);
    make_dir(path.parent().unwrap_or(&dir))?;
    r.root = root_id(root);
    let mac = record_mac(&key, &r)?;
    let text = serde_json::to_string_pretty(&Signed { record: r, mac })?;
    refuse_link(&path)?;
    let tmp = private_tmp(&path, text.as_bytes())?;
    std::fs::rename(&tmp, &path).with_context(|| format!("rename to {}", path.display()))
}

/// sha256 of each file, by its path under the project, as sgw wrote it.
pub fn shas<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> BTreeMap<String, String> {
    files
        .into_iter()
        .map(|(p, b)| (p.to_string(), super::update::sha256_hex(b)))
        .collect()
}

/// Changes the record of the project at `root` (a new one when there is none).
pub fn update_record(root: &Path, change: impl FnOnce(&mut Record)) -> anyhow::Result<()> {
    let mut r = load_record(root).unwrap_or_default();
    change(&mut r);
    save_record(root, r)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_is_for_one_root_and_one_hash() {
        let k = Key(vec![7; KEY_LEN]);
        let a = Path::new("/nonexistent/a");
        let b = Path::new("/nonexistent/b");
        let m = approval_mac(&k, a, "h1");
        assert!(approval_holds(&k, a, "h1", &m));
        assert!(!approval_holds(&k, b, "h1", &m));
        assert!(!approval_holds(&k, a, "h2", &m));
        assert!(!approval_holds(&Key(vec![8; KEY_LEN]), a, "h1", &m));
        assert!(!approval_holds(&k, a, "h1", ""));
        assert!(!approval_holds(&k, a, "h1", &m[..63]));
    }
}
