//! #741: the key only the host keeps, and what sgw signs with it.
//!
//! Everything in a project (sgw.toml, the compose files, the gateway's data volume) is in reach
//! of dev: the workspace is mounted into it, and a Dev Containers Rebuild runs compose.local.yml
//! without sgw. What sgw must be able to trust later is therefore signed with a key that never
//! leaves the host, made the first time it is needed and mounted nowhere:
//!
//! - on macOS, in the login Keychain (#768), written and read by `/usr/bin/security` (the tool
//!   `sgw unlock` reads the store's passphrase with): the item trusts that Apple-signed binary,
//!   so a new build of sgw is not asked about. dev runs privileged and is expected to reach the
//!   /Users share through Docker Desktop's VM, so a file under `~/.config` would be in its reach. A key file there
//!   is never used: dev could have put it there. A Keychain that does not answer (locked, an
//!   SSH session that cannot ask) stops the command: the key is never put in a file instead
//! - elsewhere, `~/.config/sgw/approvals.key` (`$XDG_CONFIG_HOME/sgw/` when set), mode 0600
//!
//! - an approval of compose settings is the hash of the settings, signed for the project's root
//!   on this host (`approval_mac`); a row in the gateway's database without that signature is no
//!   approval, whichever volume it was read from
//! - the record of the files sgw wrote for a project (`Record`), kept beside the key by the
//!   project's root, and signed: what was confirmed on this host is compared with it, not with
//!   files dev can write to match (sgw.toml is the project's: dev can rewrite it together with
//!   devcontainer.json, and an older signed copy of it could be put back)
//! - #818: the record is a file in the home, which a privileged dev can write on Docker Desktop:
//!   it could put back an older copy sgw signed (undo a `sgw plugin remove`, say). Each save
//!   counts one more (`Record::seq`), and on macOS the newest count is kept in the login
//!   Keychain as well, out of dev's reach: a record below it, or none where it says there was
//!   one, is not believed, and only `sgw record reset` on the host starts the record over. Off
//!   macOS the key is a file beside the records: whatever can put a record back can sign one,
//!   so there is nothing a count would add

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::i18n::tf;

const KEY_FILE: &str = "approvals.key";
/// The Keychain item the key is kept in on macOS: no space in either, as `security -i` splits
/// its line on them. Not the passphrase's service (`sekimore-gw`), whose accounts are projects
pub const KEYCHAIN_SERVICE: &str = "sekimore-gw-approvals";
pub const KEYCHAIN_ACCOUNT: &str = "approvals-key";
/// By its path: a directory on PATH can be one of the home's, which dev can write
pub(super) const SECURITY: &str = "/usr/bin/security";
/// The keychain named on every call: the search list is a preference under `~/Library`, which
/// dev can write, and a keychain of its own put first there would answer instead
pub(super) const LOGIN_KEYCHAIN: &str = "login.keychain";
/// `security`'s exit for errSecItemNotFound (-25300, its low byte): the only answer that says
/// there is no key. Any other failure is a Keychain that did not answer
pub(super) const SECURITY_NOT_FOUND: i32 = 44;
/// #818: the Keychain items that hold, one per project (the account is its record's id), the
/// newest count sgw saved its record with. No space in either, as for the key
pub const RECORDS_SERVICE: &str = "sekimore-gw-records";
const RECORDS_DIR: &str = "projects";
const KEY_LEN: usize = 32;

/// sgw's directory on the host: `$XDG_CONFIG_HOME/sgw`, else `~/.config/sgw`.
pub fn config_dir() -> Option<PathBuf> {
    // the unit tests that write a template keep the key and records of their own, never the
    // real home's, and no test sees another's
    #[cfg(test)]
    {
        thread_local! {
            static DIR: tempfile::TempDir = tempfile::tempdir().expect("a directory for the test");
        }
        return Some(DIR.with(|d| d.path().join("sgw")));
    }
    #[allow(unreachable_code)]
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

/// Where this host keeps its key.
enum Store {
    File,
    /// The macOS Keychain, through this `security`
    Keychain(PathBuf),
}

fn store() -> Store {
    // the unit tests that write a template never reach a Mac's login Keychain
    if cfg!(test) {
        return Store::File;
    }
    // the tests choose: a fake `security` on PATH, or the file, never the real login Keychain
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os("SGW_TEST_KEYSTORE") {
        return if v == "keychain" {
            Store::Keychain(PathBuf::from("security"))
        } else {
            Store::File
        };
    }
    if cfg!(target_os = "macos") {
        Store::Keychain(PathBuf::from(SECURITY))
    } else {
        Store::File
    }
}

/// The host's key; made when there is none and `create`. None: there is none yet.
pub fn key(root: &Path, create: bool) -> anyhow::Result<Option<Key>> {
    let dir = safe_dir(root)?;
    let path = dir.join(KEY_FILE);
    refuse_link(&dir)?;
    match store() {
        Store::File => file_key(&dir, &path, create),
        Store::Keychain(program) => {
            // #793: one run reads the Keychain once. A build without a Team ID is asked about at
            // every read, and a restart checks compose approvals, the record and the
            // configuration: the key, once read or made, is kept for the rest of the run
            static READ: std::sync::Mutex<Option<(PathBuf, Zeroizing<Vec<u8>>)>> =
                std::sync::Mutex::new(None);
            let mut kept = READ.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((p, k)) = kept.as_ref() {
                if *p == program {
                    return Ok(Some(Key(k.to_vec())));
                }
            }
            let k = keychain_key(
                &|args: &[&str], input: Option<&[u8]>| security(&program, args, input),
                &path,
                create,
            )?;
            if let Some(k) = &k {
                *kept = Some((program, Zeroizing::new(k.0.clone())));
            }
            Ok(k)
        }
    }
}

/// The key file at `path`. None: there is none.
fn read_key_file(path: &Path) -> anyhow::Result<Option<Key>> {
    refuse_link(path)?;
    // a FIFO or a device there is never opened: it would hang
    if std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_file() || m.len() != KEY_LEN as u64) {
        bail!(
            "{} is not a key of sgw's ({KEY_LEN} bytes): move it away, and approve again",
            path.display()
        );
    }
    match std::fs::read(path) {
        Ok(k) if k.len() == KEY_LEN => Ok(Some(Key(k))),
        Ok(_) => bail!(
            "{} is not a key of sgw's ({KEY_LEN} bytes): move it away, and approve again",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// The key in a file of its own (0600), off macOS.
fn file_key(dir: &Path, path: &Path, create: bool) -> anyhow::Result<Option<Key>> {
    if let Some(k) = read_key_file(path)? {
        return Ok(Some(k));
    }
    if !create {
        return Ok(None);
    }
    make_dir(dir)?;
    let k = new_key()?;
    // written whole beside it, then linked in: a key is never seen half written
    let tmp = private_tmp(path, &k.0)?;
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(Some(k)),
        // another sgw made it first: that one is the key
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => file_key(dir, path, false),
        Err(e) => Err(e).with_context(|| format!("create {}", path.display())),
    }
}

fn new_key() -> anyhow::Result<Key> {
    let mut k = vec![0u8; KEY_LEN];
    getrandom::fill(&mut k).map_err(|e| anyhow::anyhow!("random bytes for the key: {e}"))?;
    Ok(Key(k))
}

/// What `security` answered.
pub(super) struct Answer {
    /// None: ended by a signal
    pub(super) code: Option<i32>,
    pub(super) out: Zeroizing<String>,
    pub(super) err: String,
}

/// Runs `security` with `args`, `input` down its stdin (never in argv, which `ps` shows).
pub(super) fn security(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
) -> std::io::Result<Answer> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // a failed write is still waited for (no child left behind); the read back judges it
        let _ = stdin.write_all(input);
    }
    let o = child.wait_with_output()?;
    Ok(Answer {
        code: o.status.code(),
        out: Zeroizing::new(String::from_utf8_lossy(&o.stdout).into_owned()),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    })
}

/// The last line `security` said on stderr, else its exit.
pub(super) fn said(a: &Answer) -> String {
    a.err
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| match a.code {
            Some(c) => format!("security exited {c}"),
            None => "security was killed".to_string(),
        })
}

fn unavailable(error: &str) -> anyhow::Error {
    anyhow::anyhow!(tf("sgw.hostkey.keychain_unavailable", &[("error", error)]))
}

/// Runs `security` with these arguments and this stdin.
type Run<'a> = &'a dyn Fn(&[&str], Option<&[u8]>) -> std::io::Result<Answer>;

/// The key in the Keychain; None when the Keychain says it has none. Anything else it answers
/// (locked, no way to ask, `security` missing) is an error, never "none": "none" would make a
/// new key.
fn keychain_read(run: Run) -> anyhow::Result<Option<Key>> {
    let a = run(
        &[
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
            LOGIN_KEYCHAIN,
        ],
        None,
    )
    .map_err(|e| unavailable(&format!("security: {e}")))?;
    match a.code {
        Some(0) => {}
        Some(SECURITY_NOT_FOUND) => return Ok(None),
        _ => return Err(unavailable(&said(&a))),
    }
    let bad = || {
        anyhow::anyhow!(tf(
            "sgw.hostkey.keychain_bad",
            &[("service", KEYCHAIN_SERVICE), ("account", KEYCHAIN_ACCOUNT)]
        ))
    };
    let bytes = Zeroizing::new(hex::decode(a.out.trim()).map_err(|_| bad())?);
    if bytes.len() != KEY_LEN {
        return Err(bad());
    }
    Ok(Some(Key(bytes.to_vec())))
}

/// Adds the key to the Keychain, the command on `security -i`'s stdin. Never `-U`: an item
/// already there is not replaced. Returns what it said, for when the read back finds nothing.
fn keychain_add(run: Run, k: &Key) -> anyhow::Result<String> {
    let line = Zeroizing::new(format!(
        "add-generic-password -s {KEYCHAIN_SERVICE} -a {KEYCHAIN_ACCOUNT} -T {SECURITY} -w {} {LOGIN_KEYCHAIN}\n",
        hex::encode(&k.0)
    ));
    let a =
        run(&["-i"], Some(line.as_bytes())).map_err(|e| unavailable(&format!("security: {e}")))?;
    Ok(said(&a))
}

/// The key in the Keychain (#768), made there when there is none and `create`. A file at the
/// old path is never read: dev can write the home, so it may be dev's; it is said once to be
/// unused, and left for the person to delete.
fn keychain_key(run: Run, file: &Path, create: bool) -> anyhow::Result<Option<Key>> {
    if std::fs::symlink_metadata(file).is_ok() {
        file_unused(file);
    }
    if let Some(k) = keychain_read(run)? {
        return Ok(Some(k));
    }
    if !create {
        return Ok(None);
    }
    let added = keychain_add(run, &new_key()?)?;
    // another sgw may have put one there first: whichever the Keychain gives back is the key
    match keychain_read(run)? {
        Some(held) => Ok(Some(held)),
        None => bail!(tf("sgw.hostkey.keychain_not_stored", &[("error", &added)])),
    }
}

/// Said once a run: one command asks for the key several times.
fn file_unused(file: &Path) {
    static SAID: std::sync::Once = std::sync::Once::new();
    SAID.call_once(|| {
        eprintln!(
            "{}",
            tf(
                "sgw.hostkey.file_unused",
                &[("file", &file.display().to_string())]
            )
        )
    });
}

/// `content` in a new file (0600) beside `path`, by a name of this process's.
fn private_tmp(path: &Path, content: &[u8]) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // and of this call's: two threads of one sgw (or of the tests) must not take each other's
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{name}.{}.{seq}.new", std::process::id()));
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

/// #793: the signature of a configuration approved for `root` as `version`, its text's sha256.
/// The version is signed too: an older approved row put back as the newest does not hold as it.
pub fn config_mac(key: &Key, root: &Path, version: i64, sha256: &str) -> String {
    key.mac(&[
        b"sgw-config-v1",
        root_id(root).as_bytes(),
        version.to_string().as_bytes(),
        sha256.as_bytes(),
    ])
}

/// `mac` is `config_mac` of `version` and `sha256` for `root`, compared in constant time.
pub fn config_holds(key: &Key, root: &Path, version: i64, sha256: &str, mac: &str) -> bool {
    let want = config_mac(key, root, version, sha256);
    want.len() == mac.len()
        && want
            .bytes()
            .zip(mac.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// #793: the configuration last approved for a project on this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedConfig {
    pub version: i64,
    pub sha256: String,
}

/// What sgw wrote for a project on this host, and what the person confirmed there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The project's root, as the record is filed by
    pub root: String,
    /// #818: one more at each save. On macOS the newest is kept in the Keychain too: a record
    /// below it is an older copy put back. Left out when 0, so a record from before is signed
    /// as it was
    #[serde(default, skip_serializing_if = "is_zero")]
    pub seq: u64,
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
    /// #793: the configuration last approved here. The gateway's newest version must be this
    /// one: an older approved one put back is not. Left out when none, so a record from before
    /// is signed as it was
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ApprovedConfig>,
    /// #806: the volumes another compose project made that the person said are this project's
    /// (`sgw volumes adopt`), each with the project its label named then. Left out when none, so
    /// a record from before is signed as it was
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub adopted_volumes: BTreeMap<String, String>,
    /// #807: the `DEVCONTAINER_ID` `sgw init` wrote into a new `.env`, held for the project until
    /// its first start records `devcontainer_id`: another directory's `sgw init` is refused it.
    /// Not the id sgw's files are read with (`.env` may still be changed before the first start).
    /// Left out when none, so a record from before is signed as it was
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_id: Option<String>,
    /// #743: the plugins the person installed here (`sgw plugin install`), instance →
    /// `<plugin>@<version>`: what sgw's plugins compose file is compared with (the baseline of
    /// #741), never sgw.toml's `[plugins]`, which dev can write. Left out when none, so a record
    /// from before is signed as it was
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub plugins: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    record: Record,
    mac: String,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// The id a project's record is filed by: its file's name, and its count's Keychain account.
fn record_id(root: &Path) -> String {
    let id = crate::gateway::approvals::hash_of(&[root_id(root)]);
    id.get(..32).unwrap_or(&id).to_string()
}

fn record_path(dir: &Path, root: &Path) -> PathBuf {
    dir.join(RECORDS_DIR)
        .join(format!("{}.json", record_id(root)))
}

fn record_mac(key: &Key, r: &Record) -> anyhow::Result<String> {
    Ok(key.mac(&[b"sgw-record-v1", serde_json::to_string(r)?.as_bytes()]))
}

/// The file the record of the project at `root` is kept in on this host, to name in a message.
pub fn record_file(root: &Path) -> Option<PathBuf> {
    safe_dir(root).ok().map(|dir| record_path(&dir, root))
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
    /// Not to be believed, for a reason only the host can settle (the words say which): the
    /// Keychain did not answer, or (#818) the record is older than the one sgw last saved here,
    /// or is gone or unsigned where sgw saved one
    Unread(String),
    Good(Record),
}

/// The record of the project at `root`, said apart from a record that does not hold.
pub fn record_state(root: &Path) -> RecordState {
    state(root, false)
}

/// `record_state`; `locked`: the caller holds the record's lock (`update_record`).
fn state(root: &Path, locked: bool) -> RecordState {
    // a directory sgw cannot keep its records in says nothing of whether one was kept
    let dir = match safe_dir(root) {
        Ok(d) => d,
        Err(e) => return RecordState::Unread(format!("{e:#}")),
    };
    let path = record_path(&dir, root);
    // #818: the newest count sgw saved the record with (macOS), asked first: a record that is
    // not there may have been deleted
    let newest = match newest_seq(root) {
        Ok(n) => n,
        Err(e) => return RecordState::Unread(format!("{e:#}")),
    };
    let said = |key: &str, seq: u64, n: u64| {
        RecordState::Unread(tf(
            key,
            &[
                ("file", &path.display().to_string()),
                ("seq", &seq.to_string()),
                ("newest", &n.to_string()),
            ],
        ))
    };
    if std::fs::symlink_metadata(&path).is_err() {
        return match newest {
            Some(n) => said("sgw.hostkey.record_missing", 0, n.seq),
            None => RecordState::None,
        };
    }
    let key = match key(root, false) {
        Ok(Some(k)) => k,
        Ok(None) => {
            return match newest {
                Some(n) => said("sgw.hostkey.record_unsigned", 0, n.seq),
                None => RecordState::Bad,
            }
        }
        // a Keychain that did not answer says nothing of the record
        Err(e) => return RecordState::Unread(format!("{e:#}")),
    };
    let Some((r, mac)) = signed_mac(&key, path.as_path()).filter(|(r, _)| r.root == root_id(root))
    else {
        // sgw saved one: what is there now is not started over from
        return match newest {
            Some(n) => said("sgw.hostkey.record_unsigned", 0, n.seq),
            None => RecordState::Bad,
        };
    };
    // one above is a save whose count the Keychain did not keep: the count is put there now,
    // or the record it was saved over could be put back and match it
    let newest = if r.seq > newest.as_ref().map_or(0, |n| n.seq) {
        match catch_up(root, locked, r.seq, &mac) {
            Ok(n) => Some(n),
            Err(e) => return RecordState::Unread(format!("{e:#}")),
        }
    } else {
        newest
    };
    match newest {
        Some(n) if r.seq < n.seq => said("sgw.hostkey.record_stale", r.seq, n.seq),
        // the same count, another record: one saved when the Keychain did not keep its count,
        // then saved over
        Some(n) if r.seq == n.seq && !mac.starts_with(&n.mac) => {
            said("sgw.hostkey.record_other", r.seq, n.seq)
        }
        _ => RecordState::Good(r),
    }
}

/// #818: the Keychain's count brought up to a record's `seq` (signed `mac`), under the record's
/// lock (taken unless `locked`), read again first: never lowered. Returns what it holds.
fn catch_up(root: &Path, locked: bool, seq: u64, mac: &str) -> anyhow::Result<Newest> {
    let _lock = if locked {
        None
    } else {
        Some(lock_record(root)?)
    };
    forget_newest(root);
    match newest_seq(root)? {
        Some(held) if held.seq >= seq => Ok(held),
        _ => set_newest(root, Newest::of(seq, mac)),
    }
}

fn signed_record(key: &Key, root: &Path, path: &Path) -> Option<Record> {
    signed_any(key, path).filter(|r| r.root == root_id(root))
}

/// The record in the file at `path` when this host's key signed it, whichever root it is of.
fn signed_any(key: &Key, path: &Path) -> Option<Record> {
    signed_mac(key, path).map(|(r, _)| r)
}

/// `signed_any`, with the record's signature.
fn signed_mac(key: &Key, path: &Path) -> Option<(Record, String)> {
    refuse_link(path).ok()?;
    let text = std::fs::read_to_string(path).ok()?;
    let s: Signed = serde_json::from_str(&text).ok()?;
    let want = record_mac(key, &s.record).ok()?;
    let same = want.len() == s.mac.len()
        && want
            .bytes()
            .zip(s.mac.bytes())
            .fold(0u8, |a, (x, y)| a | (x ^ y))
            == 0;
    same.then_some((s.record, s.mac))
}

/// Another project on this host that holds a `DEVCONTAINER_ID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    pub root: String,
    /// Its directory is not there any more. Only a started project is then listed: its volumes
    /// may still be there, named by the id
    pub gone: bool,
}

/// #776: the other projects this host recorded with `DEVCONTAINER_ID` `id`: their volumes are
/// named by it. A project not started yet counts by the id `sgw init` reserved for it (#807), and
/// not at all once its directory is gone (it made no volumes); a started one counts by the id it
/// was started with only, its directory gone or not. The ones still there first. Only records
/// signed with this host's key count; none is made. #811: a key that cannot be read (the
/// Keychain did not answer) is an error, never "no other project": the name would be given out
/// unchecked. No key yet is no record signed with it.
pub fn roots_with_id(root: &Path, id: &str) -> anyhow::Result<Vec<Holder>> {
    let Ok(dir) = safe_dir(root) else {
        return Ok(Vec::new());
    };
    let Ok(entries) = std::fs::read_dir(dir.join(RECORDS_DIR)) else {
        return Ok(Vec::new());
    };
    let Some(key) = key(root, false)? else {
        return Ok(Vec::new());
    };
    let me = root_id(root);
    let mut out: Vec<Holder> = entries
        .flatten()
        .filter_map(|e| signed_any(&key, &e.path()))
        .filter(|r| {
            r.devcontainer_id.as_deref().or(r.reserved_id.as_deref()) == Some(id) && r.root != me
        })
        .filter_map(|r| {
            let gone = gone(&r.root);
            (r.devcontainer_id.is_some() || !gone).then_some(Holder { root: r.root, gone })
        })
        .collect();
    out.sort_by(|a, b| (a.gone, &a.root).cmp(&(b.gone, &b.root)));
    Ok(out)
}

/// #807: an exclusive lock on this host's records, held while the returned file is open: two
/// `sgw init`s (or an init and a first start, #812) at once must not both find a name free and
/// both take it.
pub fn lock_records(root: &Path) -> anyhow::Result<std::fs::File> {
    let dir = safe_dir(root)?;
    make_dir(&dir)?;
    lock_at(
        &dir.join(".records.lock"),
        Some(&crate::i18n::t("sgw.init.waiting_for_lock")),
    )
}

/// #818: an exclusive lock on the record of the project at `root`, from its read to its save:
/// two sgw saving it at once must not both count from the same number. Not `lock_records`,
/// which `sgw init` holds while it saves.
fn lock_record(root: &Path) -> anyhow::Result<std::fs::File> {
    // beside the records, not among them
    let dir = safe_dir(root)?;
    make_dir(&dir)?;
    lock_at(
        &dir.join(format!(".record-{}.lock", record_id(root))),
        Some(&crate::i18n::t("sgw.hostkey.record_waiting")),
    )
}

/// An exclusive lock on the file at `path`, made if need be; `waiting` is said when another
/// holds it.
fn lock_at(path: &Path, waiting: Option<&str>) -> anyhow::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    refuse_link(path)?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    match f.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            if let Some(w) = waiting {
                eprintln!("{w}");
            }
            f.lock()
                .with_context(|| format!("lock {}", path.display()))?;
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(e).with_context(|| format!("lock {}", path.display()))
        }
    }
    Ok(f)
}

/// The project's directory is not there, or is not a directory. A directory that cannot be read
/// (permissions, an I/O error) is not gone: its name stays held.
fn gone(root: &str) -> bool {
    use std::io::ErrorKind;
    match std::fs::metadata(root) {
        Ok(m) => !m.is_dir(),
        Err(e) => matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

/// Keeps `r` as the record of the project at `root`, signed (the key is made if need be); the
/// record's lock held, and the Keychain's count read under it (#818). The count is one above both
/// the record's and the Keychain's; the file is saved first, then the count: a count the
/// Keychain did not keep fails the command, and the record as saved is caught up to at its next
/// read.
fn save_locked(root: &Path, mut r: Record) -> anyhow::Result<()> {
    let key = key(root, true)?.context("no key")?;
    let dir = safe_dir(root)?;
    let path = record_path(&dir, root);
    make_dir(path.parent().unwrap_or(&dir))?;
    r.root = root_id(root);
    r.seq = r
        .seq
        .max(newest_seq(root)?.map_or(0, |n| n.seq))
        .saturating_add(1);
    let seq = r.seq;
    let mac = record_mac(&key, &r)?;
    let newest = Newest::of(seq, &mac);
    let text = serde_json::to_string_pretty(&Signed { record: r, mac })?;
    refuse_link(&path)?;
    let tmp = private_tmp(&path, text.as_bytes())?;
    std::fs::rename(&tmp, &path).with_context(|| format!("rename to {}", path.display()))?;
    set_newest(root, newest).map(|_| ())
}

/// #818: whether this host has anything of the project at `root` to start over: a record file,
/// or a count in the Keychain.
pub fn resettable(root: &Path) -> anyhow::Result<bool> {
    let dir = safe_dir(root)?;
    if std::fs::symlink_metadata(record_path(&dir, root)).is_ok() {
        return Ok(true);
    }
    Ok(newest_seq(root)?.is_some())
}

/// #818: `sgw record reset`: the record of the project at `root` started over, counted above every
/// record sgw saved for it here: none of them is believed afterwards. Only the project's name
/// (the id it was started with, or the one `sgw init` reserved) is kept, from a record there that
/// this host's key signed for this project; the rest is confirmed again (`sgw update --apply`,
/// `sgw plugin install`, `sgw volumes adopt`).
pub fn reset_record(root: &Path) -> anyhow::Result<()> {
    let _lock = lock_record(root)?;
    forget_newest(root);
    if !resettable(root)? {
        bail!(tf(
            "sgw.record.nothing_to_reset",
            &[("root", &root.display().to_string())]
        ));
    }
    let dir = safe_dir(root)?;
    let there = key(root, false)?.and_then(|k| signed_record(&k, root, &record_path(&dir, root)));
    // counted from now (in milliseconds), and above the record there: a copy saved while the
    // Keychain did not keep its count, kept away by dev, is below it too
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let (seq, devcontainer_id, reserved_id) = match there {
        Some(r) => (r.seq.max(now), r.devcontainer_id, r.reserved_id),
        None => (now, None, None),
    };
    save_locked(
        root,
        Record {
            seq,
            devcontainer_id,
            reserved_id,
            ..Record::default()
        },
    )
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
    let _lock = lock_record(root)?;
    let (mut r, was) = match state(root, true) {
        RecordState::Good(r) => (r.clone(), Some(r)),
        // not written over a record that could not be checked
        RecordState::Unread(e) => bail!(e),
        RecordState::None | RecordState::Bad => (Record::default(), None),
    };
    change(&mut r);
    // a change that changes nothing saves nothing: the count, and the Keychain, stay as they are
    if was.as_ref() == Some(&r) {
        return Ok(());
    }
    // the count read again under the lock: another sgw may have saved since this run read it,
    // and a record put back since would be saved over as if it were the newest
    forget_newest(root);
    if newest_seq(root)?.is_some_and(|n| was.as_ref().map_or(0, |w| w.seq) < n.seq) {
        match state(root, true) {
            RecordState::Unread(e) => bail!(e),
            _ => bail!(crate::i18n::t("sgw.hostkey.record_changed")),
        }
    }
    save_locked(root, r)
}

/// #818: what the Keychain keeps of a project's newest record: its count, and the head of its
/// signature, so another record of the same count is told apart.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Newest {
    seq: u64,
    mac: String,
}

/// Hex digits of the record's signature the Keychain keeps.
const MAC_KEPT: usize = 16;

impl Newest {
    fn of(seq: u64, mac: &str) -> Newest {
        Newest {
            seq,
            mac: mac.get(..MAC_KEPT).unwrap_or(mac).to_string(),
        }
    }

    /// As the Keychain item holds it: `<count>:<head of the signature>` (no space: `security
    /// -i` splits its line on them).
    fn value(&self) -> String {
        format!("{}:{}", self.seq, self.mac)
    }

    fn parse(text: &str) -> Option<Newest> {
        let (seq, mac) = text.split_once(':')?;
        let seq = seq.parse::<u64>().ok().filter(|n| *n > 0)?;
        (mac.len() == MAC_KEPT && mac.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Newest {
            seq,
            mac: mac.to_string(),
        })
    }
}

/// #818: what the Keychain keeps of the newest record of the project at `root`: read once a run
/// (as the key is), and again where `forget_newest` says. None off macOS, and before the first
/// save.
fn newest_seq(root: &Path) -> anyhow::Result<Option<Newest>> {
    let Store::Keychain(program) = store() else {
        return Ok(None);
    };
    let id = record_id(root);
    let mut seen = newest_seen();
    if let Some(n) = seen.get(&(program.clone(), id.clone())) {
        return Ok(n.clone());
    }
    let n = keychain_seq(
        &|args: &[&str], input: Option<&[u8]>| security(&program, args, input),
        &id,
    )?;
    seen.insert((program, id), n.clone());
    Ok(n)
}

/// #818: `newest` kept in the Keychain for the project at `root`. The caller holds the record's
/// lock and read the count under it: none above `newest` is written over.
fn set_newest(root: &Path, newest: Newest) -> anyhow::Result<Newest> {
    let Store::Keychain(program) = store() else {
        return Ok(newest);
    };
    let id = record_id(root);
    keychain_set_seq(
        &|args: &[&str], input: Option<&[u8]>| security(&program, args, input),
        &id,
        &newest,
    )?;
    newest_seen().insert((program, id), Some(newest.clone()));
    Ok(newest)
}

/// #818: the count this run read for the project at `root` is read again at the next ask.
fn forget_newest(root: &Path) {
    let id = record_id(root);
    newest_seen().retain(|(_, i), _| *i != id);
}

type Seen = BTreeMap<(PathBuf, String), Option<Newest>>;

/// The counts this run read or wrote, by `security` and record id.
fn newest_seen() -> std::sync::MutexGuard<'static, Seen> {
    static SEEN: std::sync::Mutex<Seen> = std::sync::Mutex::new(BTreeMap::new());
    SEEN.lock().unwrap_or_else(|e| e.into_inner())
}

/// #818: what the Keychain keeps for the record `id`; None when it holds nothing. Anything else
/// it answers is an error, never "none": "none" would believe any record.
fn keychain_seq(run: Run, id: &str) -> anyhow::Result<Option<Newest>> {
    let unavailable =
        |error: &str| anyhow::anyhow!(tf("sgw.hostkey.seq_unavailable", &[("error", error)]));
    let a = run(
        &[
            "find-generic-password",
            "-s",
            RECORDS_SERVICE,
            "-a",
            id,
            "-w",
            LOGIN_KEYCHAIN,
        ],
        None,
    )
    .map_err(|e| unavailable(&format!("security: {e}")))?;
    match a.code {
        Some(0) => {}
        Some(SECURITY_NOT_FOUND) => return Ok(None),
        _ => return Err(unavailable(&said(&a))),
    }
    match Newest::parse(a.out.trim()) {
        Some(n) => Ok(Some(n)),
        None => bail!(tf(
            "sgw.hostkey.seq_bad",
            &[("service", RECORDS_SERVICE), ("account", id)]
        )),
    }
}

/// #818: keeps `newest` as what the Keychain holds for the record `id` (`-U`: the item is
/// replaced), down `security -i`'s stdin, and reads it back: `-i` says nothing by its exit.
fn keychain_set_seq(run: Run, id: &str, newest: &Newest) -> anyhow::Result<()> {
    let line = format!(
        "add-generic-password -U -s {RECORDS_SERVICE} -a {id} -T {SECURITY} -w {} {LOGIN_KEYCHAIN}\n",
        newest.value()
    );
    let not_kept =
        |error: &str| anyhow::anyhow!(tf("sgw.hostkey.seq_not_stored", &[("error", error)]));
    let a = run(&["-i"], Some(line.as_bytes())).map_err(|e| not_kept(&format!("security: {e}")))?;
    match keychain_seq(run, id)? {
        Some(n) if n == *newest => Ok(()),
        _ => Err(not_kept(&said(&a))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_configuration_signature_is_for_one_root_version_and_text() {
        let k = Key(vec![7; KEY_LEN]);
        let a = Path::new("/nonexistent/a");
        let m = config_mac(&k, a, 2, "s");
        assert!(config_holds(&k, a, 2, "s", &m));
        assert!(!config_holds(&k, a, 1, "s", &m));
        assert!(!config_holds(&k, a, 2, "t", &m));
        assert!(!config_holds(&k, Path::new("/nonexistent/b"), 2, "s", &m));
        // not a compose approval of the same text
        assert!(!approval_holds(&k, a, "s", &m));
    }

    #[test]
    fn a_record_from_before_793_is_signed_as_it_was() {
        let r = Record {
            root: "/r".into(),
            ..Record::default()
        };
        assert!(!serde_json::to_string(&r).unwrap().contains("config"));
        assert!(!serde_json::to_string(&r).unwrap().contains("adopted"));
        assert!(!serde_json::to_string(&r).unwrap().contains("reserved"));
        assert!(!serde_json::to_string(&r).unwrap().contains("plugins"));
        assert!(!serde_json::to_string(&r).unwrap().contains("seq"));
    }

    #[test]
    fn a_project_is_gone_only_when_its_directory_is_not_there() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let s = |p: &Path| p.display().to_string();
        let dir = tmp.path().join("p");
        std::fs::create_dir(&dir).unwrap();
        assert!(!gone(&s(&dir)));
        assert!(gone(&s(&tmp.path().join("missing"))));
        let file = tmp.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(gone(&s(&file)));
        assert!(gone(&s(&file.join("under"))));
        // a parent that cannot be searched says nothing of the directory (root reads it anyway)
        let locked = tmp.path().join("locked");
        std::fs::create_dir_all(locked.join("p")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(!gone(&s(&locked.join("p"))));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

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

    /// A Keychain as `security` answers (#768). The shapes are from memory of macOS's
    /// `security`, not taken off a Mac: exit 44 and "could not be found" for no item, 36 and
    /// "User interaction is not allowed" for a locked Keychain with no way to ask (SSH), 45 for
    /// an item already there; `-w` prints the password and a newline.
    #[derive(Default)]
    struct FakeKeychain {
        held: std::cell::RefCell<Option<String>>,
        locked: bool,
        /// the add is taken, and nothing is kept (a Keychain that drops it)
        drops: bool,
        argv: std::cell::RefCell<Vec<String>>,
    }

    impl FakeKeychain {
        fn run(&self, args: &[&str], input: Option<&[u8]>) -> std::io::Result<Answer> {
            self.argv.borrow_mut().push(args.join(" "));
            let answer = |code: i32, out: &str, err: &str| Answer {
                code: Some(code),
                out: Zeroizing::new(out.to_string()),
                err: err.to_string(),
            };
            if self.locked {
                return Ok(answer(
                    36,
                    "",
                    "security: SecKeychainSearchCopyNext: User interaction is not allowed.\n",
                ));
            }
            match args {
                ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w", LOGIN_KEYCHAIN] => {
                    Ok(match self.held.borrow().as_ref() {
                        Some(v) => answer(0, &format!("{v}\n"), ""),
                        None => answer(
                            44,
                            "",
                            "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n",
                        ),
                    })
                }
                ["-i"] => {
                    let line = String::from_utf8(input.unwrap().to_vec()).unwrap();
                    let words: Vec<&str> = line.split_whitespace().collect();
                    assert_eq!(
                        words[..5],
                        ["add-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT]
                    );
                    assert_eq!(words[5..8], ["-T", "/usr/bin/security", "-w"]);
                    assert_eq!(words[9..], [LOGIN_KEYCHAIN]);
                    assert!(!words.contains(&"-U"), "an item there is never replaced");
                    if self.held.borrow().is_some() {
                        return Ok(answer(
                            0,
                            "security> ",
                            "security: SecKeychainItemCreateFromContent (<default>): The specified item already exists in the keychain.\n",
                        ));
                    }
                    if !self.drops {
                        *self.held.borrow_mut() = Some(words[8].to_string());
                    }
                    Ok(answer(0, "security> ", ""))
                }
                _ => panic!("unexpected security {args:?}"),
            }
        }
    }

    fn with<'a>(
        kc: &'a FakeKeychain,
    ) -> impl Fn(&[&str], Option<&[u8]>) -> std::io::Result<Answer> + 'a {
        move |a, i| kc.run(a, i)
    }

    #[test]
    fn a_key_is_made_in_the_keychain_and_never_in_argv_or_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(KEY_FILE);
        let kc = FakeKeychain::default();
        assert!(keychain_key(&with(&kc), &file, false).unwrap().is_none());
        assert!(kc.held.borrow().is_none(), "a read makes nothing");
        let k = keychain_key(&with(&kc), &file, true).unwrap().unwrap();
        assert_eq!(
            kc.held.borrow().as_deref(),
            Some(hex::encode(&k.0).as_str())
        );
        assert!(!file.exists());
        let again = keychain_key(&with(&kc), &file, true).unwrap().unwrap();
        assert_eq!(again.0, k.0);
        let hexkey = hex::encode(&k.0);
        assert!(kc.argv.borrow().iter().all(|a| !a.contains(&hexkey)));
    }

    /// A file at the old path is never read, whatever it holds and whether the Keychain has a
    /// key yet: dev can write the home on macOS.
    #[test]
    fn a_key_file_on_macos_is_never_taken_nor_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(KEY_FILE);
        std::fs::write(&file, [9u8; KEY_LEN]).unwrap();
        let kc = FakeKeychain::default();
        // no item yet: a read finds none, and does not take the file
        assert!(keychain_key(&with(&kc), &file, false).unwrap().is_none());
        assert!(kc.held.borrow().is_none());
        // made new
        let k = keychain_key(&with(&kc), &file, true).unwrap().unwrap();
        assert_ne!(k.0, vec![9u8; KEY_LEN]);
        assert_eq!(
            kc.held.borrow().as_deref(),
            Some(hex::encode(&k.0).as_str())
        );
        assert_eq!(std::fs::read(&file).unwrap(), vec![9u8; KEY_LEN], "left");
        // not a key, a link, a FIFO (never opened: it would hang): the Keychain's key, nothing
        // stops
        std::fs::write(&file, b"short").unwrap();
        assert_eq!(
            keychain_key(&with(&kc), &file, true).unwrap().unwrap().0,
            k.0
        );
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &file).unwrap();
        assert_eq!(
            keychain_key(&with(&kc), &file, true).unwrap().unwrap().0,
            k.0
        );
        std::fs::remove_file(&file).unwrap();
        let c = std::ffi::CString::new(file.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a plain mkfifo on a path of the test's own
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(
            keychain_key(&with(&kc), &file, true).unwrap().unwrap().0,
            k.0
        );
    }

    /// Two sgw making the key at once: the one the Keychain kept is the key for both.
    #[test]
    fn the_key_the_keychain_kept_first_is_the_key() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(KEY_FILE);
        let kc = FakeKeychain::default();
        let first = hex::encode([5u8; KEY_LEN]);
        // the other sgw's add lands between this one's read and its add
        let raced = std::cell::Cell::new(false);
        let run = |a: &[&str], i: Option<&[u8]>| {
            if a == ["-i"] && !raced.replace(true) {
                *kc.held.borrow_mut() = Some(first.clone());
            }
            kc.run(a, i)
        };
        let k = keychain_key(&run, &file, true).unwrap().unwrap();
        assert_eq!(k.0, vec![5u8; KEY_LEN]);
        assert_eq!(kc.held.borrow().as_deref(), Some(first.as_str()));
    }

    #[test]
    fn a_keychain_that_does_not_answer_is_an_error_never_none_and_nothing_is_written() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(KEY_FILE);
        let kc = FakeKeychain {
            locked: true,
            ..Default::default()
        };
        for create in [false, true] {
            let e = keychain_key(&with(&kc), &file, create).err().unwrap();
            let e = format!("{e:#}");
            assert!(e.contains("User interaction is not allowed"), "{e}");
            assert!(e.contains("No key was put in a file"), "{e}");
        }
        assert!(!file.exists());
        assert!(kc.argv.borrow().iter().all(|a| a != "-i"), "nothing added");
        // a file at the old path stays as it is
        std::fs::write(&file, [3u8; KEY_LEN]).unwrap();
        assert!(keychain_key(&with(&kc), &file, false).is_err());
        assert!(file.exists());
        // no security at all: the same
        let missing = |_: &[&str], _: Option<&[u8]>| -> std::io::Result<Answer> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        };
        assert!(keychain_key(&missing, &file, true).is_err());
        // an exit that is not "not found" is not "none"
        let odd = |_: &[&str], _: Option<&[u8]>| -> std::io::Result<Answer> {
            Ok(Answer {
                code: Some(1),
                out: Zeroizing::new(String::new()),
                err: String::new(),
            })
        };
        let e = format!("{:#}", keychain_key(&odd, &file, true).err().unwrap());
        assert!(e.contains("security exited 1"), "{e}");
        assert!(file.exists());
    }

    #[test]
    fn a_keychain_that_drops_the_key_or_holds_another_thing_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(KEY_FILE);
        let kc = FakeKeychain {
            drops: true,
            ..Default::default()
        };
        let e = format!("{:#}", keychain_key(&with(&kc), &file, true).err().unwrap());
        assert!(e.contains("did not keep"), "{e}");
        let kc = FakeKeychain::default();
        *kc.held.borrow_mut() = Some("not hex".into());
        let e = format!("{:#}", keychain_key(&with(&kc), &file, true).err().unwrap());
        assert!(
            e.contains(
                "security delete-generic-password -s sekimore-gw-approvals -a approvals-key"
            ),
            "{e}"
        );
    }
}
