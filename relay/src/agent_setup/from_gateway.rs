//! #742: dev runs the gateway's `sgw-agent`, so the agent's command is always the gateway's
//! version, and a gateway update needs no base image rebuild.
//!
//! The gateway serves the binary beside its relay on the Web UI (`/api/agent`, the version, size,
//! sha256 and arch; `/api/agent/sgw-agent`, the file). `setup` (the base's own copy, which is the
//! bootstrap) fetches it, checks the size and hash against what the gateway published, runs it
//! for `--version` and compares, and installs it into a root-owned directory that comes before
//! `/usr/local/bin` on PATH (`/opt/sekimore/bin`). Then it hands the rest of the setup to it, so
//! the guide, the skill and the saved sidecar commands are the gateway's version's too.
//!
//! #751: before anything it sent is run, the gateway's release signature over the version, the
//! arch and the sha256 is checked against the keys this binary carries ([`super::signature`]).
//!
//! Anything wrong (an older gateway that serves nothing or no signature, another arch, a signature,
//! hash or version that does not match) removes an earlier install, so the base's own copy is the
//! one on PATH again.

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Set for the setup this one hands over to, so it does not fetch again.
pub const HANDED_OVER: &str = "SGW_AGENT_SETUP_HANDED_OVER";
/// The installed file's name in the directory.
pub const NAME: &str = "sgw-agent";
/// No sgw-agent is near this; anything larger is not one.
const MAX_SIZE: u64 = 256 << 20;
/// How long `--version` may take.
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
/// The prefix of a staged file; one left by an interrupted start is removed by the next.
const STAGED: &str = ".sgw-agent.new.";

/// What the gateway publishes about the binary it serves.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Meta {
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub arch: String,
    /// #751: the release signature, base64; absent from a gateway before 0.3.2 or an unsigned build
    #[serde(default)]
    pub signature: Option<String>,
}

/// What [`ensure`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Done {
    /// The gateway runs this image's version: nothing installed, an earlier install removed
    Same(String),
    /// The installed copy already was the gateway's
    Kept(String),
    /// The gateway's copy, now installed
    Installed(String),
}

/// The meta, checked before anything is downloaded: a version, a sha256, a size and this arch.
pub fn check_meta(m: &Meta) -> anyhow::Result<()> {
    if crate::version::ver_key(&m.version).is_none() {
        bail!("the gateway published no version it could be checked against");
    }
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("the gateway published no sha256");
    }
    if m.arch != std::env::consts::ARCH {
        bail!(
            "the gateway's sgw-agent is for {}, this container is {}",
            m.arch,
            std::env::consts::ARCH
        );
    }
    if m.size == 0 || m.size > MAX_SIZE {
        bail!("the gateway published a size of {} bytes", m.size);
    }
    Ok(())
}

/// The bytes against the meta: the size and the sha256.
pub fn check_bytes(m: &Meta, bytes: &[u8]) -> anyhow::Result<()> {
    if bytes.len() as u64 != m.size {
        bail!(
            "received {} bytes, the gateway published {}",
            bytes.len(),
            m.size
        );
    }
    let got = hex::encode(Sha256::digest(bytes));
    if !got.eq_ignore_ascii_case(&m.sha256) {
        bail!("sha256 {got} does not match the published {}", m.sha256);
    }
    Ok(())
}

/// The file runs here and says it is `version` (`sgw-agent <version>`): a binary for another arch,
/// or a different build, is refused.
pub fn check_runs_as(file: &Path, version: &str) -> anyhow::Result<()> {
    // ETXTBSY: another thread's fork can still hold the file open for writing for a moment
    let mut tries = 0;
    let mut child = loop {
        match Command::new(file)
            .arg("--version")
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            r => break r.with_context(|| format!("could not run {}", file.display()))?,
        }
    };
    // a binary that hangs must not hold postStart
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if started.elapsed() > VERSION_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            bail!("--version did not answer in {}s", VERSION_TIMEOUT.as_secs());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut out = String::new();
    if let Some(o) = child.stdout.take() {
        use std::io::Read as _;
        let _ = o.take(4096).read_to_string(&mut out);
    }
    let said = out.trim();
    if !status.success() || said != format!("sgw-agent {version}") {
        bail!("it answers --version with {said:?}, not sgw-agent {version}");
    }
    Ok(())
}

/// The directory, and each one above it, is this user's (root's, in a container) and no one
/// else's to write, unless sticky: what is installed there cannot be swapped by the agent user.
/// Created 0755 when missing.
pub fn check_dir(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir).with_context(|| format!("mkdir {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    let me = unsafe { libc::geteuid() };
    let dir = dir.canonicalize()?;
    let m = std::fs::symlink_metadata(&dir)?;
    if !m.is_dir() || m.uid() != me || m.mode() & 0o022 != 0 {
        bail!(
            "{} is not a directory only uid {me} can write (owner {}, mode {:o})",
            dir.display(),
            m.uid(),
            m.mode() & 0o7777
        );
    }
    for up in dir.ancestors().skip(1) {
        let m = std::fs::metadata(up)?;
        let shared = m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0;
        if (m.uid() != 0 && m.uid() != me) || shared {
            bail!("{} can be written by others", up.display());
        }
    }
    Ok(())
}

fn sha256_of(file: &Path) -> Option<String> {
    std::fs::read(file)
        .ok()
        .map(|b| hex::encode(Sha256::digest(b)))
}

/// Remove the installed copy; true when there was one.
pub fn remove(dir: &Path) -> bool {
    std::fs::remove_file(dir.join(NAME)).is_ok()
}

/// Write `bytes` beside the target, check that they run as `version`, then rename into place.
pub fn install(dir: &Path, version: &str, bytes: &[u8]) -> anyhow::Result<PathBuf> {
    let target = dir.join(NAME);
    let tmp = dir.join(format!("{STAGED}{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let staged = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        check_runs_as(&tmp, version)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&tmp, &target).with_context(|| format!("rename to {}", target.display()))
    })();
    if staged.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    staged.map(|_| target)
}

fn client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(60))
        .build()?)
}

/// What the gateway publishes, checked.
async fn fetch_meta(http: &reqwest::Client, base: &str) -> anyhow::Result<Meta> {
    // postStart can run before the Web UI listens: retried for about ten seconds, as
    // /api/proxy-env is. A 404 (an older gateway) is an answer and is not retried
    let mut tries = 0;
    let r = loop {
        let last = tries >= 5;
        match http.get(base).send().await {
            Ok(r) if r.status().is_server_error() && !last => {}
            Ok(r) => break r,
            Err(e) if last => return Err(e).context("GET /api/agent"),
            Err(_) => {}
        }
        tries += 1;
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    if !r.status().is_success() {
        bail!(
            "the gateway does not serve its sgw-agent (GET /api/agent: HTTP {}; an older gateway)",
            r.status().as_u16()
        );
    }
    let meta: Meta = r
        .json()
        .await
        .context("the gateway's /api/agent is not the answer expected")?;
    check_meta(&meta)?;
    Ok(meta)
}

async fn fetch(gw: &str, port: u16, own: &str, dir: &Path) -> anyhow::Result<Done> {
    let http = client()?;
    let base = format!("http://{gw}:{port}/api/agent");
    let meta = fetch_meta(&http, &base).await?;
    if meta.version == own {
        return Ok(Done::Same(meta.version));
    }
    // #751: the sha256 the bytes are held to is the signed one, before anything is run
    super::signature::verify(&meta, &super::signature::trusted()?)?;
    check_dir(dir)?;
    for e in std::fs::read_dir(dir)?.flatten() {
        if e.file_name().to_string_lossy().starts_with(STAGED) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let installed = dir.join(NAME);
    if sha256_of(&installed).is_some_and(|h| h.eq_ignore_ascii_case(&meta.sha256))
        && check_runs_as(&installed, &meta.version).is_ok()
    {
        return Ok(Done::Kept(meta.version));
    }
    let mut r = http
        .get(format!("{base}/{NAME}"))
        .send()
        .await
        .context("GET /api/agent/sgw-agent")?;
    if !r.status().is_success() {
        bail!(
            "GET /api/agent/sgw-agent answered HTTP {}",
            r.status().as_u16()
        );
    }
    // no more than the published size (itself at most MAX_SIZE) is ever held, chunked or not
    let mut bytes = Vec::new();
    while let Some(c) = r.chunk().await.context("GET /api/agent/sgw-agent")? {
        if (bytes.len() + c.len()) as u64 > meta.size {
            bail!(
                "the gateway sent more than the {} bytes it published",
                meta.size
            );
        }
        bytes.extend_from_slice(&c);
    }
    check_bytes(&meta, &bytes)?;
    install(dir, &meta.version, &bytes)?;
    Ok(Done::Installed(meta.version))
}

/// Make `dir/sgw-agent` the gateway's, or remove it. `Some(path)` when the gateway's is there to
/// hand over to; `None` when this image's own is the one to use. Every outcome is one line, and
/// a gateway on another version than this image says so on every start (#521).
pub async fn ensure(dir: &Path, gw: &str, port: u16, own: &str) -> Option<PathBuf> {
    let me = std::env::current_exe().and_then(|p| p.canonicalize());
    let installed = dir.join(NAME).canonicalize();
    if matches!((&me, &installed), (Ok(m), Ok(i)) if m == i) {
        self_run(gw, port, own).await;
        return None;
    }
    let notice = |v: &str| {
        if let Some(l) = super::relay::version_notice(v, own) {
            println!("{l}");
        }
        if let Some(l) = older_notice(v, own) {
            println!("{l}");
        }
    };
    match fetch(gw, port, own, dir).await {
        Ok(Done::Same(v)) => {
            remove(dir);
            println!("[agent] sgw-agent: the gateway runs {v}, as this image does");
            None
        }
        Ok(Done::Kept(v)) => {
            notice(&v);
            println!(
                "[agent] sgw-agent: the gateway's {v} is in place ({})",
                dir.join(NAME).display()
            );
            Some(dir.join(NAME))
        }
        Ok(Done::Installed(v)) => {
            notice(&v);
            println!(
                "[agent] sgw-agent: installed the gateway's {v} ({}); this image has {own}",
                dir.join(NAME).display()
            );
            Some(dir.join(NAME))
        }
        Err(e) => {
            let removed = if remove(dir) {
                ", and removed the one installed before"
            } else {
                ""
            };
            println!("[agent] sgw-agent: keeping this image's {own}{removed}: {e:#}");
            None
        }
    }
}

/// #751: any signed release verifies, an older one too; it is run, and said so on every start.
pub fn older_notice(gateway: &str, own: &str) -> Option<String> {
    crate::version::ver_lt(gateway, own).then(|| {
        format!(
            "[agent] WARNING: sgw-agent {gateway} from the gateway is older than this image's {own}; it is a signed release and is the agent's command"
        )
    })
}

/// The installed copy run as `setup` by hand (it is first on PATH, `sudo -i`): it neither
/// replaces nor removes itself, and points at the image's copy when the gateway has moved on.
async fn self_run(gw: &str, port: u16, own: &str) {
    let base = format!("http://{gw}:{port}/api/agent");
    let meta = match client() {
        Ok(http) => fetch_meta(&http, &base).await,
        Err(e) => Err(e),
    };
    match meta {
        Ok(m) if m.version == own => {
            println!("[agent] sgw-agent: this is the gateway's {own}, installed by setup")
        }
        Ok(m) => println!(
            "[agent] sgw-agent: this copy is {own}, the gateway runs {}: run /usr/local/bin/sgw-agent setup to install the gateway's",
            m.version
        ),
        Err(e) => println!(
            "[agent] sgw-agent: this copy is {own}; could not ask the gateway for its version: {e:#}"
        ),
    }
}

/// Run the rest of the setup with the gateway's sgw-agent; its exit code.
/// `gateway` is the address this setup found and already pointed DNS and the route at.
pub fn hand_over(bin: &Path, gateway: std::net::Ipv4Addr) -> anyhow::Result<i32> {
    let mut c = Command::new(bin);
    c.arg("setup")
        .env(HANDED_OVER, "1")
        .args(["--gateway", &gateway.to_string()]);
    let st = c
        .status()
        .with_context(|| format!("could not run {}", bin.display()))?;
    Ok(st.code().unwrap_or(-1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(bytes: &[u8], version: &str) -> Meta {
        Meta {
            version: version.into(),
            sha256: hex::encode(Sha256::digest(bytes)),
            size: bytes.len() as u64,
            arch: std::env::consts::ARCH.into(),
            signature: None,
        }
    }

    fn script(version: &str) -> Vec<u8> {
        format!("#!/bin/sh\necho \"sgw-agent {version}\"\n").into_bytes()
    }

    #[test]
    fn the_meta_needs_a_version_a_hash_a_size_and_this_arch() {
        let ok = meta(b"x", "9.9.9");
        check_meta(&ok).unwrap();
        for (bad, why) in [
            (
                Meta {
                    version: "latest".into(),
                    ..ok.clone()
                },
                "version",
            ),
            (
                Meta {
                    sha256: "abc".into(),
                    ..ok.clone()
                },
                "sha256",
            ),
            (
                Meta {
                    arch: "sparc".into(),
                    ..ok.clone()
                },
                "is for sparc",
            ),
            (
                Meta {
                    size: 0,
                    ..ok.clone()
                },
                "size",
            ),
            (
                Meta {
                    size: MAX_SIZE + 1,
                    ..ok.clone()
                },
                "size",
            ),
        ] {
            let e = check_meta(&bad).unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn a_truncated_or_altered_binary_is_refused() {
        let m = meta(b"binary", "9.9.9");
        check_bytes(&m, b"binary").unwrap();
        assert!(check_bytes(&m, b"binar")
            .unwrap_err()
            .to_string()
            .contains("received 5 bytes"));
        assert!(check_bytes(&m, b"BINARY")
            .unwrap_err()
            .to_string()
            .contains("sha256"));
    }

    #[test]
    fn install_puts_a_binary_of_the_version_in_place_and_refuses_another() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("bin");
        check_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let p = install(&dir, "9.9.9", &script("9.9.9")).unwrap();
        assert_eq!(p, dir.join(NAME));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o755
        );
        check_runs_as(&p, "9.9.9").unwrap();
        // it says another version: refused, and what was there stays
        let e = install(&dir, "9.9.10", &script("9.9.9")).unwrap_err();
        assert!(format!("{e:#}").contains("not sgw-agent 9.9.10"), "{e:#}");
        check_runs_as(&p, "9.9.9").unwrap();
        // not a program at all
        assert!(install(&dir, "9.9.9", b"\x7fELF garbage").is_err());
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(left.len(), 1, "no staged file left behind");
    }

    #[test]
    fn a_directory_others_can_write_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("bin");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_dir(&dir)
            .unwrap_err()
            .to_string()
            .contains("only uid"));
        // and one under a directory others can write
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_dir(&dir)
            .unwrap_err()
            .to_string()
            .contains("written by others"));
    }
}
