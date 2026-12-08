//! `sgw self-update` (#294): replace this binary with the one of a release.
//!
//! What install.sh does, in the binary: fetch `sgw-<target>.tar.gz` and its `.sha256` from the
//! release, check the digest, take `sgw` out of the archive, and put it where this one runs from.
//! `sgw update --apply` calls it first when a newer release is out, then runs itself again as
//! the new binary, so the operator types one command and the project's pins are raised by the
//! sgw of the release they move to.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};

use crate::i18n::{t, tf};

/// The Releases page; `SGW_RELEASES_URL` points a test at a server of its own (test-hooks only:
/// the host's environment can come from rc files dev can write, #800).
pub fn releases_url() -> String {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var("SGW_RELEASES_URL")
        .ok()
        .filter(|s| !s.is_empty())
    {
        return v;
    }
    "https://github.com/Amakata/sekimore-gw/releases".to_string()
}

/// The release asset built for this machine: the three install.sh knows.
pub fn target() -> Option<&'static str> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("aarch64-apple-darwin")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("x86_64-unknown-linux-musl")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some("aarch64-unknown-linux-musl")
    } else {
        None
    }
}

/// `…/download/vX.Y.Z/sgw-<target>.tar.gz`. Always a version: `latest/download/` is the newest
/// line, which may not be this sgw's (#619).
pub fn asset_url(base: &str, version: &str, target: &str) -> String {
    format!(
        "{base}/download/v{}/sgw-{target}.tar.gz",
        version.trim_start_matches('v')
    )
}

/// #619: the release `sgw self-update` takes without `--version`: the newest of this sgw's own
/// line, from the gateway's tags on GHCR. A newer line is said, not taken; a list that cannot be
/// read is an error, never a fall back to `latest`.
fn newest_of_own_line() -> anyhow::Result<Option<String>> {
    use super::update::{line_of, line_str, newer_line, newest_in_line, upgrading_url, VERSION};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let tags = rt
        .block_on(super::update::tags_on_ghcr(super::update::GW_IMAGE))
        .map_err(|e| {
            anyhow::anyhow!(tf(
                "sgw.selfupdate.no_list",
                &[("error", &format!("{e:#}"))]
            ))
        })?;
    let line = line_of(VERSION).context("this sgw's version is not X.Y.Z")?;
    if let Some(n) = newer_line(&tags, line) {
        println!(
            "{}",
            tf(
                "sgw.selfupdate.newer_line",
                &[
                    ("line", &line_str(line_of(&n).unwrap_or_default())),
                    ("version", &n),
                    ("current", &line_str(line)),
                    ("upgrading", &upgrading_url(&n, crate::i18n::lang())),
                ]
            )
        );
    }
    let pre = crate::version::is_prerelease(VERSION);
    Ok(newest_in_line(&tags, line, pre).filter(|n| crate::version::ver_lt(VERSION, n)))
}

/// The digest install.sh compares: the first word of the published `.sha256` file.
pub fn check_sha256(archive: &[u8], published: &str) -> anyhow::Result<()> {
    use sha2::Digest;
    let want = published
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if want.len() != 64 || !want.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("the published .sha256 holds no digest: {published:?}");
    }
    let got = hex::encode(sha2::Sha256::digest(archive));
    if got != want {
        bail!("sha256 mismatch: the release says {want}, the download is {got}");
    }
    Ok(())
}

/// `sgw` out of the `.tar.gz`: the archive holds one file, and a tar member is a 512-byte header
/// (name at 0, size in octal at 124) followed by the data padded to 512.
pub fn extract_sgw(tar_gz: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(tar_gz)
        .read_to_end(&mut tar)
        .context("gunzip the release archive")?;
    let mut at = 0usize;
    while at + 512 <= tar.len() {
        let header = &tar[at..at + 512];
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let name = String::from_utf8_lossy(&header[0..100])
            .trim_end_matches('\0')
            .to_string();
        let size_field = String::from_utf8_lossy(&header[124..136]);
        let size = usize::from_str_radix(size_field.trim_matches(|c| c == '\0' || c == ' '), 8)
            .with_context(|| format!("tar: bad size for {name:?}"))?;
        let data_at = at + 512;
        let data_end = data_at + size;
        if data_end > tar.len() {
            bail!("tar: {name:?} runs past the end of the archive");
        }
        let typeflag = header[156];
        let base = name.rsplit('/').next().unwrap_or(&name);
        if base == "sgw" && (typeflag == b'0' || typeflag == 0) {
            return Ok(tar[data_at..data_end].to_vec());
        }
        at = data_at + size.div_ceil(512) * 512;
    }
    bail!("the release archive holds no `sgw`")
}

/// Puts `binary` where this sgw runs from: written beside it and renamed over it, so a failure
/// half-way leaves the old one. A directory this user cannot write names the install script.
pub fn install(binary: &[u8], exe: &Path, version: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = exe.parent().context("the binary has no parent directory")?;
    let tmp = dir.join(format!(".sgw.new.{}", std::process::id()));
    let written = std::fs::write(&tmp, binary)
        .and_then(|_| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)))
        .and_then(|_| std::fs::rename(&tmp, exe));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        bail!(tf(
            "sgw.selfupdate.cannot_write",
            &[
                ("path", &exe.display().to_string()),
                ("error", &e.to_string()),
                ("install", &super::update::install_cmd(version)),
            ]
        ));
    }
    Ok(())
}

async fn fetch(url: &str) -> anyhow::Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .user_agent(format!("sgw/{}", super::update::VERSION))
        .build()?;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !resp.status().is_success() {
        bail!("GET {url}: HTTP {}", resp.status());
    }
    Ok(resp.bytes().await?.to_vec())
}

/// `sgw self-update [--version X]`: the whole thing, with what happened on stdout.
pub fn run(version: Option<&str>) -> anyhow::Result<i32> {
    let Some(target) = target() else {
        bail!(t("sgw.selfupdate.no_build"));
    };
    let exe = current_exe()?;
    let version = match version {
        Some(v) => v.to_string(),
        None => match newest_of_own_line()? {
            Some(v) => v,
            None => {
                println!(
                    "{}",
                    tf("sgw.selfupdate.newest", &[("sgw", super::update::VERSION)])
                );
                return Ok(0);
            }
        },
    };
    // #800: sgw in a directory only root can write is replaced by the install script, under
    // sudo; sgw never asks for sudo itself, and never puts the new one anywhere else
    let dir = exe.parent().context("the binary has no parent directory")?;
    // one the dev container could replace is said first, whether or not it is replaced here
    if let Some(w) = super::exposure::sgw_warning() {
        eprintln!("{w}");
    }
    if !writable(dir) {
        return Err(RootDir(tf(
            "sgw.selfupdate.root_dir",
            &[
                ("path", &exe.display().to_string()),
                ("dir", &dir.display().to_string()),
                ("install", &install_into(&version, dir)),
            ],
        ))
        .into());
    }
    let url = asset_url(&releases_url(), &version, target);
    println!("{}", tf("sgw.selfupdate.fetching", &[("url", &url)]));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (archive, published) = rt.block_on(async {
        let a = fetch(&url).await?;
        let s = fetch(&format!("{url}.sha256")).await?;
        anyhow::Ok((a, String::from_utf8_lossy(&s).into_owned()))
    })?;
    check_sha256(&archive, &published)?;
    let binary = extract_sgw(&archive)?;
    install(&binary, &exe, &version)?;
    let new_version = std::process::Command::new(&exe)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    println!(
        "{}",
        tf(
            "sgw.selfupdate.done",
            &[
                ("old", super::update::VERSION),
                ("new", &new_version),
                ("path", &exe.display().to_string())
            ]
        )
    );
    Ok(0)
}

/// Runs this command line again as the binary now at `exe`, in place of this process.
/// `SGW_SELF_UPDATED` marks the second run, so it never updates again. #619: `--to` goes as
/// `SGW_UPDATE_TO`, not on the command line: an sgw from before `--to` would refuse the flag,
/// and without it does what was asked anyway — moves the project to its own version. #630: this
/// sgw's version goes as `SGW_UPDATED_FROM`, so a second run that stops can say how to put it
/// back.
pub fn reexec(exe: &Path, to: Option<&str>) -> anyhow::Error {
    use std::os::unix::process::CommandExt;
    let args = without_to(std::env::args().skip(1));
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&args)
        .env("SGW_SELF_UPDATED", "1")
        .env(super::update::UPDATED_FROM, super::update::VERSION);
    match to {
        Some(to) => cmd.env(UPDATE_TO, to),
        None => cmd.env_remove(UPDATE_TO),
    };
    let e = cmd.exec();
    anyhow::anyhow!("could not run the new sgw at {}: {e}", exe.display())
}

/// The `--to` of an `sgw update` that installed this sgw and ran it again (`reexec`).
pub const UPDATE_TO: &str = "SGW_UPDATE_TO";

/// The command line without `--to X` / `--to=X`.
pub fn without_to(args: impl Iterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if a == "--to" {
            skip = true;
        } else if !a.starts_with("--to=") {
            out.push(a);
        }
    }
    out
}

/// `--to` handed over by `reexec`: read only in that second run.
pub fn handed_to() -> Option<String> {
    if !already_updated() {
        return None;
    }
    std::env::var(UPDATE_TO).ok().filter(|s| !s.is_empty())
}

/// Whether this process is already the re-run after a self-update.
pub fn already_updated() -> bool {
    std::env::var_os("SGW_SELF_UPDATED").is_some()
}

/// Where this sgw runs from, links resolved (#800): the file that is replaced, and judged.
pub fn current_exe() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("where this sgw runs from")?;
    Ok(exe.canonicalize().unwrap_or(exe))
}

/// #800: this sgw is in a directory only root can write; the message names the install script.
/// `sgw update --apply` stops on it rather than going on with this sgw.
#[derive(Debug)]
pub struct RootDir(pub String);

impl std::fmt::Display for RootDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RootDir {}

/// Whether this user can create files in `dir`.
pub(super) fn writable(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a NUL-terminated path alive for the call
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

/// install.sh for `version` into `dir`: its own choice of directory (`/usr/local/bin`, or
/// `/opt/sgw/bin` where that is not root's alone) without `--to`.
pub fn install_into(version: &str, dir: &Path) -> String {
    let cmd = super::update::install_cmd(version);
    if dir == Path::new("/usr/local/bin") || dir == Path::new("/opt/sgw/bin") {
        cmd
    } else {
        format!(
            "{cmd} --to {}",
            super::approvals::quote(&dir.display().to_string())
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-member tar.gz the way the release workflow writes it (`tar czf … sgw`).
    pub fn archive_with(name: &str, body: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut header = vec![0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..107].copy_from_slice(b"0000755");
        header[124..135].copy_from_slice(format!("{:011o}", body.len()).as_bytes());
        header[156] = b'0';
        // the checksum field is spaces while summing
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|b| *b as u32).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut tar = header;
        tar.extend_from_slice(body);
        tar.resize(512 + body.len().div_ceil(512) * 512, 0);
        tar.extend_from_slice(&[0u8; 1024]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn the_asset_url_is_the_one_install_sh_takes() {
        let base = "https://github.com/Amakata/sekimore-gw/releases";
        assert_eq!(
            asset_url(base, "v0.2.56", "x86_64-unknown-linux-musl"),
            format!("{base}/download/v0.2.56/sgw-x86_64-unknown-linux-musl.tar.gz")
        );
        assert_eq!(
            asset_url(base, "0.2.56", "x86_64-unknown-linux-musl"),
            format!("{base}/download/v0.2.56/sgw-x86_64-unknown-linux-musl.tar.gz")
        );
    }

    /// #619: the second run gets `--to` from the environment, so an sgw from before the flag
    /// is not handed one it would refuse.
    #[test]
    fn the_rerun_s_command_line_has_no_to() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            without_to(args(&["update", "--apply", "--to", "0.3", "--yes"]).into_iter()),
            args(&["update", "--apply", "--yes"])
        );
        assert_eq!(
            without_to(args(&["update", "--to=0.3.0", "--apply"]).into_iter()),
            args(&["update", "--apply"])
        );
        assert_eq!(
            without_to(args(&["update", "--apply"]).into_iter()),
            args(&["update", "--apply"])
        );
        // #741: the second run writes devcontainer.json, and is the one --accept-local is for
        assert_eq!(
            without_to(args(&["update", "--apply", "--accept-local", "--to", "0.3"]).into_iter()),
            args(&["update", "--apply", "--accept-local"])
        );
    }

    #[test]
    fn the_digest_is_the_first_word_and_a_wrong_one_is_refused() {
        use sha2::Digest;
        let archive = b"hello";
        let sum = hex::encode(sha2::Sha256::digest(archive));
        check_sha256(archive, &format!("{sum}  sgw-x.tar.gz\n")).unwrap();
        check_sha256(archive, &sum.to_uppercase()).unwrap();
        let wrong = format!("{}  sgw-x.tar.gz", "0".repeat(64));
        assert!(check_sha256(archive, &wrong)
            .unwrap_err()
            .to_string()
            .contains("mismatch"));
        assert!(check_sha256(archive, "not a digest").is_err());
    }

    #[test]
    fn sgw_is_taken_out_of_the_archive_and_nothing_else_will_do() {
        let body = b"#!/bin/sh\necho fake\n";
        assert_eq!(extract_sgw(&archive_with("sgw", body)).unwrap(), body);
        assert_eq!(extract_sgw(&archive_with("./sgw", body)).unwrap(), body);
        let err = extract_sgw(&archive_with("README", body)).unwrap_err();
        assert!(err.to_string().contains("holds no `sgw`"), "{err}");
        assert!(extract_sgw(b"not gzip at all").is_err());
    }

    #[test]
    fn install_writes_beside_and_renames_over() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("sgw");
        std::fs::write(&exe, b"old").unwrap();
        install(b"new", &exe, "0.2.56").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new");
        assert_eq!(
            std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(
            std::fs::read_dir(dir.path()).unwrap().count() == 1,
            "no .sgw.new left behind"
        );
        // a directory this user cannot write: the old binary stays, the script is named
        if unsafe { libc::geteuid() } != 0 {
            let ro = dir.path().join("ro");
            std::fs::create_dir(&ro).unwrap();
            let target = ro.join("sgw");
            std::fs::write(&target, b"old").unwrap();
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
            let err = install(b"new", &target, "0.2.56").unwrap_err().to_string();
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(err.contains("install.sh"), "{err}");
            // #619: the release being installed, not the newest, which may be another line
            assert!(err.contains("--version 0.2.56"), "{err}");
            assert_eq!(std::fs::read(&target).unwrap(), b"old");
        }
    }
}
