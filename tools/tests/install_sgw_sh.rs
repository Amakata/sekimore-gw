//! `scripts/install-sgw.sh`, the release asset `install.sh` (#800): sgw goes to a directory only
//! root can write, outside the home, through sudo; a directory the operator names that they can
//! write, or in their home, is used with a warning; an older sgw in `~/.local/bin` is named.
//!
//! Run for real with `/bin/sh` against a release laid out under a `file://` URL. The script's
//! constants (sudo, root's uid, the directories, the top of the tree it walks) are rewritten to
//! a temporary tree: there, "root" is this user, and a fake sudo records each call and runs it
//! with the directory it was asked to write opened for the call.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sekimore_tools::repo_root;

const TARGETS: &[&str] = &[
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
];

fn write_exec(p: &Path, body: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn sh(args: &[&str]) -> String {
    let o = Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(o.status.success(), "{args:?}: {}", text(&o));
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

struct Fixture {
    _t: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    script: PathBuf,
    default_dir: PathBuf,
    fallback_dir: PathBuf,
    paths_d: PathBuf,
    sudo_log: PathBuf,
}

impl Fixture {
    /// A release of a fake sgw for every target, published `file://` with its sha256; `bad_sum`
    /// publishes a digest that does not match.
    fn new(darwin: bool, bad_sum: bool) -> Fixture {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let src = root.join("src");
        write_exec(&src.join("sgw"), "#!/bin/sh\necho 'sgw 9.9.9 (fake)'\n");
        let archive = root.join("sgw.tar.gz");
        sh(&[
            "tar",
            "-C",
            src.to_str().unwrap(),
            "-czf",
            archive.to_str().unwrap(),
            "sgw",
        ]);
        let sum = sh(&["sha256sum", archive.to_str().unwrap()]);
        let sum = if bad_sum {
            format!("{}  sgw.tar.gz", "0".repeat(64))
        } else {
            sum
        };
        for dir in ["download/v9.9.9", "latest/download"] {
            for target in TARGETS {
                let d = root.join("rel").join(dir);
                std::fs::create_dir_all(&d).unwrap();
                std::fs::copy(&archive, d.join(format!("sgw-{target}.tar.gz"))).unwrap();
                std::fs::write(d.join(format!("sgw-{target}.tar.gz.sha256")), &sum).unwrap();
            }
        }
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let sudo_log = root.join("sudo.log");
        // the fake sudo: `-v` answers SUDO_FAIL; anything else is run with UNLOCK writable
        let sudo = root.join("fake-sudo");
        write_exec(
            &sudo,
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\n\
                 if [ \"$1\" = -v ]; then exit \"${{SUDO_FAIL:-0}}\"; fi\n\
                 [ -n \"${{UNLOCK:-}}\" ] && chmod u+w \"$UNLOCK\"\n\
                 \"$@\"; rc=$?\n\
                 [ -n \"${{UNLOCK:-}}\" ] && chmod u-w \"$UNLOCK\"\n\
                 exit $rc\n",
                sudo_log.display()
            ),
        );
        let uid = sh(&["id", "-u"]);
        let default_dir = root.join("usr/local/bin");
        let fallback_dir = root.join("opt/sgw/bin");
        let paths_d = root.join("etc/paths.d");
        std::fs::create_dir_all(&paths_d).unwrap();
        let mut body = std::fs::read_to_string(repo_root().join("scripts/install-sgw.sh")).unwrap();
        let mut set = |from: &str, to: String| {
            assert!(body.contains(from), "the script sets {from:?}");
            body = body.replacen(from, &to, 1);
        };
        set(
            "SUDO_BIN=/usr/bin/sudo\n",
            format!("SUDO_BIN={}\n", sudo.display()),
        );
        set("ROOT_UID=0\n", format!("ROOT_UID={uid}\n"));
        set("TOP=/\n", format!("TOP={}\n", root.display()));
        set(
            "DEFAULT_DIR=/usr/local/bin\n",
            format!("DEFAULT_DIR={}\n", default_dir.display()),
        );
        set(
            "FALLBACK_DIR=/opt/sgw/bin\n",
            format!("FALLBACK_DIR={}\n", fallback_dir.display()),
        );
        set(
            "PATHS_D=/etc/paths.d\n",
            format!("PATHS_D={}\n", paths_d.display()),
        );
        set(
            "RELEASES=https://github.com/Amakata/sekimore-gw/releases\n",
            format!("RELEASES=file://{}\n", root.join("rel").display()),
        );
        set("PROTO=\"=https\"\n", "PROTO=\"=file\"\n".into());
        if darwin {
            set(
                "os=$(uname -s); arch=$(uname -m)",
                "os=Darwin; arch=arm64".into(),
            );
        }
        let script = root.join("install.sh");
        std::fs::write(&script, body).unwrap();
        Fixture {
            _t: t,
            root,
            home,
            script,
            default_dir,
            fallback_dir,
            paths_d,
            sudo_log,
        }
    }

    /// `install.sh` with `args`, the given PATH (the shell's) and extra variables.
    fn run(&self, args: &[&str], path: &str, env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(std::env::var("TEST_SH").unwrap_or("/bin/sh".into()));
        c.arg(&self.script)
            .args(args)
            .env_clear()
            .env("PATH", path)
            .env("HOME", &self.home);
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    /// Root as another uid than this user: every directory of the tree is then this user's,
    /// not root's.
    fn root_is_someone_else(&self) {
        let me = sh(&["id", "-u"]);
        let body = std::fs::read_to_string(&self.script).unwrap();
        let from = format!("ROOT_UID={me}\n");
        assert!(body.contains(&from));
        std::fs::write(
            &self.script,
            body.replacen(&from, "ROOT_UID=4000000000\n", 1),
        )
        .unwrap();
    }

    fn sudo_calls(&self) -> String {
        std::fs::read_to_string(&self.sudo_log).unwrap_or_default()
    }

    /// The default directory as root has it: there, and not writable by this user.
    fn root_owned_default(&self) {
        std::fs::create_dir_all(&self.default_dir).unwrap();
        chmod(&self.default_dir, 0o555);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // a directory left 0555 would stop the temporary tree from being removed
        if self.default_dir.exists() {
            chmod(&self.default_dir, 0o755);
        }
    }
}

/// The default: sgw lands in root's directory, through sudo asked first by its own path, and
/// nothing is left beside it.
#[test]
fn sgw_goes_to_root_s_directory_through_sudo() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let out = f.run(
        &["--version", "9.9.9"],
        "/usr/bin:/bin",
        &[("UNLOCK", f.default_dir.to_str().unwrap())],
    );
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    let sgw = f.default_dir.join("sgw");
    assert_eq!(
        std::fs::read_to_string(&sgw).unwrap(),
        "#!/bin/sh\necho 'sgw 9.9.9 (fake)'\n"
    );
    assert_eq!(
        std::fs::metadata(&sgw).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(said.contains("sudo asks for your password"), "{said}");
    assert!(
        said.contains(&format!("sgw 9.9.9 (fake) → {}", sgw.display())),
        "{said}"
    );
    let calls = f.sudo_calls();
    assert!(
        calls.starts_with("-v\n"),
        "sudo is asked before anything is written: {calls}"
    );
    assert!(calls.contains("mv -f"), "{calls}");
    let left: Vec<_> = std::fs::read_dir(&f.default_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(left, ["sgw"], "no staging directory is left");
    assert!(said.contains("is not on your PATH"), "{said}");
}

/// An sgw already in `~/.local/bin`, first on the shell's PATH, is named with the command that
/// removes it.
#[test]
fn an_older_sgw_in_the_home_is_named_for_removal() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let old_dir = f.home.join(".local/bin");
    write_exec(&old_dir.join("sgw"), "#!/bin/sh\necho old\n");
    let path = format!(
        "{}:{}:/usr/bin:/bin",
        old_dir.display(),
        f.default_dir.display()
    );
    let out = f.run(&[], &path, &[("UNLOCK", f.default_dir.to_str().unwrap())]);
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains(&format!(
            "WARNING: an older sgw is at {}/sgw, inside your home",
            old_dir.display()
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!("  rm {}/sgw", old_dir.display())),
        "{said}"
    );
    assert!(!said.contains("your shell runs"), "said once: {said}");
    assert!(
        old_dir.join("sgw").exists(),
        "the script does not remove it itself"
    );
}

/// Another sgw first on PATH that is not the home's is named too.
#[test]
fn another_sgw_first_on_path_is_named() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let other = f.root.join("other");
    write_exec(&other.join("sgw"), "#!/bin/sh\necho other\n");
    let path = format!(
        "{}:{}:/usr/bin:/bin",
        other.display(),
        f.default_dir.display()
    );
    let out = f.run(&[], &path, &[("UNLOCK", f.default_dir.to_str().unwrap())]);
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains(&format!("your shell runs {}/sgw", other.display())),
        "{said}"
    );
    // the one installed first on PATH: nothing to say
    let path = format!("{}:/usr/bin:/bin", f.default_dir.display());
    let out = f.run(&[], &path, &[("UNLOCK", f.default_dir.to_str().unwrap())]);
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(!said.contains("WARNING"), "{said}");
    assert!(!said.contains("not on your PATH"), "{said}");
}

/// sudo that cannot ask (no terminal): the command to run is printed, nothing is written, and
/// nothing falls back to the home.
#[test]
fn without_a_terminal_for_sudo_it_stops_with_the_command() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let out = f.run(
        &["--version", "9.9.9"],
        "/usr/bin:/bin",
        &[
            ("SUDO_FAIL", "1"),
            ("UNLOCK", f.default_dir.to_str().unwrap()),
        ],
    );
    let said = text(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains("Run the same command again in a terminal, as a user who may use sudo"),
        "{said}"
    );
    // the script of that release, never latest/ (review H1), with curl reading no ~/.curlrc
    assert!(
        said.contains("curl -q -fsSL --proto '=https' file:///")
            && said.contains("/download/v9.9.9/install.sh | sh -s -- --version 9.9.9"),
        "{said}"
    );
    assert!(!said.contains("latest/download/install.sh"), "{said}");
    assert_eq!(
        std::fs::read_dir(&f.default_dir).unwrap().count(),
        0,
        "{said}"
    );
    assert!(!f.home.join(".local").exists(), "{said}");
}

/// zsh (the macOS default shell) with EQUALS on expands a word that starts with `=` to the path
/// of a command (`zsh: https not found`). Runs the printed install command through
/// `zsh -c` with curl and sh stubbed (sh prints what curl wrote); returns success, stdout (one `ARG:` line per word curl
/// got) and stderr. None when there is no zsh here.
fn zsh_runs(line: &str) -> Option<(bool, String, String)> {
    let script =
        format!("setopt equals; curl() {{ printf 'ARG:%s\\n' \"$@\"; }}; sh() {{ cat; }}; {line}");
    let out = Command::new("zsh").args(["-c", &script]).output().ok()?;
    Some((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// The command it prints parses in zsh: `--proto '=https'` is quoted (Issue #803).
#[test]
fn the_printed_command_parses_in_zsh() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let out = f.run(
        &["--version", "9.9.9"],
        "/usr/bin:/bin",
        &[
            ("SUDO_FAIL", "1"),
            ("UNLOCK", f.default_dir.to_str().unwrap()),
        ],
    );
    let said = text(&out);
    let line = said
        .lines()
        .find(|l| l.trim_start().starts_with("curl -q"))
        .unwrap_or_else(|| panic!("no curl line: {said}"))
        .trim();
    assert!(line.contains("--proto '=https'"), "{line}");
    let Some((ok, stdout, stderr)) = zsh_runs(line) else {
        return;
    };
    assert!(ok && !stderr.contains("not found"), "{stderr}");
    assert!(stdout.contains("ARG:=https\n"), "{stdout}");
}

/// A digest that does not match, checked where the archive was written (root's staging
/// directory), stops with nothing left there and nothing installed.
#[test]
fn a_wrong_digest_leaves_nothing() {
    let f = Fixture::new(false, true);
    f.root_owned_default();
    let out = f.run(
        &[],
        "/usr/bin:/bin",
        &[("UNLOCK", f.default_dir.to_str().unwrap())],
    );
    let said = text(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("sha256 mismatch"), "{said}");
    assert_eq!(
        std::fs::read_dir(&f.default_dir).unwrap().count(),
        0,
        "{said}"
    );
}

/// The archive is never written outside the target (review: a file in /var/folders, which
/// Docker Desktop shares, could be swapped while sudo waits): TMPDIR stays empty, and the
/// archive is checked where it was written.
#[test]
fn nothing_is_written_to_the_temporary_directory() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let tmp = f.root.join("tmpdir");
    std::fs::create_dir_all(&tmp).unwrap();
    let out = f.run(
        &[],
        "/usr/bin:/bin",
        &[
            ("UNLOCK", f.default_dir.to_str().unwrap()),
            ("TMPDIR", tmp.to_str().unwrap()),
        ],
    );
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0, "{said}");
    let calls = f.sudo_calls();
    assert!(
        calls.contains(&format!("tee {}/.sgw-install.", f.default_dir.display())),
        "written by root into the target's staging directory: {calls}"
    );
}

/// `--to` a link (in the home, which dev could repoint) to root's directory: what is checked and
/// what sudo writes to is the directory it points at now, never the link.
#[test]
fn a_link_named_with_to_is_resolved_once() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let link = f.home.join("link");
    std::os::unix::fs::symlink(&f.default_dir, &link).unwrap();
    let out = f.run(
        &["--to", link.to_str().unwrap()],
        "/usr/bin:/bin",
        &[("UNLOCK", f.default_dir.to_str().unwrap())],
    );
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(f.default_dir.join("sgw").exists(), "{said}");
    let calls = f.sudo_calls();
    assert!(!calls.contains(link.to_str().unwrap()), "{calls}");
    assert!(
        calls.contains(&format!("mv -f {}/.sgw-install.", f.default_dir.display())),
        "{calls}"
    );
}

/// Releases come from sekimore-gw's own Releases only: the environment (another host, another
/// repository on github.com) names none.
#[test]
fn the_environment_names_no_other_releases() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let out = f.run(
        &[],
        "/usr/bin:/bin",
        &[
            ("SGW_RELEASES_URL", "https://example.com/releases"),
            ("SGW_REPO", "attacker/fork"),
            ("UNLOCK", f.default_dir.to_str().unwrap()),
        ],
    );
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains(&format!("install-sgw: file://{}/rel/", f.root.display())),
        "{said}"
    );
    assert!(!said.contains("example.com"), "{said}");
    assert!(!said.contains("attacker"), "{said}");
}

/// `--to` with `.` or `..` is refused before anything: the check would judge the path as
/// resolved while mkdir follows `..` after a part that is not there yet.
#[test]
fn a_to_with_dot_dot_is_refused() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    for to in [
        format!("{}/nx/../../../home/.local/bin", f.default_dir.display()),
        format!("{}/./x", f.default_dir.display()),
        format!("{}/..", f.default_dir.display()),
    ] {
        let out = f.run(
            &["--to", &to],
            "/usr/bin:/bin",
            &[("UNLOCK", f.default_dir.to_str().unwrap())],
        );
        let said = text(&out);
        assert_eq!(out.status.code(), Some(1), "{to}: {said}");
        assert!(said.contains("without . or .. in it"), "{said}");
        assert_eq!(f.sudo_calls(), "", "{to}");
        assert!(!f.home.join(".local").exists(), "{to}");
    }
}

/// The script's list of what Docker Desktop shares is sgw's (relay/src/host/docker_bin.rs,
/// the macOS SHARED_DIRS): one list, written twice.
#[test]
fn the_shared_directories_are_sgw_s() {
    let script = std::fs::read_to_string(repo_root().join("scripts/install-sgw.sh")).unwrap();
    let line = script
        .lines()
        .find_map(|l| l.strip_prefix("SHARED_DIRS=\""))
        .expect("SHARED_DIRS in the script");
    let in_script: Vec<&str> = line.trim_end_matches('"').split(' ').collect();
    let rust = std::fs::read_to_string(repo_root().join("relay/src/host/docker_bin.rs")).unwrap();
    let at = rust
        .find("#[cfg(target_os = \"macos\")]\nconst SHARED_DIRS: &[&str] = &[")
        .expect("the macOS SHARED_DIRS in docker_bin.rs");
    let body = &rust[at..];
    let body = &body[body.find("= &[").unwrap() + 4..body.find("];").unwrap()];
    let in_rust: Vec<&str> = body
        .split(',')
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(in_script, in_rust);
}

/// -h prints the usage, also when the script is read from stdin (curl | sh).
#[test]
fn help_works_from_stdin() {
    let f = Fixture::new(false, false);
    let o = Command::new("/bin/sh")
        .args(["-s", "--", "-h"])
        .stdin(std::fs::File::open(&f.script).unwrap())
        .output()
        .unwrap();
    let said = text(&o);
    assert!(o.status.success(), "{said}");
    assert!(said.contains("sgw goes to /usr/local/bin"), "{said}");
}

/// A link in ~/.local/bin to the installed sgw is still named: the link can be repointed.
#[test]
fn a_link_in_the_home_to_the_installed_sgw_is_named() {
    let f = Fixture::new(false, false);
    f.root_owned_default();
    let old_dir = f.home.join(".local/bin");
    std::fs::create_dir_all(&old_dir).unwrap();
    std::os::unix::fs::symlink(f.default_dir.join("sgw"), old_dir.join("sgw")).unwrap();
    let path = format!("{}:/usr/bin:/bin", old_dir.display());
    let out = f.run(&[], &path, &[("UNLOCK", f.default_dir.to_str().unwrap())]);
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(said.contains("an older sgw is at"), "{said}");
}

/// `--to` (or `--dir`) in the home is used, without sudo, and warned about loudly.
#[test]
fn a_directory_in_the_home_is_used_with_a_warning() {
    for flag in ["--to", "--dir"] {
        let f = Fixture::new(false, false);
        let to = f.home.join("bin");
        let out = f.run(&[flag, to.to_str().unwrap()], "/usr/bin:/bin", &[]);
        let said = text(&out);
        assert!(out.status.success(), "{said}");
        assert!(to.join("sgw").exists(), "{said}");
        assert!(
            said.contains(&format!("WARNING: {} is inside your home", to.display())),
            "{said}"
        );
        assert!(said.contains("Without --to it goes to"), "{said}");
        assert_eq!(
            f.sudo_calls(),
            "",
            "{flag}: no sudo for a directory you can write"
        );
    }
}

/// `--to` that this user can write, outside the home, is warned about too.
#[test]
fn a_directory_you_can_write_is_warned_about() {
    let f = Fixture::new(false, false);
    let to = f.root.join("anyone");
    std::fs::create_dir_all(&to).unwrap();
    chmod(&to, 0o777);
    let out = f.run(&["--to", to.to_str().unwrap()], "/usr/bin:/bin", &[]);
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains(&format!("WARNING: {} is writable by anyone", to.display())),
        "{said}"
    );
    assert!(!said.contains("inside your home"), "{said}");
}

/// Where the default directory is not root's alone (Homebrew's on an Intel Mac), sgw goes to
/// the fallback, which `/etc/paths.d/sgw` puts on PATH on macOS.
#[test]
fn a_default_directory_that_is_not_root_s_alone_falls_back() {
    let f = Fixture::new(true, false);
    std::fs::create_dir_all(&f.default_dir).unwrap();
    chmod(&f.default_dir, 0o777);
    let out = f.run(&[], "/usr/bin:/bin", &[]);
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(f.fallback_dir.join("sgw").exists(), "{said}");
    assert!(!f.default_dir.join("sgw").exists(), "{said}");
    assert!(said.contains("is not root's alone"), "{said}");
    assert_eq!(
        std::fs::read_to_string(f.paths_d.join("sgw")).unwrap(),
        format!("{}\n", f.fallback_dir.display())
    );
    assert!(said.contains("open a new terminal"), "{said}");
}

/// Linux leaves PATH to the operator.
#[test]
fn on_linux_the_fallback_is_not_put_on_path() {
    let f = Fixture::new(false, false);
    std::fs::create_dir_all(&f.default_dir).unwrap();
    chmod(&f.default_dir, 0o777);
    let out = f.run(&[], "/usr/bin:/bin", &[]);
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(f.fallback_dir.join("sgw").exists(), "{said}");
    assert!(!f.paths_d.join("sgw").exists(), "{said}");
    assert!(said.contains("is not on your PATH"), "{said}");
}

/// Directories that are this user's, not root's (Homebrew's `/usr/local/bin` on an Intel Mac,
/// 0755): neither the default nor the fallback is taken, and nothing is written.
#[test]
fn directories_of_yours_are_not_root_s() {
    let f = Fixture::new(false, false);
    f.root_is_someone_else();
    std::fs::create_dir_all(&f.default_dir).unwrap();
    chmod(&f.default_dir, 0o755);
    let out = f.run(&[], "/usr/bin:/bin", &[]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("is root's alone"), "{said}");
    assert!(!f.default_dir.join("sgw").exists(), "{said}");
    assert!(!f.fallback_dir.exists(), "{said}");
    assert_eq!(f.sudo_calls(), "");
}

/// `--to` a directory of yours outside the home: installed, and said to be yours.
#[test]
fn a_directory_of_yours_is_warned_about() {
    let f = Fixture::new(false, false);
    f.root_is_someone_else();
    let to = f.root.join("mine");
    let out = f.run(&["--to", to.to_str().unwrap()], "/usr/bin:/bin", &[]);
    let said = text(&out);
    assert!(out.status.success(), "{said}");
    assert!(to.join("sgw").exists(), "{said}");
    assert!(
        said.contains(&format!("WARNING: {} is yours", f.root.display())),
        "{said}"
    );
}

/// Through sudo into a directory that is not root's alone: refused before anything is written
/// (a staging directory there could be swapped for a link).
#[test]
fn sudo_never_writes_into_a_directory_someone_else_can_change() {
    let f = Fixture::new(false, false);
    f.root_is_someone_else();
    let to = f.root.join("locked");
    std::fs::create_dir_all(&to).unwrap();
    chmod(&to, 0o555);
    let out = f.run(
        &["--to", to.to_str().unwrap()],
        "/usr/bin:/bin",
        &[("UNLOCK", to.to_str().unwrap())],
    );
    chmod(&to, 0o755);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("as root, sgw goes only to"), "{said}");
    assert_eq!(std::fs::read_dir(&to).unwrap().count(), 0, "{said}");
}
