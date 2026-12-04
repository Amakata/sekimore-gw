//! End-to-end tests that drive the relay with the real git / ssh clients.
//!
//! The upstream is `LocalGitUpstream` (`git receive-pack` / `git upload-pack` against a local bare repo),
//! so the whole pkt-line / side-band rewriting path is exercised over the real protocol.
//! Skipped where `git` and `ssh` are unavailable (fails instead when `SEKIMORE_E2E_REQUIRED=1`).

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use sekimore_relay::audit::Audit;
use sekimore_relay::config::Limits;
use sekimore_relay::git::pack::testutil::{insert_only_delta, pack, sha_of, Entry};
use sekimore_relay::git::upstream_local::LocalGitUpstream;
use sekimore_relay::git::GitContext;
use sekimore_relay::github::upstream_token::UpstreamTokenStore;
use sekimore_relay::github::GitHub;
use sekimore_relay::policy::{Mode, Project, RepoPolicy, SigningMode};
use sekimore_relay::ssh::authorized_keys::AuthorizedKeys;
use sekimore_relay::ssh::{load_or_create_host_key, server_config, SshServer};
use std::os::unix::fs::PermissionsExt;
use tokio::net::TcpListener;
use url::Url;

fn have(bin: &str) -> bool {
    // Look the name up on PATH rather than run it: the three tools disagree on how to ask for a
    // version (ssh wants -V, ssh-keygen has no such flag and exits 1 on any of them), and a
    // probe that exits non-zero read as "absent" — which made the signed-tag test skip
    // wherever SEKIMORE_E2E_REQUIRED was unset and fail wherever it was set.
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let p = dir.join(bin);
                p.is_file()
                    && std::fs::metadata(&p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
            })
        })
        .unwrap_or(false)
}

/// Skip when the required tools are missing (CI makes them mandatory).
macro_rules! require_tools {
    () => {
        if !have("git") || !have("ssh") {
            if std::env::var("SEKIMORE_E2E_REQUIRED").is_ok() {
                panic!("git and ssh are required for e2e tests");
            }
            eprintln!("skipping: git/ssh not available");
            return;
        }
    };
}

struct E2e {
    dir: tempfile::TempDir,
    addr: SocketAddr,
    root: PathBuf,
    key_path: PathBuf,
    recorder: common::Recorder,
    audit_path: PathBuf,
}

impl E2e {
    fn url(&self, repo: &str) -> String {
        format!("ssh://git@127.0.0.1:{}/{repo}.git", self.addr.port())
    }
    fn bare(&self, repo: &str) -> PathBuf {
        self.root.join(format!("{repo}.git"))
    }
    fn ssh_cmd(&self) -> String {
        format!(
            "ssh -i {} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR",
            self.key_path.display()
        )
    }
    /// Run git with an isolated HOME, so none of the user's settings (signing and the like) leak in.
    fn git(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", self.dir.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_SSH_COMMAND", self.ssh_cmd())
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "e2e")
            .env("GIT_AUTHOR_EMAIL", "e2e@example.invalid")
            .env("GIT_COMMITTER_NAME", "e2e")
            .env("GIT_COMMITTER_EMAIL", "e2e@example.invalid")
            .output()
            .expect("run git")
    }
    fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let o = self.git(cwd, args);
        assert!(
            o.status.success(),
            "git {:?} failed:\n{}\n{}",
            args,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }
    fn bare_ref(&self, repo: &str, r: &str) -> Option<String> {
        let o = Command::new("git")
            .args(["rev-parse", "--verify", "-q", r])
            .current_dir(self.bare(repo))
            .output()
            .unwrap();
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    }
    fn commit_file(&self, work: &Path, name: &str, content: &[u8]) -> String {
        std::fs::write(work.join(name), content).unwrap();
        self.ok(work, &["add", name]);
        self.ok(work, &["commit", "-q", "-m", &format!("add {name}")]);
        self.ok(work, &["rev-parse", "HEAD"]).trim().to_string()
    }
}

async fn setup(grants: &[&str]) -> E2e {
    setup_tuned(grants, |_| {}).await
}

/// As `setup`, with a last word on the project — a repository's tag globs, say.
async fn setup_tuned(grants: &[&str], tune: impl FnOnce(&mut Project)) -> E2e {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("upstream");
    for repo in ["LibOrg/awesome-lib", "VendorOrg/reference-impl"] {
        let bare = root.join(format!("{repo}.git"));
        std::fs::create_dir_all(&bare).unwrap();
        let o = Command::new("git")
            .args(["init", "-q", "--bare", "-b", "main"])
            .current_dir(&bare)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        for (k, v) in [
            ("receive.denyNonFastForwards", "true"),
            ("receive.advertisePushOptions", "true"),
        ] {
            Command::new("git")
                .args(["config", k, v])
                .current_dir(&bare)
                .output()
                .unwrap();
        }
    }
    // Client key
    let key_path = dir.path().join("id_ed25519");
    let o = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let pubkey = std::fs::read_to_string(dir.path().join("id_ed25519.pub")).unwrap();

    let keys = Arc::new(AuthorizedKeys::new(&dir.path().join("authorized_keys"), 8));
    keys.add(&pubkey).unwrap();
    let host_key = load_or_create_host_key(&dir.path().join("host_key")).unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(Audit::new(Some(&audit_path), false).unwrap());

    let (api_base, recorder) = common::mock_github().await;
    let graphql = Url::parse(&format!(
        "{}/graphql",
        api_base.as_str().trim_end_matches("/api/v3").to_string() + "/api"
    ))
    .unwrap();
    let store = Arc::new(UpstreamTokenStore::in_memory(
        "upstream.test",
        &dir.path().join("upstream_token"),
    ));
    store
        .save("upstream.test", "gho_test", "repo")
        .await
        .unwrap();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let gh = Arc::new(GitHub::new(api_base, graphql, http, store, audit.clone()));

    let mut project = Project::new("case-a")
        .with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &["main", "develop"])
        .with_repo("VendorOrg/reference-impl", Mode::ReadOnly, &[]);
    for g in grants {
        project = project.grant(g);
    }
    tune(&mut project);
    let ctx = Arc::new(GitContext {
        project,
        host: String::new(),
        upstream: Arc::new(LocalGitUpstream::new(&root)),
        forge: Some(Arc::new(sekimore_relay::forge::github::GitHubRelay::new(
            gh,
        ))),
        audit: audit.clone(),
        limits: Limits {
            idle_timeout: Duration::from_secs(20),
            ..Limits::default()
        },
    });
    let server = SshServer::new(
        server_config(host_key, Duration::from_secs(120)),
        ctx,
        keys,
        audit,
        8,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(server.run(listener));
    E2e {
        dir,
        addr,
        root,
        key_path,
        recorder,
        audit_path,
    }
}

/// Seed the upstream bare repo with an initial commit on main, directly over the file transport.
const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

/// `git cat-file <kind> <rev>` in the bare upstream, as text.
fn cat_file(e: &E2e, repo: &str, rev: &str, kind: &str) -> String {
    String::from_utf8_lossy(&cat_file_raw(e, repo, rev, kind))
        .trim()
        .to_string()
}

/// The same, raw — a commit object's exact bytes, which a delta's base size has to match.
fn cat_file_raw(e: &E2e, repo: &str, rev: &str, kind: &str) -> Vec<u8> {
    let args: Vec<&str> = if kind == "tree" && rev.ends_with("^{tree}") {
        vec!["rev-parse", rev]
    } else {
        vec!["cat-file", kind, rev]
    };
    let o = Command::new("git")
        .args(&args)
        .current_dir(e.bare(repo))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    o.stdout
}

fn hex_into(hex: &str, out: &mut [u8; 20]) {
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("a sha");
    }
}

/// Speak `git-receive-pack` over the relay's SSH directly, with a pack of our own making.
///
/// `git push` will not build the pack this is for, and the point of the check is the client that
/// does not behave like `git push`.
fn raw_receive_pack(
    e: &E2e,
    repo: &str,
    old: &str,
    new: &str,
    name: &str,
    pack_bytes: &[u8],
) -> Output {
    use std::io::Write;
    let mut input = Vec::new();
    // One command line, `report-status` so the refusal comes back as an ng rather than a hang up
    let line = format!("{old} {new} {name}\0report-status\n");
    input.extend_from_slice(format!("{:04x}", line.len() + 4).as_bytes());
    input.extend_from_slice(line.as_bytes());
    input.extend_from_slice(b"0000");
    input.extend_from_slice(pack_bytes);

    let mut child = Command::new("ssh")
        .args([
            "-i",
            e.key_path.to_str().unwrap(),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-p",
            &e.addr.port().to_string(),
            "git@127.0.0.1",
            &format!("git-receive-pack '{repo}.git'"),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run ssh");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&input)
        .expect("write the command section and pack");
    drop(child.stdin.take());
    child.wait_with_output().expect("wait for ssh")
}

/// `seed_main`, returning the sha it left on main.
fn seed_main_sha(e: &E2e, repo: &str) -> String {
    seed_main(e, repo);
    e.bare_ref(repo, "refs/heads/main").unwrap()
}

fn seed_main(e: &E2e, repo: &str) -> PathBuf {
    let seed = e
        .dir
        .path()
        .join(format!("seed-{}", repo.replace('/', "_")));
    std::fs::create_dir_all(&seed).unwrap();
    e.ok(&seed, &["init", "-q", "-b", "main"]);
    e.commit_file(&seed, "README.md", b"hello\n");
    let bare = e.bare(repo);
    e.ok(
        &seed,
        &["push", "-q", bare.to_str().unwrap(), "HEAD:refs/heads/main"],
    );
    seed
}

fn clone(e: &E2e, repo: &str, name: &str) -> PathBuf {
    let work = e.dir.path().join(name);
    let o = e.git(
        e.dir.path(),
        &["clone", "-q", &e.url(repo), work.to_str().unwrap()],
    );
    assert!(
        o.status.success(),
        "clone failed:\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    work
}

/// #158: a project whose branches follow its own convention. `refs/pr/<branch>` puts the commits
/// on exactly the branch the agent named, and the pull request opens against the default branch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refs_pr_push_uses_the_name_the_agent_chose() {
    require_tools!();
    let e = setup_tuned(&["pr:create"], |p| {
        for r in &mut p.repos {
            r.push = vec!["feature/*".into(), "fix/*".into()];
            // `refs/pr/` opens against the default branch, so the project leaves the base open
            r.bases = vec![];
        }
    })
    .await;
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");

    let sha = e.commit_file(&work, "feature.txt", b"feature\n");
    let o = e.git(&work, &["push", "origin", "HEAD:refs/pr/feature/login"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "push failed:\n{err}");

    // The name reaches upstream unchanged: no prefix, no sha appended.
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/feature/login")
            .as_deref(),
        Some(sha.as_str()),
        "{err}"
    );

    // The pull request opens from that branch, against the default branch the relay read.
    let rec = common::recorded(&e.recorder);
    let pulls: Vec<_> = rec
        .iter()
        .filter(|c| c.path.ends_with("/pulls") && c.body.get("head").is_some())
        .collect();
    assert_eq!(pulls.len(), 1, "{rec:?}");
    assert_eq!(pulls[0].body["head"], "feature/login");
    assert_eq!(pulls[0].body["base"], "main");

    // A name outside the project's globs is refused, and says so.
    let sha2 = e.commit_file(&work, "other.txt", b"other\n");
    let o = e.git(&work, &["push", "origin", "HEAD:refs/pr/hotfix/x"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "a name outside push must be refused");
    assert!(err.contains("refs/pr/hotfix/x"), "{err}");
    assert!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/hotfix/x")
            .is_none(),
        "nothing may reach upstream when the name is refused"
    );
    let _ = sha2;
}

/// #158: `refs/pr/` opens against the default branch, which the relay cannot learn before the
/// push reaches upstream. A repository that restricts `bases` would otherwise have its base
/// checked only after the branch was already written, so the spelling is refused up front —
/// nothing reaches upstream, which is what `plan_push` promises.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refs_pr_is_refused_where_bases_would_be_checked_too_late() {
    require_tools!();
    let e = setup_tuned(&["pr:create"], |p| {
        for r in &mut p.repos {
            r.push = vec!["feature/*".into()];
            r.bases = vec!["develop".into()];
        }
    })
    .await;
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    e.commit_file(&work, "f.txt", b"f\n");

    let o = e.git(&work, &["push", "origin", "HEAD:refs/pr/feature/login"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "must be refused:\n{err}");
    assert!(err.contains("bases"), "{err}");
    // The refusal happens before the upstream is touched, unlike a base rejected in stage E.
    assert!(
        !err.contains("push ok"),
        "the branch must not reach upstream first:\n{err}"
    );
    assert!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/feature/login")
            .is_none(),
        "nothing may reach upstream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clone_then_refs_for_push_creates_branch_and_pr() {
    require_tools!();
    let e = setup(&["pr:create"]).await;
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    assert!(work.join("README.md").exists());

    let sha = e.commit_file(&work, "feature.txt", b"feature\n");
    let o = e.git(&work, &["push", "origin", "HEAD:refs/for/main"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "push failed:\n{err}");
    assert!(err.contains("sekimore: created PR #42"), "{err}");
    assert!(
        !err.contains("unknown ref") && !err.contains("expecting report"),
        "{err}"
    );
    assert!(
        err.contains("refs/for/main"),
        "client output must show the ref it pushed: {err}"
    );

    let branch = format!("refs/heads/sekimore/main-{}", &sha[..7]);
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", &branch).as_deref(),
        Some(sha.as_str())
    );
    assert!(
        e.bare_ref("LibOrg/awesome-lib", "refs/for/main").is_none(),
        "refs/for/* must not exist upstream"
    );

    let rec = common::recorded(&e.recorder);
    assert_eq!(rec.len(), 1, "{rec:?}");
    assert_eq!(rec[0].path, "/api/v3/repos/LibOrg/awesome-lib/pulls");
    assert_eq!(rec[0].body["head"], format!("sekimore/main-{}", &sha[..7]));
    assert_eq!(rec[0].body["base"], "main");
    assert!(rec[0]
        .headers
        .iter()
        .any(|(k, v)| k == "user-agent" && v.starts_with("sekimore-relay/")));

    // Re-pushing the same commit is idempotent (no "already exists")
    let o = e.git(&work, &["push", "origin", "HEAD:refs/for/main"]);
    assert!(
        o.status.success(),
        "re-push failed:\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", &branch).as_deref(),
        Some(sha.as_str())
    );

    // A fetch (upload-pack passed through unchanged) sees the sekimore branch
    let out = e.ok(&work, &["ls-remote", "origin"]);
    assert!(out.contains(&branch), "{out}");
    let audit = std::fs::read_to_string(&e.audit_path).unwrap();
    assert!(audit.contains("\"event\":\"refs_for_rewritten\""));
    assert!(audit.contains("\"event\":\"pr_created\""));
    assert!(audit.contains("\"event\":\"relay_ok\""));
    // #228: each entry names the path-ledger edge it records — the agent's session with the
    // relay, the relay's connection to the upstream, and the relay's call to the API
    let on = |event: &str| {
        audit
            .lines()
            .find(|l| l.contains(&format!("\"event\":\"{event}\"")))
            .unwrap_or_else(|| panic!("no {event} in {audit}"))
            .to_string()
    };
    assert!(
        on("refs_for_rewritten").contains("\"edge\":\"dev.relay.ssh\""),
        "{audit}"
    );
    assert!(
        on("relay_ok").contains("\"edge\":\"relay.ssh.upstream\""),
        "{audit}"
    );
    assert!(
        on("pr_created").contains("\"edge\":\"relay.github.api\""),
        "{audit}"
    );
    assert!(
        on("api_call").contains("\"edge\":\"relay.github.api\""),
        "{audit}"
    );
}

/// #549: a glob in `bases` lets `refs/for/<base>` name a base with slashes. The head the relay
/// writes keeps them, the PR is opened against the base as pushed, nothing is written on the base
/// side, and a base just outside the glob is refused before anything reaches upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refs_for_a_base_with_slashes_under_a_bases_glob() {
    require_tools!();
    let e = setup_tuned(&["pr:create"], |p| {
        for r in &mut p.repos {
            r.bases = vec!["main".into(), "feat/*".into()];
        }
    })
    .await;
    seed_main(&e, "LibOrg/awesome-lib");
    let seed = e.dir.path().join("seed-LibOrg_awesome-lib");
    e.ok(
        &seed,
        &[
            "push",
            "-q",
            e.bare("LibOrg/awesome-lib").to_str().unwrap(),
            "HEAD:refs/heads/feat/login",
        ],
    );
    let base_sha = e
        .bare_ref("LibOrg/awesome-lib", "refs/heads/feat/login")
        .unwrap();
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    let sha = e.commit_file(&work, "login.txt", b"login\n");

    let o = e.git(&work, &["push", "origin", "HEAD:refs/for/feat/login"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "push failed:\n{err}");
    assert!(err.contains("sekimore: created PR #42"), "{err}");
    let head = format!("sekimore/feat/login-{}", &sha[..7]);
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", &format!("refs/heads/{head}"))
            .as_deref(),
        Some(sha.as_str())
    );
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/feat/login")
            .as_deref(),
        Some(base_sha.as_str()),
        "the base must not move"
    );
    let rec = common::recorded(&e.recorder);
    assert_eq!(rec.len(), 1, "{rec:?}");
    assert_eq!(rec[0].body["head"], head);
    assert_eq!(rec[0].body["base"], "feat/login");

    for base in ["feature/login", "feat", "Feat/login"] {
        let o = e.git(&work, &["push", "origin", &format!("HEAD:refs/for/{base}")]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "{base} must be refused:\n{err}");
        assert!(
            err.contains(&format!("base branch {base} is not allowed")),
            "{base}: {err}"
        );
    }
    // the pattern text is not a ref name, so git or the relay refuses it before `bases` is read
    let o = e.git(&work, &["push", "origin", "HEAD:refs/for/feat/*"]);
    assert!(!o.status.success());
    assert_eq!(common::recorded(&e.recorder).len(), 1, "no further PR");
    let out = e.ok(&work, &["ls-remote", "origin"]);
    assert_eq!(out.matches("refs/heads/sekimore/").count(), 1, "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiple_refs_for_and_push_options_and_atomic() {
    require_tools!();
    let e = setup(&["pr:create"]).await;
    seed_main(&e, "LibOrg/awesome-lib");
    // Create develop as well
    let seed = e.dir.path().join("seed-LibOrg_awesome-lib");
    e.ok(
        &seed,
        &[
            "push",
            "-q",
            e.bare("LibOrg/awesome-lib").to_str().unwrap(),
            "HEAD:refs/heads/develop",
        ],
    );
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    let sha = e.commit_file(&work, "two.txt", b"two\n");

    let o = e.git(
        &work,
        &[
            "push",
            "--atomic",
            "--push-option=ci.skip",
            "origin",
            "HEAD:refs/for/main",
            "HEAD:refs/for/develop",
        ],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "push failed:\n{err}");
    assert!(e
        .bare_ref(
            "LibOrg/awesome-lib",
            &format!("refs/heads/sekimore/main-{}", &sha[..7])
        )
        .is_some());
    assert!(e
        .bare_ref(
            "LibOrg/awesome-lib",
            &format!("refs/heads/sekimore/develop-{}", &sha[..7])
        )
        .is_some());
    let rec = common::recorded(&e.recorder);
    assert_eq!(rec.len(), 2, "{rec:?}");
    let bases: Vec<String> = rec
        .iter()
        .map(|r| r.body["base"].as_str().unwrap().to_string())
        .collect();
    assert!(
        bases.contains(&"main".to_string()) && bases.contains(&"develop".to_string()),
        "{bases:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_denials_are_explicit_and_leave_upstream_untouched() {
    require_tools!();
    let e = setup(&["pr:create"]).await;
    seed_main(&e, "LibOrg/awesome-lib");
    seed_main(&e, "VendorOrg/reference-impl");
    let main_sha = e.bare_ref("LibOrg/awesome-lib", "refs/heads/main").unwrap();
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    e.commit_file(&work, "x.txt", b"x\n");

    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["push", "origin", "HEAD:refs/heads/main"],
            "outside the allowed push namespace",
        ),
        (
            vec!["push", "origin", "HEAD:refs/for/production"],
            "base branch production is not allowed",
        ),
        (
            vec!["push", "origin", "HEAD:refs/tags/v1"],
            "tag is not allowed for this repository",
        ),
        (
            vec![
                "push",
                "origin",
                "HEAD:refs/heads/sekimore/x",
                "HEAD:refs/heads/main",
            ],
            "outside the allowed push namespace",
        ),
    ];
    for (args, want) in cases {
        let o = e.git(&work, &args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "{args:?} must fail:\n{err}");
        assert!(err.contains(want), "{args:?}: {err}");
        // Rejections come back as an ng in report-status rather than a disconnect, so git prints remote rejected instead of "hung up"
        assert!(err.contains("[remote rejected]"), "{args:?}: {err}");
        assert!(!err.contains("hung up"), "{args:?}: {err}");
    }
    // Deletes are denied by default
    e.ok(&work, &["push", "origin", "HEAD:refs/heads/sekimore/x"]);
    let o = e.git(&work, &["push", "origin", ":refs/heads/sekimore/x"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr)
        .contains("deleting refs/heads/sekimore/x is not allowed"));
    assert!(e
        .bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/x")
        .is_some());
    // main has not moved
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/main").unwrap(),
        main_sha
    );
    assert!(e.bare_ref("LibOrg/awesome-lib", "refs/tags/v1").is_none());

    // Outside the project
    let o = e.git(e.dir.path(), &["ls-remote", &e.url("Attacker/evil")]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("is not in project"));
    // read-only: clone succeeds, push is denied
    let ro = clone(&e, "VendorOrg/reference-impl", "ro");
    e.commit_file(&ro, "y.txt", b"y\n");
    let o = e.git(&ro, &["push", "origin", "HEAD:refs/heads/sekimore/y"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("read-only"));
    assert!(
        common::recorded(&e.recorder).is_empty(),
        "no PR must be created"
    );
}

/// #89: a tag that is already published may not be moved, while cutting a new one still works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_published_tag_cannot_be_moved_but_a_new_one_still_goes_up() {
    require_tools!();
    let e = setup_tuned(&[], |p| {
        for r in &mut p.repos {
            r.tags = vec!["v*".to_string()];
            // This test is about moving a tag, not about what kind of tag; the tags below are
            // plain `-a` ones, which the signed_tags default would refuse first
            r.signed_tags = false;
        }
    })
    .await;
    seed_main(&e, "LibOrg/awesome-lib");
    // The bare upstream here refuses non-fast-forwards; GitHub does not, and in #89 it did not.
    // Turning it off leaves the relay as the only thing between the force push and the tag.
    Command::new("git")
        .args(["config", "receive.denyNonFastForwards", "false"])
        .current_dir(e.bare("LibOrg/awesome-lib"))
        .output()
        .unwrap();
    let work = clone(&e, "LibOrg/awesome-lib", "work");

    e.ok(&work, &["tag", "-a", "v1", "-m", "v1"]);
    e.ok(&work, &["push", "origin", "v1"]);
    let published = e.bare_ref("LibOrg/awesome-lib", "refs/tags/v1").unwrap();

    // Move v1 onto another commit and force it up, exactly as in the issue.
    e.commit_file(&work, "x.txt", b"x\n");
    e.ok(&work, &["tag", "-f", "-a", "v1", "-m", "v1 again"]);
    let o = e.git(&work, &["push", "--force", "origin", "v1"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "moving v1 must fail:\n{err}");
    assert!(
        err.contains("updating refs/tags/v1 is not allowed"),
        "{err}"
    );
    assert!(err.contains("cut a new version"), "{err}");
    assert!(err.contains("[remote rejected]"), "{err}");
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", "refs/tags/v1").unwrap(),
        published,
        "the published tag must still name what it named"
    );
    // Its own audit event, not an ordinary push denial.
    let audit = std::fs::read_to_string(&e.audit_path).unwrap();
    assert!(
        audit.contains("push_denied_tag_update_not_allowed"),
        "{audit}"
    );

    // A version that is not there yet still goes up.
    e.ok(&work, &["tag", "-a", "v2", "-m", "v2"]);
    e.ok(&work, &["push", "origin", "v2"]);
    assert!(e.bare_ref("LibOrg/awesome-lib", "refs/tags/v2").is_some());
}

/// #89, second half: a tag goes up only as a signed tag object. Decided from the pack itself,
/// after the command section was already accepted, by withholding the pack's trailer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_signed_tag_object_goes_up() {
    require_tools!();
    if !have("ssh-keygen") {
        if std::env::var("SEKIMORE_E2E_REQUIRED").is_ok() {
            panic!("ssh-keygen is required for the signed-tag test");
        }
        eprintln!("skipping: ssh-keygen not available");
        return;
    }
    let e = setup_tuned(&[], |p| {
        for r in &mut p.repos {
            r.tags = vec!["v*".to_string()];
        }
    })
    .await;
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");

    // A lightweight tag: the name points straight at the commit, which the upstream already has
    e.ok(&work, &["tag", "v1"]);
    let o = e.git(&work, &["push", "origin", "v1"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "a lightweight tag must fail:\n{err}");
    assert!(err.contains("pushing refs/tags/v1 is not allowed"), "{err}");
    assert!(err.contains("git tag -s"), "{err}");
    assert!(err.contains("[remote rejected]"), "{err}");
    assert!(!err.contains("hung up"), "{err}");
    assert!(e.bare_ref("LibOrg/awesome-lib", "refs/tags/v1").is_none());

    // An annotated tag without a signature — how 0.2.18 got its first tag
    e.ok(&work, &["tag", "-a", "v2", "-m", "v2"]);
    let o = e.git(&work, &["push", "origin", "v2"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "an unsigned tag must fail:\n{err}");
    assert!(err.contains("without a signature"), "{err}");
    assert!(err.contains("[remote rejected]"), "{err}");
    assert!(e.bare_ref("LibOrg/awesome-lib", "refs/tags/v2").is_none());

    // Its own audit event
    let audit = std::fs::read_to_string(&e.audit_path).unwrap();
    assert!(audit.contains("push_denied_tag_not_signed"), "{audit}");

    // A signed one (SSH format, the one this project uses) goes up
    let key = e.dir.path().join("signing_ed25519");
    let o = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let key_arg = format!("user.signingkey={}", key.display());
    e.ok(
        &work,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &key_arg,
            "tag",
            "-s",
            "v3",
            "-m",
            "v3",
        ],
    );
    e.ok(&work, &["push", "origin", "v3"]);
    assert!(e.bare_ref("LibOrg/awesome-lib", "refs/tags/v3").is_some());

    // and a second signed one, pushed alone, when the first is already upstream: this is the
    // shape a release is, and where a thin pack could have deltified against the first
    e.commit_file(&work, "next.txt", b"next\n");
    e.ok(
        &work,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &key_arg,
            "tag",
            "-s",
            "v4",
            "-m",
            "v4",
        ],
    );
    e.ok(&work, &["push", "origin", "v4"]);
    assert!(e.bare_ref("LibOrg/awesome-lib", "refs/tags/v4").is_some());
}

/// #59: with `signing: required`, a branch push carrying an unsigned commit is refused, and a
/// signed one goes up. Decided from the pack, the same way the tag check is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signing_required_refuses_an_unsigned_commit_and_takes_a_signed_one() {
    require_tools!();
    if !have("ssh-keygen") {
        if std::env::var("SEKIMORE_E2E_REQUIRED").is_ok() {
            panic!("ssh-keygen is required for the signing test");
        }
        eprintln!("skipping: ssh-keygen not available");
        return;
    }
    // pr:create so that the refs/for case below gets as far as the pack
    let e = setup_tuned(&["pr:create"], |p| {
        for r in &mut p.repos {
            r.signing = SigningMode::Required;
        }
    })
    .await;
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");

    // Unsigned: the shape every push had before this existed
    e.commit_file(&work, "a.txt", b"a\n");
    let o = e.git(&work, &["push", "origin", "HEAD:refs/heads/sekimore/topic"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "an unsigned commit must fail:\n{err}");
    assert!(err.contains("carries no signature"), "{err}");
    // The message has to name both ways out: sign it, or change the policy
    assert!(err.contains("git commit -S"), "{err}");
    assert!(err.contains("signing: optional"), "{err}");
    assert!(err.contains("[remote rejected]"), "{err}");
    assert!(!err.contains("hung up"), "{err}");
    assert!(e
        .bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/topic")
        .is_none());
    let audit = std::fs::read_to_string(&e.audit_path).unwrap();
    assert!(audit.contains("push_denied_commit_not_signed"), "{audit}");

    // Signed, with the same key shape the dev container uses
    let key = e.dir.path().join("signing_ed25519");
    let o = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let key_arg = format!("user.signingkey={}", key.display());
    let sign = |args: &[&str]| {
        let mut v = vec!["-c", "gpg.format=ssh", "-c", &key_arg];
        v.extend_from_slice(args);
        e.ok(&work, &v)
    };
    sign(&["commit", "-q", "--amend", "--no-edit", "-S"]);
    e.ok(&work, &["push", "origin", "HEAD:refs/heads/sekimore/topic"]);
    assert!(e
        .bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/topic")
        .is_some());

    // Pointing a second branch at a commit the upstream already has sends an empty pack. There
    // is nothing to judge, and refusing it would be a refusal with no commit behind it.
    e.ok(&work, &["push", "origin", "HEAD:refs/heads/sekimore/same"]);
    assert!(e
        .bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/same")
        .is_some());

    // A second push on top: one signed commit and one not. The tip being signed must not carry
    // the unsigned commit underneath it.
    e.commit_file(&work, "b.txt", b"b\n");
    std::fs::write(work.join("c.txt"), b"c\n").unwrap();
    e.ok(&work, &["add", "c.txt"]);
    sign(&["commit", "-q", "-m", "signed tip", "-S"]);
    let o = e.git(&work, &["push", "origin", "HEAD:refs/heads/sekimore/topic"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success(),
        "an unsigned commit under a signed tip must fail:\n{err}"
    );
    assert!(err.contains("carries no signature"), "{err}");

    // refs/for goes to a branch too, so it is judged the same way
    let o = e.git(&work, &["push", "origin", "HEAD:refs/for/main"]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("carries no signature"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// #59, the bypass: an unsigned commit smuggled in as a delta against an object the upstream has.
///
/// `git push` does not build this pack — `pack-objects` offers only trees and blobs as thin bases
/// — so it is written by hand and pushed by speaking receive-pack directly, which is what an agent
/// that wanted to get around the check would do. Without the boundary lookup the relay sees an
/// empty `by_sha`, reads that as "the upstream already has it", and the commit goes up unsigned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsigned_commit_cannot_arrive_as_a_delta_on_an_upstream_object() {
    require_tools!();
    let e = setup_tuned(&[], |p| {
        for r in &mut p.repos {
            r.signing = SigningMode::Required;
        }
    })
    .await;
    let main_sha = seed_main_sha(&e, "LibOrg/awesome-lib");

    // The commit to smuggle: unsigned, parented on main so the upstream can apply it.
    let tree = cat_file(
        &e,
        "LibOrg/awesome-lib",
        &format!("{main_sha}^{{tree}}"),
        "tree",
    );
    let unsigned = format!(
        "tree {tree}\nparent {main_sha}\nauthor e2e <e2e@example.invalid> 0 +0000\ncommitter e2e <e2e@example.invalid> 0 +0000\n\nsmuggled\n"
    );
    let tip = sha_of("commit", unsigned.as_bytes());
    // …as a delta against main's own commit object, which the upstream holds and the pack does not
    let base = cat_file_raw(&e, "LibOrg/awesome-lib", &main_sha, "commit");
    let delta = insert_only_delta(&base, unsigned.as_bytes());
    let mut base_sha = [0u8; 20];
    hex_into(&main_sha, &mut base_sha);
    let crafted = pack(&[Entry::RefDelta {
        base_sha,
        delta: &delta,
    }]);

    let out = raw_receive_pack(
        &e,
        "LibOrg/awesome-lib",
        ZERO_SHA,
        &tip,
        "refs/heads/sekimore/smuggled",
        &crafted,
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("not on the upstream"),
        "the smuggled commit must be refused:\n{text}"
    );
    assert!(text.contains("--no-thin"), "{text}");
    assert!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/smuggled")
            .is_none(),
        "the ref must not have moved"
    );
    let audit = std::fs::read_to_string(&e.audit_path).unwrap();
    assert!(audit.contains("push_denied_commit_not_signed"), "{audit}");
}

/// #140: two signed commits, the second sent as a delta against the first — the shape
/// `pack-objects` gives two alike commits in one push. The relay has to apply the delta to see the
/// second commit's signature, and then let it through to the upstream.
///
/// Built by hand, because whether `git push` deltifies two commits depends on how alike they are;
/// this pack always has the delta.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_signed_commits_one_a_delta_on_the_other_go_up() {
    require_tools!();
    let e = setup_tuned(&[], |p| {
        for r in &mut p.repos {
            r.signing = SigningMode::Required;
        }
    })
    .await;
    let main_sha = seed_main_sha(&e, "LibOrg/awesome-lib");
    let tree = cat_file(
        &e,
        "LibOrg/awesome-lib",
        &format!("{main_sha}^{{tree}}"),
        "tree",
    );
    // The relay checks that a signature is present, not whose it is; the upstream here is a bare
    // repository that verifies nothing. So a well-formed gpgsig header is all a commit needs.
    let commit = |parent: &str, message: &str| {
        format!(
            "tree {tree}\nparent {parent}\nauthor e2e <e2e@example.invalid> 0 +0000\ncommitter e2e <e2e@example.invalid> 0 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ==\n -----END SSH SIGNATURE-----\n\n{message}\n"
        )
    };
    let first = commit(&main_sha, "first");
    let first_sha = sha_of("commit", first.as_bytes());
    let second = commit(&first_sha, "second");
    let tip = sha_of("commit", second.as_bytes());
    let delta = insert_only_delta(first.as_bytes(), second.as_bytes());
    let crafted = pack(&[
        Entry::Whole(1, first.as_bytes()),
        Entry::OfsDelta {
            back: 1,
            delta: &delta,
        },
    ]);

    let out = raw_receive_pack(
        &e,
        "LibOrg/awesome-lib",
        ZERO_SHA,
        &tip,
        "refs/heads/sekimore/two",
        &crafted,
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/two")
            .as_deref(),
        Some(tip.as_str()),
        "the push must go through:\n{text}"
    );
}

/// The other side of the same question: a branch cut from a commit the upstream really does have.
/// It leaves the pack at a sha nothing advertised, and it has to be allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_branch_cut_from_an_older_upstream_commit_is_allowed() {
    require_tools!();
    if !have("ssh-keygen") {
        if std::env::var("SEKIMORE_E2E_REQUIRED").is_ok() {
            panic!("ssh-keygen is required for the signing test");
        }
        return;
    }
    let e = setup_tuned(&[], |p| {
        for r in &mut p.repos {
            r.signing = SigningMode::Required;
        }
    })
    .await;
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    let key = e.dir.path().join("signing_ed25519");
    assert!(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .unwrap()
        .status
        .success());
    let key_arg = format!("user.signingkey={}", key.display());
    let commit_signed = |msg: &str, file: &str| {
        std::fs::write(work.join(file), b"x\n").unwrap();
        e.ok(&work, &["add", file]);
        e.ok(
            &work,
            &[
                "-c",
                "gpg.format=ssh",
                "-c",
                &key_arg,
                "commit",
                "-q",
                "-S",
                "-m",
                msg,
            ],
        );
        e.ok(&work, &["rev-parse", "HEAD"]).trim().to_string()
    };
    let b = commit_signed("first", "a.txt");
    e.ok(&work, &["push", "origin", "HEAD:refs/heads/sekimore/topic"]);
    let _c = commit_signed("second", "b.txt");
    e.ok(&work, &["push", "origin", "HEAD:refs/heads/sekimore/topic"]);

    // `b` is now an ancestor of the topic tip, so it is upstream history that nothing advertises.
    // The push below sends no objects at all and leaves the pack straight away at `b`.
    let o = e.git(
        &work,
        &["push", "origin", &format!("{b}:refs/heads/sekimore/fromB")],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success(),
        "without the upstream confirming `b`, this has to fail closed:\n{err}"
    );
    assert!(err.contains("not on the upstream"), "{err}");

    // Once the upstream answers for it, the same push goes through.
    common::upstream_holds_commit(&b);
    e.ok(
        &work,
        &["push", "origin", &format!("{b}:refs/heads/sekimore/fromB")],
    );
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/fromB")
            .unwrap(),
        b
    );
}

/// The default. Nothing about an existing project asked for the check, so nothing changes for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signing_optional_takes_a_commit_either_way() {
    require_tools!();
    let e = setup(&[]).await;
    assert_eq!(
        RepoPolicy::new("x", Mode::ReadWrite).signing,
        SigningMode::Optional,
        "this test is about the default; if the default moves it is testing nothing"
    );
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    e.commit_file(&work, "a.txt", b"a\n");
    e.ok(&work, &["push", "origin", "HEAD:refs/heads/sekimore/topic"]);
    assert!(e
        .bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/topic")
        .is_some());
    // and stage C still streams: nothing was asked of the pack, so nothing held the trailer
    let audit = std::fs::read_to_string(&e.audit_path).unwrap();
    assert!(!audit.contains("commit_not_signed"), "{audit}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
/// #289: the relay refuses a push that does not fast-forward before the upstream sees it. With
/// `force_push: true` it is the upstream's call, and its ng reaches the client through the
/// sideband as before (receive.denyNonFastForwards).
async fn non_fast_forward_ng_is_visible_through_sideband() {
    require_tools!();
    for allowed in [false, true] {
        let e = setup_tuned(&["pr:create"], |p| {
            for r in &mut p.repos {
                r.force_push = allowed;
            }
        })
        .await;
        non_fast_forward_case(&e, allowed);
    }
}

fn non_fast_forward_case(e: &E2e, allowed: bool) {
    seed_main(e, "LibOrg/awesome-lib");
    let work = clone(e, "LibOrg/awesome-lib", "work");
    e.commit_file(&work, "a.txt", b"a\n");
    e.ok(&work, &["push", "origin", "HEAD:refs/heads/sekimore/topic"]);
    // Rewind history, make a different commit, then force push; the upstream returns ng via receive.denyNonFastForwards
    e.ok(&work, &["reset", "-q", "--hard", "HEAD~1"]);
    e.commit_file(&work, "b.txt", b"b\n");
    let o = e.git(
        &work,
        &[
            "push",
            "--force",
            "origin",
            "HEAD:refs/heads/sekimore/topic",
        ],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{err}");
    if allowed {
        assert!(
            err.contains("remote rejected") && err.contains("non-fast-forward"),
            "ng from upstream must reach the client: {err}"
        );
    } else {
        assert!(
            err.contains("does not fast-forward") && err.contains("force_push"),
            "the relay's refusal must reach the client: {err}"
        );
        assert!(
            !err.contains("non-fast-forward"),
            "the upstream's own ng never came: {err}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_pack_streams_through() {
    require_tools!();
    let e = setup(&["pr:create"]).await;
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    let mut big = vec![0u8; 24 * 1024 * 1024];
    getrandom::fill(&mut big).unwrap();
    let sha = e.commit_file(&work, "big.bin", &big);
    let o = e.git(&work, &["push", "origin", "HEAD:refs/heads/sekimore/big"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/big")
            .as_deref(),
        Some(sha.as_str())
    );
    // A fresh clone gets the content
    let again = clone(&e, "LibOrg/awesome-lib", "again");
    e.ok(
        &again,
        &["fetch", "-q", "origin", "refs/heads/sekimore/big"],
    );
    let out = e.ok(&again, &["cat-file", "-s", &format!("{sha}:big.bin")]);
    assert_eq!(out.trim(), big.len().to_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_push_is_harmless() {
    require_tools!();
    let e = setup(&["pr:create"]).await;
    seed_main(&e, "LibOrg/awesome-lib");
    let work = clone(&e, "LibOrg/awesome-lib", "work");
    e.ok(&work, &["push", "origin", "HEAD:refs/heads/sekimore/same"]);
    // A push with nothing to send (up to date)
    let o = e.git(&work, &["push", "origin", "HEAD:refs/heads/sekimore/same"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

// ---- 0.2.0: several upstreams split across ports ----

fn init_bare(bare: &Path) {
    std::fs::create_dir_all(bare).unwrap();
    let o = Command::new("git")
        .args(["init", "-q", "--bare", "-b", "main"])
        .current_dir(bare)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    Command::new("git")
        .args(["config", "receive.advertisePushOptions", "true"])
        .current_dir(bare)
        .output()
        .unwrap();
}

fn bare_ref_at(bare: &Path, r: &str) -> Option<String> {
    let o = Command::new("git")
        .args(["rev-parse", "--verify", "-q", r])
        .current_dir(bare)
        .output()
        .unwrap();
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn seed_main_at(e: &E2e, bare: &Path, name: &str) {
    let seed = e.dir.path().join(name);
    std::fs::create_dir_all(&seed).unwrap();
    e.ok(&seed, &["init", "-q", "-b", "main"]);
    e.commit_file(&seed, "README.md", b"hello\n");
    e.ok(
        &seed,
        &["push", "-q", bare.to_str().unwrap(), "HEAD:refs/heads/main"],
    );
}

/// Two upstreams: `github.test` (the default, `e.addr` / `e.root`) and `ghe.test` (its own port, the returned addr / root).
/// `LibOrg/awesome-lib` exists on both — read-write on github, read-only on ghe. `Corp/internal` only exists on ghe.
async fn setup_multi(grants: &[&str]) -> (E2e, SocketAddr, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("upstream-github");
    let ghe_root = dir.path().join("upstream-ghe");
    init_bare(&root.join("LibOrg/awesome-lib.git"));
    init_bare(&ghe_root.join("Corp/internal.git"));
    init_bare(&ghe_root.join("LibOrg/awesome-lib.git"));

    let key_path = dir.path().join("id_ed25519");
    let o = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let pubkey = std::fs::read_to_string(dir.path().join("id_ed25519.pub")).unwrap();
    let keys = Arc::new(AuthorizedKeys::new(&dir.path().join("authorized_keys"), 8));
    keys.add(&pubkey).unwrap();
    let host_key = load_or_create_host_key(&dir.path().join("host_key")).unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(Audit::new(Some(&audit_path), false).unwrap());

    let (api_base, recorder) = common::mock_github().await;
    let graphql = Url::parse(&format!(
        "{}/graphql",
        api_base.as_str().trim_end_matches("/api/v3").to_string() + "/api"
    ))
    .unwrap();
    let store = Arc::new(UpstreamTokenStore::in_memory(
        "upstream.test",
        &dir.path().join("upstream_token"),
    ));
    store
        .save("upstream.test", "gho_test", "repo")
        .await
        .unwrap();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let gh = Arc::new(GitHub::new(api_base, graphql, http, store, audit.clone()));

    let mut lib = RepoPolicy::new("LibOrg/awesome-lib", Mode::ReadWrite);
    lib.host = "github.test".into();
    lib.bases = vec!["main".into()];
    let mut internal = RepoPolicy::new("Corp/internal", Mode::ReadWrite);
    internal.host = "ghe.test".into();
    internal.bases = vec!["main".into()];
    let mut lib_ghe = RepoPolicy::new("LibOrg/awesome-lib", Mode::ReadOnly);
    lib_ghe.host = "ghe.test".into();
    let grants: Vec<String> = grants.iter().map(|s| s.to_string()).collect();
    let mut project = Project::try_new("case-m", vec![lib, internal, lib_ghe], &grants).unwrap();
    project.set_default_host("github.test");

    let config = Arc::new(server_config(host_key, Duration::from_secs(120)));
    let sessions = Arc::new(tokio::sync::Semaphore::new(8));
    let mk = |host: &str, root: &Path| {
        Arc::new(GitContext {
            project: project.clone(),
            host: host.into(),
            upstream: Arc::new(LocalGitUpstream::new(root)),
            forge: Some(Arc::new(sekimore_relay::forge::github::GitHubRelay::new(
                gh.clone(),
            ))),
            audit: audit.clone(),
            limits: Limits {
                idle_timeout: Duration::from_secs(20),
                ..Limits::default()
            },
        })
    };
    let gh_server = SshServer::shared(
        config.clone(),
        mk("github.test", &root),
        keys.clone(),
        audit.clone(),
        sessions.clone(),
    );
    let ghe_server = SshServer::shared(config, mk("ghe.test", &ghe_root), keys, audit, sessions);
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l1.local_addr().unwrap();
    let ghe_addr = l2.local_addr().unwrap();
    tokio::spawn(gh_server.run(l1));
    tokio::spawn(ghe_server.run(l2));
    (
        E2e {
            dir,
            addr,
            root,
            key_path,
            recorder,
            audit_path,
        },
        ghe_addr,
        ghe_root,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_upstreams_are_kept_apart_by_listen_port() {
    require_tools!();
    let (e, ghe_addr, ghe_root) = setup_multi(&["pr:create"]).await;
    let ghe_url = |repo: &str| format!("ssh://git@127.0.0.1:{}/{repo}.git", ghe_addr.port());
    seed_main(&e, "LibOrg/awesome-lib");
    seed_main_at(&e, &ghe_root.join("Corp/internal.git"), "seed-ghe-internal");
    seed_main_at(&e, &ghe_root.join("LibOrg/awesome-lib.git"), "seed-ghe-lib");

    // 1. ghe port: clone Corp/internal, push refs/for/main — the branch appears only in the ghe bare repo and a PR is created
    let work = e.dir.path().join("work-ghe");
    let o = e.git(
        e.dir.path(),
        &[
            "clone",
            "-q",
            &ghe_url("Corp/internal"),
            work.to_str().unwrap(),
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let sha = e.commit_file(&work, "f.txt", b"x\n");
    let o = e.git(&work, &["push", "origin", "HEAD:refs/for/main"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("sekimore: created PR #42"), "{err}");
    let branch = format!("refs/heads/sekimore/main-{}", &sha[..7]);
    assert_eq!(
        bare_ref_at(&ghe_root.join("Corp/internal.git"), &branch).as_deref(),
        Some(sha.as_str())
    );
    assert!(!e.root.join("Corp/internal.git").exists());

    // 2. github port: Corp/internal is outside the project (another upstream's repos are unreachable)
    let o = e.git(e.dir.path(), &["ls-remote", &e.url("Corp/internal")]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("is not in project"), "{err}");

    // 3. Same name on both, LibOrg/awesome-lib: read-write on github (the push lands only in the github bare repo)
    let work2 = clone(&e, "LibOrg/awesome-lib", "work-gh");
    let sha2 = e.commit_file(&work2, "g.txt", b"y\n");
    let o = e.git(
        &work2,
        &["push", "origin", "HEAD:refs/heads/sekimore/topic"],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/topic")
            .as_deref(),
        Some(sha2.as_str())
    );
    assert!(bare_ref_at(
        &ghe_root.join("LibOrg/awesome-lib.git"),
        "refs/heads/sekimore/topic"
    )
    .is_none());
    // read-only on ghe: clone succeeds but push is denied (not confused with the read-write github side)
    let work3 = e.dir.path().join("work-ghe-lib");
    let o = e.git(
        e.dir.path(),
        &[
            "clone",
            "-q",
            &ghe_url("LibOrg/awesome-lib"),
            work3.to_str().unwrap(),
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    e.commit_file(&work3, "h.txt", b"z\n");
    let o = e.git(
        &work3,
        &["push", "origin", "HEAD:refs/heads/sekimore/topic"],
    );
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("read-only"), "{err}");
    assert!(bare_ref_at(
        &ghe_root.join("LibOrg/awesome-lib.git"),
        "refs/heads/sekimore/topic"
    )
    .is_none());

    // The audit log records which upstream was used
    let audit = std::fs::read_to_string(&e.audit_path).unwrap();
    assert!(audit.contains("ghe.test"), "{audit}");
    assert!(audit.contains("github.test"), "{audit}");
}

/// #140, the other direction: the second commit is unsigned. Applying the delta must not turn the
/// signed first commit into a pass for it, and the refusal has to come back to the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsigned_commit_behind_a_delta_on_a_signed_one_is_refused() {
    require_tools!();
    let e = setup_tuned(&[], |p| {
        for r in &mut p.repos {
            r.signing = SigningMode::Required;
        }
    })
    .await;
    let main_sha = seed_main_sha(&e, "LibOrg/awesome-lib");
    let tree = cat_file(
        &e,
        "LibOrg/awesome-lib",
        &format!("{main_sha}^{{tree}}"),
        "tree",
    );
    let head = format!(
        "tree {tree}\nparent {main_sha}\nauthor e2e <e2e@example.invalid> 0 +0000\ncommitter e2e <e2e@example.invalid> 0 +0000\n"
    );
    let first = format!(
        "{head}gpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ==\n -----END SSH SIGNATURE-----\n\nfirst\n"
    );
    let first_sha = sha_of("commit", first.as_bytes());
    let second = format!(
        "tree {tree}\nparent {first_sha}\nauthor e2e <e2e@example.invalid> 0 +0000\ncommitter e2e <e2e@example.invalid> 0 +0000\n\nsecond\n"
    );
    let tip = sha_of("commit", second.as_bytes());
    let delta = insert_only_delta(first.as_bytes(), second.as_bytes());
    let crafted = pack(&[
        Entry::Whole(1, first.as_bytes()),
        Entry::OfsDelta {
            back: 1,
            delta: &delta,
        },
    ]);

    let out = raw_receive_pack(
        &e,
        "LibOrg/awesome-lib",
        ZERO_SHA,
        &tip,
        "refs/heads/sekimore/unsigned",
        &crafted,
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("no signature"),
        "the unsigned commit must be refused:\n{text}"
    );
    assert!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/unsigned")
            .is_none(),
        "the ref must not have moved"
    );
}

/// #140, what is still refused: a delta against a commit too large for the relay to keep. It has
/// to come back as a refusal that names what gets through, not as a hang or a pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_delta_on_a_commit_too_large_to_keep_is_refused_with_the_way_through() {
    require_tools!();
    let e = setup_tuned(&[], |p| {
        for r in &mut p.repos {
            r.signing = SigningMode::Required;
        }
    })
    .await;
    let main_sha = seed_main_sha(&e, "LibOrg/awesome-lib");
    let tree = cat_file(
        &e,
        "LibOrg/awesome-lib",
        &format!("{main_sha}^{{tree}}"),
        "tree",
    );
    let commit = |parent: &str, message: &str| {
        format!(
            "tree {tree}\nparent {parent}\nauthor e2e <e2e@example.invalid> 0 +0000\ncommitter e2e <e2e@example.invalid> 0 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ==\n -----END SSH SIGNATURE-----\n\n{message}\n"
        )
    };
    let big = commit(&main_sha, &"x".repeat(1024 * 1024));
    let big_sha = sha_of("commit", big.as_bytes());
    let small = commit(&big_sha, "small");
    let tip = sha_of("commit", small.as_bytes());
    let delta = insert_only_delta(big.as_bytes(), small.as_bytes());
    let crafted = pack(&[
        Entry::Whole(1, big.as_bytes()),
        Entry::OfsDelta {
            back: 1,
            delta: &delta,
        },
    ]);

    let out = raw_receive_pack(
        &e,
        "LibOrg/awesome-lib",
        ZERO_SHA,
        &tip,
        "refs/heads/sekimore/big",
        &crafted,
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("pack.window=0"), "{text}");
    assert!(
        e.bare_ref("LibOrg/awesome-lib", "refs/heads/sekimore/big")
            .is_none(),
        "the ref must not have moved"
    );
}

/// #760: `sgw verify`'s git probe, the script as it runs in its container, against the relay:
/// the ref advertisement for a repository of the project, the denial for one outside it, and no
/// answer at all when the host key it is given is not the relay's.
#[cfg(feature = "host")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_verify_git_probe_is_answered_by_the_relay_and_only_by_it() {
    use sekimore_relay::host::probe::{known_hosts_line, ref_advertisement, GIT};
    use std::io::Write;
    require_tools!();
    let e = setup(&[]).await;
    let main_sha = seed_main_sha(&e, "LibOrg/awesome-lib");
    let public = Command::new("ssh-keygen")
        .args(["-y", "-f"])
        .arg(e.dir.path().join("host_key"))
        .output()
        .unwrap();
    let relay = known_hosts_line(&String::from_utf8_lossy(&public.stdout)).unwrap();
    let key = std::fs::read(&e.key_path).unwrap();
    let port = e.addr.port().to_string();
    let probe = |known_host: &str, repo: &str| {
        let tmp = tempfile::tempdir().unwrap();
        let mut child = Command::new("/bin/sh")
            .args(["-c", GIT, "sh", known_host, "127.0.0.1", &port, repo])
            .env("TMPDIR", tmp.path())
            .env("HOME", tmp.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&key).unwrap();
        child.wait_with_output().unwrap()
    };
    let o = probe(&relay, "LibOrg/awesome-lib");
    let said = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{said}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        said.contains(&format!("{main_sha} refs/heads/main")),
        "{said}"
    );
    assert!(ref_advertisement(&said), "{said}");
    let o = probe(&relay, "Attacker/evil");
    assert!(!o.status.success());
    let all = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(all.contains("not in project"), "{all}");
    // another host key: ssh stops before the relay says anything
    let other = "sekimore-relay ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q";
    let o = probe(other, "Attacker/evil");
    assert_eq!(o.status.code(), Some(255));
    let all = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(!all.contains("not in project"), "{all}");
    assert!(all.contains("Host key verification failed"), "{all}");
}
