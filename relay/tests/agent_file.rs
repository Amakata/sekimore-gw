//! #685: `sgw-agent <sidecar> <command>` of a command that returns a file (an attachment), as the
//! agent sees it: what is printed, what is written where, and the exit code. The relay is a stub
//! that answers every call with the reply given, and counts the calls.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use base64::Engine;
use serde_json::{json, Value};

/// A relay API that answers every request with `body`; the count of commands asked.
fn relay_answering(body: String) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            let _ = r.read_line(&mut first);
            // the command itself; a failed run asks `/whoami` after, to tell a bad token apart
            if first.starts_with("POST /x/") {
                seen.fetch_add(1, Ordering::SeqCst);
            }
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut b = vec![0u8; len];
            let _ = r.read_exact(&mut b);
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (addr, calls)
}

struct Out {
    stdout: String,
    stderr: String,
    code: Option<i32>,
    /// Commands the relay was asked
    calls: usize,
}

/// `sgw-agent wiki attachment get --target docs --page 12 <args>` in `cwd`, against a relay that
/// answers with `items` (and `message`).
fn run(cwd: &Path, items: Value, message: Option<&str>, args: &[&str]) -> Out {
    let mut reply = json!({"ok": true, "raw": {"target": "docs", "items": items}});
    if let Some(m) = message {
        reply["message"] = m.into();
    }
    let (addr, calls) = relay_answering(reply.to_string());
    let conf = tempfile::tempdir().unwrap();
    let env_file = conf.path().join("env");
    std::fs::write(
        &env_file,
        format!(
            "SEKIMORE_ENDPOINT=http://{addr}\nSEKIMORE_TOKEN=sk-test\nSEKIMORE_TOKEN_EXPIRES=2999-01-01T00:00:00Z\nSEKIMORE_REPO=ExampleOrg/app\n"
        ),
    )
    .unwrap();
    let relays = conf.path().join("relays.json");
    std::fs::write(
        &relays,
        json!({"relays": [{
            "name": "wiki", "kind": "command", "available": true,
            "commands": [{"name": "attachment get", "about": "Get an attachment",
                          "permission": "attachment", "target": true, "locate": true, "file": true,
                          "args": [{"name": "page", "kind": "string", "required": true},
                                   {"name": "name", "kind": "string"}],
                          "granted": true, "targets": ["docs"]}]
        }]})
        .to_string(),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sgw-agent"))
        .current_dir(cwd)
        .env_remove("SEKIMORE_TOKEN")
        .env_remove("SEKIMORE_TOKEN_EXPIRES")
        .env_remove("SEKIMORE_ENDPOINT")
        .env_remove("SEKIMORE_ENV_OVERRIDE")
        .env_remove("SEKIMORE_REPO")
        .env("SEKIMORE_RELAYS_FILE", &relays)
        .env("SEKIMORE_AGENT_ENV_FILE", &env_file)
        .env("SEKIMORE_LANG", "en")
        .args([
            "wiki",
            "attachment",
            "get",
            "--target",
            "docs",
            "--page",
            "12",
            "--name",
            "x",
        ])
        .args(args)
        .output()
        .unwrap();
    Out {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code(),
        calls: calls.load(Ordering::SeqCst),
    }
}

const TEXT: &str = "# Notes\r\nline two\n\n";
const BYTES: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x01\x02";

fn text_item() -> Value {
    json!([{"id": "att7", "name": "notes.md", "media_type": "text/markdown",
            "size": TEXT.len(), "text": TEXT}])
}

fn binary_item() -> Value {
    json!([{"id": "att8", "name": "shot.png", "media_type": "image/png", "size": BYTES.len(),
            "content_base64": base64::engine::general_purpose::STANDARD.encode(BYTES)}])
}

/// The files in `dir`, sorted.
fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn text_prints_and_is_written_byte_for_byte() {
    let cwd = tempfile::tempdir().unwrap();
    let o = run(cwd.path(), text_item(), None, &[]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains("\"name\": \"notes.md\""), "{}", o.stdout);
    assert!(o.stdout.ends_with("# Notes\nline two\n"), "{:?}", o.stdout);
    assert!(
        files(cwd.path()).is_empty(),
        "nothing is written without --out"
    );

    let o = run(cwd.path(), text_item(), Some("note"), &["--out", "n.md"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(
        o.stdout,
        format!("wrote n.md ({} bytes, text/markdown)\nnote\n", TEXT.len()),
        "{}",
        o.stdout
    );
    // the CR and the trailing blank line are kept: the file is the attachment's bytes
    assert_eq!(
        std::fs::read(cwd.path().join("n.md")).unwrap(),
        TEXT.as_bytes()
    );
}

#[test]
fn binary_needs_out_and_is_never_written_on_its_own() {
    let cwd = tempfile::tempdir().unwrap();
    let o = run(cwd.path(), binary_item(), None, &[]);
    assert_eq!(o.code, Some(1), "{}", o.stdout);
    assert!(
        o.stderr.contains(
            "shot.png is image/png, 11 bytes, not text: write it to a file with --out <path>"
        ),
        "{}",
        o.stderr
    );
    assert!(o.stdout.is_empty(), "{}", o.stdout);
    assert!(files(cwd.path()).is_empty(), "{:?}", files(cwd.path()));

    std::fs::create_dir(cwd.path().join("sub")).unwrap();
    let o = run(cwd.path(), binary_item(), None, &["--out", "sub/s.png"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(std::fs::read(cwd.path().join("sub/s.png")).unwrap(), BYTES);
}

#[test]
fn an_existing_file_is_kept_unless_force_and_nothing_is_fetched_for_a_refusal() {
    let cwd = tempfile::tempdir().unwrap();
    let at = cwd.path().join("s.png");
    std::fs::write(&at, b"mine").unwrap();
    let o = run(cwd.path(), binary_item(), None, &["--out", "s.png"]);
    assert_eq!(o.code, Some(1));
    assert!(
        o.stderr
            .contains("exists; nothing was written (--force replaces it)"),
        "{}",
        o.stderr
    );
    assert_eq!(o.calls, 0, "refused before the call");
    assert_eq!(std::fs::read(&at).unwrap(), b"mine");

    let o = run(
        cwd.path(),
        binary_item(),
        None,
        &["--out", "s.png", "--force"],
    );
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(std::fs::read(&at).unwrap(), BYTES);
    assert_eq!(files(cwd.path()), ["s.png"], "no temporary file left");

    // --force replaces a link, never what it points at
    let target = cwd.path().join("precious");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, cwd.path().join("link.png")).unwrap();
    let o = run(cwd.path(), binary_item(), None, &["--out", "link.png"]);
    assert_eq!(o.code, Some(1), "a link is an existing file");
    let o = run(
        cwd.path(),
        binary_item(),
        None,
        &["--out", "link.png", "--force"],
    );
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    assert_eq!(std::fs::read(cwd.path().join("link.png")).unwrap(), BYTES);
    assert!(!std::fs::symlink_metadata(cwd.path().join("link.png"))
        .unwrap()
        .file_type()
        .is_symlink());

    // --force alone is the command line's error
    let o = run(cwd.path(), binary_item(), None, &["--force"]);
    assert_eq!(o.code, Some(2), "{}", o.stderr);
    assert_eq!(o.calls, 0);
}

#[test]
fn out_does_not_climb_or_reach_a_system_directory() {
    let cwd = tempfile::tempdir().unwrap();
    std::fs::create_dir(cwd.path().join("d")).unwrap();
    for (out, says) in [
        ("../x.png", "no `..`"),
        ("d/../../x.png", "no `..`"),
        ("/etc/x.png", "not under a system directory"),
        ("/usr/local/bin/x", "not under a system directory"),
        ("d", "is a directory"),
        ("d/", "a file name"),
        ("nope/x.png", "its directory does not exist"),
    ] {
        for force in [false, true] {
            let mut args = vec!["--out", out];
            if force {
                args.push("--force");
            }
            let o = run(cwd.path(), binary_item(), None, &args);
            assert_eq!(o.code, Some(1), "{out}: {}", o.stdout);
            assert!(o.stderr.contains(says), "{out}: {}", o.stderr);
            assert_eq!(o.calls, 0, "{out}: refused before the call");
        }
    }
    assert_eq!(files(cwd.path()), ["d"]);
    assert!(files(&cwd.path().join("d")).is_empty());
    // a path outside the directory, given whole, is the agent's to choose
    let elsewhere = tempfile::tempdir().unwrap();
    let to = elsewhere.path().join("x.png");
    let o = run(
        cwd.path(),
        binary_item(),
        None,
        &["--out", to.to_str().unwrap()],
    );
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(std::fs::read(&to).unwrap(), BYTES);
}

#[test]
fn json_is_one_document_with_the_content_or_where_it_was_written() {
    let cwd = tempfile::tempdir().unwrap();
    let o = run(cwd.path(), binary_item(), Some("note"), &["--json"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    let doc: Value = serde_json::from_str(&o.stdout).expect(&o.stdout);
    assert_eq!(doc["items"], binary_item());
    assert_eq!(doc["message"], "note");

    let o = run(cwd.path(), text_item(), None, &["--json", "--out", "n.md"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    let doc: Value = serde_json::from_str(&o.stdout).expect(&o.stdout);
    let it = &doc["items"][0];
    assert_eq!(it["out"], "n.md");
    assert_eq!(it["written"], TEXT.len());
    assert!(
        it.get("text").is_none() && it.get("content_base64").is_none(),
        "{doc}"
    );
    assert_eq!(
        std::fs::read(cwd.path().join("n.md")).unwrap(),
        TEXT.as_bytes()
    );
}

#[test]
fn no_file_in_the_reply_is_an_error() {
    let cwd = tempfile::tempdir().unwrap();
    let o = run(cwd.path(), json!([]), None, &["--out", "x"]);
    assert_eq!(o.code, Some(1));
    assert!(o.stderr.contains("nothing came back"), "{}", o.stderr);
    assert!(files(cwd.path()).is_empty());
    let o = run(cwd.path(), json!([{"name": "x"}]), None, &[]);
    assert_eq!(o.code, Some(1));
    assert!(o.stderr.contains("carries no content"), "{}", o.stderr);
}
