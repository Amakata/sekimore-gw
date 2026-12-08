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

/// `sgw-agent wiki attachment get --target docs --page 12 <args>` in `cwd`, files under
/// `cwd/files`, against a relay that answers with `items` (and `message`).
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
        .env("SEKIMORE_FILES_DIR", cwd.join("files"))
        .env("HOME", cwd)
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

fn binary_item(name: &str) -> Value {
    json!([{"id": "att8", "name": name, "media_type": "image/png", "size": BYTES.len(),
            "content_base64": base64::engine::general_purpose::STANDARD.encode(BYTES)}])
}

/// The files in `dir`, sorted; none when it is not there.
fn files(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<String> = rd
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn text_prints_and_is_written_byte_for_byte_under_the_files_directory() {
    let cwd = tempfile::tempdir().unwrap();
    let o = run(cwd.path(), text_item(), None, &[]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    // #745: one line naming it, then the text; not the item's JSON
    assert_eq!(
        o.stdout,
        format!(
            "att7  notes.md  ({} bytes, text/markdown)\n# Notes\nline two\n",
            TEXT.len()
        )
    );
    assert!(
        files(&cwd.path().join("files")).is_empty(),
        "nothing is written without --out"
    );

    // an XML file: its markup as it is
    let xml = "<?xml version=\"1.0\"?>\n<a b=\"c\">&amp;</a>\n";
    let o = run(
        cwd.path(),
        json!([{"id": "att9", "name": "a.xml", "media_type": "application/xml",
                "size": xml.len(), "text": xml}]),
        None,
        &[],
    );
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(
        o.stdout,
        format!("att9  a.xml  ({} bytes, application/xml)\n{xml}", xml.len())
    );

    let o = run(cwd.path(), text_item(), Some("note"), &["--out", "n.md"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    let at = cwd.path().join("files/n.md");
    assert_eq!(
        o.stdout,
        format!(
            "wrote {} ({} bytes, text/markdown)\nnote\n",
            at.display(),
            TEXT.len()
        )
    );
    // the CR and the trailing blank line are kept: the file is the attachment's bytes
    assert_eq!(std::fs::read(&at).unwrap(), TEXT.as_bytes());
    assert_eq!(
        files(cwd.path()),
        ["files"],
        "nothing in the working directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(cwd.path().join("files"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}

/// A file that is not text goes under the files directory by its own name, made safe; never to
/// the terminal, with `--json` or not.
#[test]
fn binary_is_written_by_its_safe_name_never_printed() {
    let cwd = tempfile::tempdir().unwrap();
    let base = cwd.path().join("files");
    for (name, safe) in [
        ("shot.png", "shot.png"),
        ("../../.bashrc", "bashrc"),
        ("a/b\\c:d*e.png", "c_d_e.png"),
        ("..", "attachment"),
    ] {
        let o = run(cwd.path(), binary_item(name), None, &[]);
        assert_eq!(o.code, Some(0), "{name}: {}", o.stderr);
        let at = base.join(safe);
        assert!(
            o.stdout
                .starts_with(&format!("wrote {} (11 bytes, image/png)", at.display())),
            "{name}: {}",
            o.stdout
        );
        assert_eq!(std::fs::read(&at).unwrap(), BYTES, "{name}");
    }
    assert!(!cwd.path().join(".bashrc").exists());
    let o = run(cwd.path(), binary_item("j.png"), Some("note"), &["--json"]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    let doc: Value = serde_json::from_str(&o.stdout).expect(&o.stdout);
    let it = &doc["items"][0];
    assert_eq!(it["out"], base.join("j.png").display().to_string());
    assert_eq!(it["written"], BYTES.len());
    assert!(it.get("content_base64").is_none(), "{doc}");
    assert_eq!(doc["message"], "note");
}

#[test]
fn an_existing_file_is_kept_unless_force_and_nothing_is_fetched_for_a_refusal() {
    let cwd = tempfile::tempdir().unwrap();
    let base = cwd.path().join("files");
    std::fs::create_dir(&base).unwrap();
    let at = base.join("s.png");
    std::fs::write(&at, b"mine").unwrap();
    let o = run(cwd.path(), binary_item("x.png"), None, &["--out", "s.png"]);
    assert_eq!(o.code, Some(1));
    assert!(
        o.stderr
            .contains("exists; nothing was written (--force replaces it)"),
        "{}",
        o.stderr
    );
    assert_eq!(o.calls, 0, "refused before the call");
    assert_eq!(std::fs::read(&at).unwrap(), b"mine");
    // by its own name, after the call: kept too
    let o = run(cwd.path(), binary_item("s.png"), None, &[]);
    assert_eq!(o.code, Some(1));
    assert_eq!(std::fs::read(&at).unwrap(), b"mine");

    let o = run(
        cwd.path(),
        binary_item("x.png"),
        None,
        &["--out", "s.png", "--force"],
    );
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(std::fs::read(&at).unwrap(), BYTES);
    assert_eq!(files(&base), ["s.png"], "no temporary file left");

    // --force replaces a link, never what it points at
    let target = cwd.path().join("precious");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, base.join("link.png")).unwrap();
    let o = run(
        cwd.path(),
        binary_item("x.png"),
        None,
        &["--out", "link.png"],
    );
    assert_eq!(o.code, Some(1), "a link is an existing file");
    let o = run(
        cwd.path(),
        binary_item("x.png"),
        None,
        &["--out", "link.png", "--force"],
    );
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    assert_eq!(std::fs::read(base.join("link.png")).unwrap(), BYTES);

    // --force alone is the command line's error
    let o = run(cwd.path(), binary_item("x.png"), None, &["--force"]);
    assert_eq!(o.code, Some(2), "{}", o.stderr);
    assert_eq!(o.calls, 0);
}

/// `--out` is a path inside the files directory: subdirectories are made, nothing climbs out,
/// whether by `..`, an absolute path or a link.
#[test]
fn out_stays_inside_the_files_directory() {
    let cwd = tempfile::tempdir().unwrap();
    let base = cwd.path().join("files");
    std::fs::create_dir(&base).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), base.join("away")).unwrap();
    std::fs::create_dir(base.join("d")).unwrap();
    std::fs::write(base.join("plain"), b"x").unwrap();
    for (out, says) in [
        ("../x.png", "plain names only"),
        ("d/../../x.png", "plain names only"),
        ("./x.png", "plain names only"),
        ("/etc/x.png", "not an absolute one"),
        ("/tmp/x.png", "not an absolute one"),
        ("away/x.png", "is a link"),
        ("plain/x.png", "is not a directory"),
        ("d", "is a directory"),
        ("d/", "a file name"),
    ] {
        for force in [false, true] {
            let mut args = vec!["--out", out];
            if force {
                args.push("--force");
            }
            let o = run(cwd.path(), binary_item("x.png"), None, &args);
            assert_eq!(o.code, Some(1), "{out}: {}", o.stdout);
            assert!(o.stderr.contains(says), "{out}: {}", o.stderr);
            assert_eq!(o.calls, 0, "{out}: refused before the call");
        }
    }
    assert!(files(elsewhere.path()).is_empty());
    assert!(files(&base.join("d")).is_empty());
    // a subdirectory is made, 0700
    let o = run(
        cwd.path(),
        binary_item("x.png"),
        None,
        &["--out", "new/deeper/x.png"],
    );
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert_eq!(std::fs::read(base.join("new/deeper/x.png")).unwrap(), BYTES);
}

/// A files directory that is a link (to the workspace, say) is not written through.
#[test]
fn a_files_directory_that_is_a_link_is_refused() {
    let cwd = tempfile::tempdir().unwrap();
    let workspace = cwd.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::os::unix::fs::symlink(&workspace, cwd.path().join("files")).unwrap();
    let o = run(cwd.path(), binary_item("x.png"), None, &[]);
    assert_eq!(o.code, Some(1), "{}", o.stdout);
    assert!(
        o.stderr
            .contains("is not a directory (a link is not taken)"),
        "{}",
        o.stderr
    );
    assert!(files(&workspace).is_empty());
}

#[test]
fn no_file_in_the_reply_is_an_error() {
    let cwd = tempfile::tempdir().unwrap();
    let o = run(cwd.path(), json!([]), None, &["--out", "x"]);
    assert_eq!(o.code, Some(1));
    assert!(o.stderr.contains("nothing came back"), "{}", o.stderr);
    assert!(files(&cwd.path().join("files")).is_empty());
    let o = run(cwd.path(), json!([{"name": "x"}]), None, &[]);
    assert_eq!(o.code, Some(1));
    assert!(o.stderr.contains("carries no content"), "{}", o.stderr);
}

/// The service's text prints without bidirectional overrides or invisible marks.
#[test]
fn printed_text_drops_what_would_reorder_or_hide_it() {
    let cwd = tempfile::tempdir().unwrap();
    let item = json!([{"id": "1", "name": "t.txt", "media_type": "text/plain", "size": 9,
                       "text": "a\u{202e}b\u{2066}c\u{200f}d\te\nf\u{1b}[2J"}]);
    let o = run(cwd.path(), item, None, &[]);
    assert_eq!(o.code, Some(0), "{}", o.stderr);
    assert!(o.stdout.ends_with("abcd\te\nf[2J\n"), "{:?}", o.stdout);
}
