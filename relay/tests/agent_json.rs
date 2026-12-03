//! #693: `sgw-agent <sidecar> <command> --target t --json` writes one JSON document to stdout and
//! nothing else, whatever message the gateway sent with the reply (the cursor, the zone). Without
//! `--json` the message follows the items as before.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

/// A relay API that answers every request with `body`.
fn relay_answering(body: String) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            let mut r = BufReader::new(s.try_clone().unwrap());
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
    addr
}

/// `sgw-agent hb page list --target docs [--json]` against a relay that answers with `reply`.
fn run(dir: &Path, reply: serde_json::Value, json: bool) -> (String, String) {
    let (stdout, stderr, code) = run_raw(dir, reply, json);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    (stdout, stderr)
}

fn run_raw(dir: &Path, reply: serde_json::Value, json: bool) -> (String, String, Option<i32>) {
    run_cmd(dir, reply, json, "page list", "read", &[])
}

/// `sgw-agent hb <command> --target docs [args] [--json]`, granted by `permission`
fn run_cmd(
    dir: &Path,
    reply: serde_json::Value,
    json: bool,
    command: &str,
    permission: &str,
    args: &[&str],
) -> (String, String, Option<i32>) {
    let addr = relay_answering(reply.to_string());
    let env_file = dir.join("env");
    std::fs::write(
        &env_file,
        format!(
            "SEKIMORE_ENDPOINT=http://{addr}\nSEKIMORE_TOKEN=sk-test\nSEKIMORE_TOKEN_EXPIRES=2999-01-01T00:00:00Z\nSEKIMORE_REPO=ExampleOrg/app\n"
        ),
    )
    .unwrap();
    let relays = dir.join("relays.json");
    std::fs::write(
        &relays,
        serde_json::json!({"relays": [{
            "name": "hb", "kind": "command", "available": true,
            "commands": [{"name": command, "about": "A command", "permission": permission,
                          "target": true, "locate": true, "granted": true, "targets": ["docs"],
                          "args": [{"name": "page", "kind": "string"}]}]
        }]})
        .to_string(),
    )
    .unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_sgw-agent"));
    c.env_remove("SEKIMORE_TOKEN")
        .env_remove("SEKIMORE_TOKEN_EXPIRES")
        .env_remove("SEKIMORE_ENDPOINT")
        .env_remove("SEKIMORE_ENV_OVERRIDE")
        .env_remove("SEKIMORE_REPO")
        .env("SEKIMORE_RELAYS_FILE", &relays)
        .env("SEKIMORE_AGENT_ENV_FILE", &env_file)
        .env("SEKIMORE_LANG", "en")
        .arg("hb")
        .args(command.split(' '))
        .args(["--target", "docs"])
        .args(args);
    if json {
        c.arg("--json");
    }
    let out = c.output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
}

#[test]
fn json_stdout_is_one_document_whatever_the_message() {
    let items = serde_json::json!([{"id": "1", "title": "Home", "line": "1 Home"}]);
    let tree = serde_json::json!([
        {"id": "1", "title": "Home", "depth": 0, "children": 1, "line": "1 Home"},
        {"id": "2", "title": "Sub", "depth": 1, "children": 0, "line": "  2 Sub"},
    ]);
    let cases = [
        ("more", items.clone(), Some("more: --next 34")),
        (
            "cursor",
            items.clone(),
            Some("There is more: add --cursor 34"),
        ),
        ("last page", items.clone(), None),
        ("zone", items.clone(), Some("dates read in Asia/Tokyo")),
        ("empty", serde_json::json!([]), None),
        (
            "empty with more",
            serde_json::json!([]),
            Some("more: --next 34"),
        ),
        ("tree", tree, Some("dates read in Asia/Tokyo")),
    ];
    for (what, items, message) in cases {
        let raw = serde_json::json!({"target": "docs", "items": items});
        let mut reply = serde_json::json!({"ok": true, "raw": raw});
        if let Some(m) = message {
            reply["message"] = m.into();
        }
        let dir = tempfile::tempdir().unwrap();
        let (stdout, stderr) = run(dir.path(), reply.clone(), true);
        let mut doc: serde_json::Value =
            serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{what}: {e}\n{stdout}"));
        assert_eq!(
            doc.get("message").and_then(|m| m.as_str()),
            message,
            "{what}"
        );
        doc.as_object_mut().unwrap().remove("message");
        assert_eq!(doc, raw, "{what}");
        assert!(stderr.is_empty(), "{what}: {stderr}");

        // without --json, as before: the items, then the message
        let dir = tempfile::tempdir().unwrap();
        let (stdout, _) = run(dir.path(), reply, false);
        // scripts read this: the whole text is pinned for the two shapes
        match what {
            "more" => assert_eq!(stdout, "1 Home\nmore: --next 34\n"),
            "tree" => assert_eq!(stdout, "1 Home\n  2 Sub\ndates read in Asia/Tokyo\n"),
            // #709: nothing came back: a line saying so, then the message
            "empty" => assert_eq!(stdout, "(no results)\n"),
            "empty with more" => assert_eq!(stdout, "(no results)\nmore: --next 34\n"),
            _ => {}
        }
    }
}

#[test]
fn json_failure_is_stderr_and_exit_1_with_empty_stdout() {
    let reply = serde_json::json!({"ok": false, "error": "the target is refused by the operator"});
    let dir = tempfile::tempdir().unwrap();
    let (stdout, stderr, code) = run_raw(dir.path(), reply, true);
    assert_eq!(stdout, "");
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("refused"), "{stderr}");
}

/// #709: an empty reply prints `(no results)` for a command that reads only; a write whose item
/// the gateway held back prints the reply as it is.
#[test]
fn only_a_listing_prints_no_results() {
    let reply = serde_json::json!({"ok": true, "message": "commented on page 1",
                                   "raw": {"target": "docs", "items": []}});
    let dir = tempfile::tempdir().unwrap();
    let (out, err, code) = run_cmd(
        dir.path(),
        reply.clone(),
        false,
        "page comment",
        "comment",
        &["--page", "1"],
    );
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("\"items\": []") && !out.contains("(no results)"),
        "{out}"
    );
    assert!(out.ends_with("commented on page 1\n"), "{out}");
    let (out, _, _) = run_cmd(dir.path(), reply, false, "page search", "read", &[]);
    assert_eq!(out, "(no results)\ncommented on page 1\n");
}

/// #745: a show prints one short line naming the item, then its text exactly, in each format;
/// `--json` is the one document with every field. A page that holds only a children macro is
/// such a show.
#[test]
fn a_show_prints_one_line_then_its_text() {
    let page = |format: &str, key: &str, body: &str| {
        let mut item = serde_json::json!({"id": "12", "title": "Index", "space": "DOCS",
            "version": 4, "format": format, "attachments": {"count": 0, "more": false, "shown": []},
            "size": body.chars().count(), "offset": 0, "complete": true});
        item[key] = body.into();
        item
    };
    let macro_only = "<ac:structured-macro ac:name=\"children\"/>";
    let cases = [
        (
            page("markdown", "text", "(the child pages of this page)\n"),
            // a text that may come in parts is printed as it is
            "12  Index  (v4, 31 characters, complete)\n(the child pages of this page)\n\n",
        ),
        (
            page("text", "text", "(the child pages of this page)"),
            "12  Index  (v4, 30 characters, complete)\n(the child pages of this page)\n",
        ),
        (
            page("raw", "storage", macro_only),
            "12  Index  (v4, 41 characters, complete)\n<ac:structured-macro ac:name=\"children\"/>\n",
        ),
    ];
    for (item, want) in cases {
        let raw = serde_json::json!({"target": "docs", "items": [item]});
        let reply = serde_json::json!({"ok": true, "raw": raw});
        let dir = tempfile::tempdir().unwrap();
        let (out, err, code) = run_cmd(
            dir.path(),
            reply.clone(),
            false,
            "page show",
            "read",
            &["--page", "12"],
        );
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, want);
        let (out, _, _) = run_cmd(
            dir.path(),
            reply,
            true,
            "page show",
            "read",
            &["--page", "12"],
        );
        let doc: serde_json::Value = serde_json::from_str(&out).expect(&out);
        assert_eq!(doc, raw);
    }
}
