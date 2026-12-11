//! `builtin: echo` — the example built-in. It reaches no service: each item is made from the path
//! the agent gives (`ops/ops-api`), which is what lets the tests put an item anywhere and watch
//! the gateway hold it to the target.
//!
//! A target: `space: ops` (the root), `subtree: true` (paths under it count), `exclude: [x]`.

use serde_json::{json, Map, Value};

use super::{Builtin, Call, Outcome};
use crate::forge::command::{ArgKind, ArgSpec, CommandSpec};
use crate::forge::sidecar::WireError;
use crate::forge::target::{
    flag, known_keys, required_string, string_list, ItemScope, ScopeRule, ScopedItem,
};

pub struct Echo;

fn scope(path: &str) -> ItemScope {
    ItemScope {
        path: path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        ..ItemScope::default()
    }
}

fn item(path: &str, data: Value) -> ScopedItem {
    ScopedItem {
        scope: Some(scope(path)),
        data,
    }
}

fn arg(name: &str, help: &str, kind: ArgKind, required: bool) -> ArgSpec {
    ArgSpec {
        name: name.into(),
        help: help.into(),
        kind,
        required,
        aliases: Vec::new(),
    }
}

#[async_trait::async_trait]
impl Builtin for Echo {
    fn kind(&self) -> &'static str {
        "echo"
    }

    fn resources(&self) -> &'static [&'static str] {
        &["echo"]
    }

    fn about(&self) -> &'static str {
        "The example built-in sidecar: echoes what it is given"
    }

    fn guide(&self, name: &str) -> String {
        format!(
            "## {name}\n\nThe example built-in sidecar. It reaches no service.\n\n\
             - `sgw-agent {name} ping --text <text>` echoes the text [echo:ping]\n\
             - `sgw-agent {name} item list --target <name> --path <a/b>...` lists an item per path (target, read)\n\
             - `sgw-agent {name} item show --target <name> --path <a/b>` shows one (target, read)\n\
             - `sgw-agent {name} item add --target <name> --path <a/b> --text <text>` adds one (target, write)\n\
             - `sgw-agent {name} item text --target <name> --path <a/b> --text <text> [--offset <n>] [--max <n>] [--outline]` shows the text a part at a time; its `# ` lines are headings (target, read)\n\
             - `sgw-agent {name} item file --target <name> --path <a/b> --name <file> (--text <text> | --base64 <bytes>) [--type <media type>]` returns it as a file of the item (target, attachment)\n"
        )
    }

    fn commands(&self) -> Vec<CommandSpec> {
        let path = |required| {
            arg(
                "path",
                "Where the item is: a/b/c",
                ArgKind::String,
                required,
            )
        };
        vec![
            CommandSpec {
                name: "ping".into(),
                about: "Echo the text".into(),
                permission: "echo:ping".into(),
                args: vec![arg("text", "The text", ArgKind::String, true)],
                target: false,
                locate: false,
                file: false,
            },
            CommandSpec {
                name: "item list".into(),
                about: "List an item per path".into(),
                permission: "read".into(),
                args: vec![arg(
                    "path",
                    "Where an item is; repeat for more",
                    ArgKind::List,
                    true,
                )],
                target: true,
                locate: false,
                file: false,
            },
            CommandSpec {
                name: "item show".into(),
                about: "Show an item".into(),
                permission: "read".into(),
                args: vec![path(true)],
                target: true,
                locate: true,
                file: false,
            },
            // #727: a long text, cut into parts by the gateway after masking
            CommandSpec {
                name: "item text".into(),
                about: "Show a text a part at a time".into(),
                permission: "read".into(),
                args: vec![
                    path(true),
                    arg("text", "The text", ArgKind::String, true),
                    arg("offset", "Where the part starts", ArgKind::Int, false),
                    arg("max", "The part's length", ArgKind::Int, false),
                    arg("outline", "Its headings only", ArgKind::Bool, false),
                ],
                target: true,
                locate: true,
                file: false,
            },
            CommandSpec {
                name: "item add".into(),
                about: "Add an item".into(),
                permission: "write".into(),
                args: vec![path(true), arg("text", "Its text", ArgKind::String, true)],
                target: true,
                locate: true,
                file: false,
            },
            // #685: a file, as a kind's `attachment get` returns one
            CommandSpec {
                name: "item file".into(),
                about: "Return a file of an item".into(),
                permission: super::attachment::PERMISSION.into(),
                args: vec![
                    path(true),
                    arg("name", "Its file name", ArgKind::String, true),
                    arg("text", "Its content, as text", ArgKind::String, false),
                    arg("base64", "Its content, as base64", ArgKind::String, false),
                    arg("type", "Its media type", ArgKind::String, false),
                ],
                target: true,
                locate: true,
                file: true,
            },
        ]
    }

    fn needs_host(&self) -> bool {
        false
    }

    fn credentials(&self, _deployment: Option<&str>) -> Vec<&'static str> {
        Vec::new()
    }

    fn target_schema(&self) -> Option<Value> {
        Some(super::closed_schema(
            &[
                ("space", json!({"type": ["string", "number"]})),
                ("subtree", super::flag_schema()),
                ("exclude", super::names_schema()),
            ],
            &["space"],
        ))
    }

    fn scope_rule(
        &self,
        settings: &Map<String, Value>,
        _permission: &str,
    ) -> Result<ScopeRule, String> {
        known_keys(settings, &["space", "subtree", "exclude"])?;
        Ok(ScopeRule {
            root: required_string(settings, "space")?,
            subtree: flag(settings, "subtree")?,
            exclude: string_list(settings, "exclude")?,
            ..ScopeRule::default()
        })
    }

    async fn locate(&self, call: &Call<'_>) -> Result<Vec<ItemScope>, WireError> {
        Ok(call.arg_str("path").map(scope).into_iter().collect())
    }

    async fn run(&self, call: &Call<'_>) -> Result<Outcome, WireError> {
        let path = call.arg_str("path").unwrap_or_default();
        Ok(match call.command {
            "ping" => Outcome {
                data: Some(json!({"text": call.arg_str("text").unwrap_or_default()})),
                ..Outcome::default()
            },
            "item list" => Outcome {
                items: call
                    .arg_list("path")
                    .iter()
                    .map(|p| item(p, json!({ "path": p })))
                    .collect(),
                ..Outcome::default()
            },
            // what the gateway sent, so a test can see the target's settings arrive as written
            "item show" => Outcome {
                items: vec![item(
                    path,
                    json!({"path": path, "target": call.target()?.name, "settings": call.target()?.settings}),
                )],
                ..Outcome::default()
            },
            "item text" => {
                let text = call.arg_str("text").unwrap_or_default();
                // a heading is a line that starts with `# `, at its offset in characters
                let mut headings = Vec::new();
                let mut at = 0usize;
                for line in text.split_inclusive('\n') {
                    if line.starts_with("# ") {
                        headings.push(json!({"offset": at, "heading": line.trim_end()}));
                    }
                    at += line.chars().count();
                }
                let int = |k: &str| call.args.get(k).and_then(Value::as_u64);
                Outcome {
                    items: vec![item(
                        path,
                        json!({"path": path, "text": text, "slice": {
                            "key": "text",
                            "offset": int("offset"),
                            "max": int("max").unwrap_or(30_000),
                            "label": format!("item {path}"),
                            "noun": "item",
                            "next": " (--outline for its headings)",
                            "outline": call.args.get("outline").and_then(Value::as_bool) == Some(true),
                            "headings": headings,
                        }}),
                    )],
                    ..Outcome::default()
                }
            }
            "item add" => Outcome {
                message: Some(format!("added {path} on {}", call.target()?.name)),
                items: vec![item(
                    path,
                    json!({"path": path, "text": call.arg_str("text").unwrap_or_default()}),
                )],
                ..Outcome::default()
            },
            "item file" => {
                use base64::Engine;
                let bytes = match (call.arg_str("text"), call.arg_str("base64")) {
                    (Some(t), None) => t.as_bytes().to_vec(),
                    (None, Some(b)) => base64::engine::general_purpose::STANDARD
                        .decode(b)
                        .map_err(|e| WireError {
                            status: 400,
                            message: format!("--base64: {e}"),
                        })?,
                    _ => {
                        return Err(WireError {
                            status: 400,
                            message: "give one of --text or --base64".into(),
                        })
                    }
                };
                let name = call.arg_str("name").unwrap_or_default();
                let max = super::attachment::max(call.service);
                if bytes.len() > max {
                    return Err(super::attachment::too_large(
                        name,
                        Some(bytes.len() as u64),
                        max,
                    ));
                }
                Outcome {
                    items: vec![item(
                        path,
                        super::attachment::content(path, name, call.arg_str("type"), &bytes, max),
                    )],
                    ..Outcome::default()
                }
            }
            other => {
                return Err(WireError {
                    status: 404,
                    message: format!("no command {other}"),
                })
            }
        })
    }
}
