//! #743 phase 1: `sgw plugin install / list / remove`, and the compose file sgw writes for the
//! plugins, `.devcontainer/docker-compose.plugins.yml`.
//!
//! A plugin is a command sidecar sgw runs for the project. In phase 1 the plugins are the
//! built-in kinds of the gateway's image (jira, confluence, redmine): their version is the
//! gateway's, written `<plugin>@gateway`, and their image is the gateway's at the project's pin.
//! Each installed plugin is an instance, by the name the agent uses (`relay.sidecars.<instance>`):
//!
//! - `sgw.toml` `[plugins]`: `<instance> = "<plugin>@<version>"`, the project's list, committed.
//!   sgw writes the plugins file from it (`install`, `remove`, `update --apply`).
//! - this host's record (`hostkey::Record::plugins`): what the person installed here. sgw's
//!   compose files at the pins with the plugins file written from this list are the baseline of
//!   #741 (`approvals::check`): a plugin service sgw wrote here is not asked about, one added or
//!   changed outside sgw (dev can write `sgw.toml` and the file) is.
//! - the plugins file: sgw's, never edited, always there (`services: {}` when no plugin is
//!   installed: devcontainer.json lists it, and Dev Containers stops on a listed file that is
//!   missing). Each instance is a service `sekimore-<instance>` on the internal network, with
//!   its socket on a volume of its own that only it and the gateway mount.
//!
//! `install` never writes `config.yml` (the project's, approved on the host since #793): it
//! prints what to add there.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context};

use crate::i18n::{t, tf};

use super::sgwtoml::{sha256_hex, SgwToml};

/// The plugins file, under the project's root
pub const FILE: &str = ".devcontainer/docker-compose.plugins.yml";
/// Its name in `.devcontainer/` (devcontainer.json's `dockerComposeFile`)
pub const NAME: &str = "docker-compose.plugins.yml";
/// The version of a plugin built into the gateway's image: the gateway's own
pub const GATEWAY: &str = "gateway";
/// Where an instance's socket volume is mounted, in the gateway and in the plugin
pub const SOCKET_DIR: &str = "/run/sekimore-plugins";
/// The label each plugin service carries: its instance (`sgw recreate` finds the sidecars by it)
pub const INSTANCE_LABEL: &str = "io.sekimore.instance";
/// The project's config.yml (the request #793 approves)
const CONFIG_YML: &str = ".devcontainer/config/config.yml";
/// The gateway's image, at this sgw's version: `update::render` moves it to the project's pin
const IMAGE: &str = "ghcr.io/amakata/sekimore-gw";

/// Names an instance may not have: the services and volumes of sgw's other files
/// (`sekimore-gw`, `sekimore-github`), the forge relays, `sgw-agent`'s own first words, and the
/// keys an older sgw reads from any table of sgw.toml. (Another kind's name is refused by
/// [`installable_as`]: an instance serves the resource named after it.)
fn reserved(name: &str) -> bool {
    ["gw", "version", "template"].contains(&name)
        || crate::config::FORGE_RELAYS.contains(&name)
        || crate::config::AGENT_COMMANDS.contains(&name)
        || crate::config::AGENT_COMMANDS_SINCE_SIDECARS.contains(&name)
}

/// Whether `name` can be an instance: a word the gateway takes as a sidecar's name, and none of
/// the reserved ones.
pub fn valid_instance(name: &str) -> bool {
    crate::config::valid_word(name) && !reserved(name)
}

/// The plugins this sgw can install: the gateway image's built-in kinds (not the tests' example).
pub fn kinds() -> Vec<&'static str> {
    crate::forge::builtin::KINDS
        .iter()
        .copied()
        .filter(|k| *k != crate::forge::builtin::EXAMPLE)
        .collect()
}

/// `<plugin>@<version>` (or a bare `<plugin>`, the gateway's version), as written in `[plugins]`.
pub fn parse_spec(spec: &str) -> (&str, &str) {
    match spec.split_once('@') {
        Some((p, v)) => (p.trim(), v.trim()),
        None => (spec.trim(), GATEWAY),
    }
}

/// #908: two entries of `[plugins]` that run the same: a bare `<plugin>` is `<plugin>@gateway`.
pub fn same_spec(a: &str, b: &str) -> bool {
    parse_spec(a) == parse_spec(b)
}

/// The plugin an entry of `[plugins]` runs, when sgw can write a service for it: one of the
/// gateway's kinds at the gateway's version, under a usable name.
fn runnable<'a>(instance: &str, spec: &'a str) -> Option<&'a str> {
    let (plugin, version) = parse_spec(spec);
    (valid_instance(instance) && version == GATEWAY && kinds().contains(&plugin)).then_some(plugin)
}

/// The socket an instance listens on, in its own volume: the gateway's default for `plugin:`.
pub fn socket_of(instance: &str) -> String {
    crate::config::plugin_socket(instance)
        .to_string_lossy()
        .into_owned()
}

/// #743: the first gateway that reads `plugin:` (a socket and resources of the instance's own,
/// several instances of a kind).
const PLUGIN_KEY_SINCE: &str = "0.3.2-beta.12";

/// #743: whether the gateway at `pin` reads `plugin:`. The pin of this sgw's own version does
/// (they are one build); a pin it cannot read is taken as old: `builtin:` reads on both.
fn reads_plugin_key(pin: &str) -> bool {
    use crate::version::ver_key;
    pin == env!("CARGO_PKG_VERSION")
        || match (ver_key(pin), ver_key(PLUGIN_KEY_SINCE)) {
            (Some(p), Some(since)) => p >= since,
            _ => false,
        }
}

fn volume_of(instance: &str) -> String {
    format!("{VOLUME_PREFIX}{instance}")
}

/// The prefix of a plugin's socket volume. Its Docker name is `<prefix><instance>.<id>`: an
/// instance holds no `.`, so `legacy-app` + `jira` and `app` + `jira-legacy` cannot meet on one
/// name, as `-` would let them.
pub const VOLUME_PREFIX: &str = "sekimore-plugin-";

/// Whether `volume` is a plugin's socket volume of the project named `id`.
pub fn volume_of_id(volume: &str, id: &str) -> bool {
    volume
        .strip_prefix(VOLUME_PREFIX)
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(i, of)| of == id && crate::config::valid_word(i))
}

/// The plugins file for `plugins` (instance → spec), at this sgw's version: `update::render`
/// moves the image tags to the project's pin. An entry sgw cannot run is left out (`list` says
/// why). With none, `services: {}`.
pub fn render(plugins: &BTreeMap<String, String>) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let run: Vec<(&str, &str)> = plugins
        .iter()
        .filter_map(|(i, s)| runnable(i, s).map(|p| (i.as_str(), p)))
        .collect();
    let mut s = String::from(
        "# Written by sgw: `sgw plugin install` / `sgw plugin remove` and `sgw update` rewrite this\n\
         # file from sgw.toml's [plugins]. Do not edit it; compose.local.yml is yours.\n\
         #\n\
         # Each plugin is a command sidecar (docs/sidecar-protocol.md), on the internal network\n\
         # only, its socket on a volume only it and the gateway mount. Its settings and what it\n\
         # may use are relay.sidecars.<instance> in config/config.yml.\n",
    );
    s.push_str("# sgw-plugins:");
    for (i, p) in &run {
        s.push_str(&format!(" {i}={p}@{GATEWAY}"));
    }
    s.push('\n');
    if run.is_empty() {
        s.push_str("services: {}\n");
        return s;
    }
    s.push_str("services:\n  sekimore-gw:\n    volumes:\n");
    for (i, _) in &run {
        s.push_str(&format!("      - {}:{SOCKET_DIR}/{i}\n", volume_of(i)));
    }
    for (i, p) in &run {
        // the gateway's sidecar service as the docs had people write it, on a socket volume of
        // its own
        s.push_str(&format!(
            "
  sekimore-{i}:
    image: {IMAGE}:{version}
    entrypoint:
      - sekimore-relay
      - sidecar
      - {p}
      - --name={i}
      - --socket={sock}
      - --via=sekimore-gw
    labels:
      {INSTANCE_LABEL}: \"{i}\"
      io.sekimore.plugin: \"{p}@{GATEWAY}\"
    depends_on: [sekimore-gw]
    networks:
      internal-net: {{}}
    volumes:
      - {vol}:{SOCKET_DIR}/{i}
    cap_drop: [ALL]
    security_opt: [\"no-new-privileges:true\"]
    read_only: true
    restart: unless-stopped
",
            sock = socket_of(i),
            vol = volume_of(i),
        ));
    }
    s.push_str("\nvolumes:\n");
    for (i, _) in &run {
        s.push_str(&format!(
            "  {vol}:\n    name: {vol}.${{DEVCONTAINER_ID}}\n",
            vol = volume_of(i)
        ));
    }
    s
}

/// The plugins file for `plugins` as a project on these pins has it.
pub fn render_at(
    plugins: &BTreeMap<String, String>,
    gw: &str,
    base: &str,
    debian: Option<&str>,
) -> String {
    super::update::render(&render(plugins), gw, base, debian)
}

/// The gateway's version the project runs: docker-compose.yml's pin, else sgw.toml's, else this
/// sgw's (as `approvals` reads the pins). sgw.toml is dev's to write: only a version is taken.
fn gateway_pin(root: &Path, toml: &SgwToml) -> String {
    std::fs::read_to_string(root.join(".devcontainer/docker-compose.yml"))
        .ok()
        .and_then(|c| super::update::pinned_gateway(&c))
        .or_else(|| crate::version::ver_key(&toml.version).map(|_| toml.version.clone()))
        .unwrap_or_else(|| super::update::VERSION.to_string())
}

/// A plugin in the project's config.yml (`plugin:`, or its older spelling `builtin:`): its
/// name, kind and socket (with `plugin:`, the gateway's default when not written).
#[derive(Debug, PartialEq, Eq)]
pub struct Configured {
    pub name: String,
    pub kind: String,
    pub socket: String,
}

/// The plugins `relay.sidecars` names in a config.yml. Only that much is read: whether the rest
/// holds is the gateway's to say. Nothing when it does not parse.
pub fn configured_builtins(config_yml: &str) -> Vec<Configured> {
    let Ok(v) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(config_yml) else {
        return Vec::new();
    };
    let Some(sidecars) = v
        .get("relay")
        .and_then(|r| r.get("sidecars"))
        .and_then(|s| s.as_mapping())
    else {
        return Vec::new();
    };
    sidecars
        .iter()
        .filter_map(|(k, v)| {
            let name = k.as_str()?.to_string();
            let plugin = v.get("plugin").and_then(|p| p.as_str());
            let kind = plugin.or_else(|| v.get("builtin")?.as_str())?.to_string();
            let socket = match v.get("socket").and_then(|s| s.as_str()) {
                Some(s) => s.to_string(),
                // #743: the gateway's default for `plugin:`, where sgw runs it
                None if plugin.is_some() => socket_of(&name),
                None => String::new(),
            };
            Some(Configured { name, kind, socket })
        })
        .collect()
}

/// #835: the sidecars `relay.sidecars` writes with `builtin: <kind>` (the spelling `plugin:`
/// replaces; gone in 0.4.0), as `(name, kind)`. One with both keys is the gateway's to refuse.
pub fn builtin_spelled(config_yml: &str) -> Vec<(String, String)> {
    let Ok(v) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(config_yml) else {
        return Vec::new();
    };
    v.get("relay")
        .and_then(|r| r.get("sidecars"))
        .and_then(|s| s.as_mapping())
        .into_iter()
        .flatten()
        .filter(|(_, v)| v.get("plugin").is_none())
        .filter_map(|(k, v)| {
            Some((
                k.as_str()?.to_string(),
                v.get("builtin")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

/// #835: the lines under `relay.sidecars` that replace a `builtin: <kind>` sidecar `name`
/// (socket and resources left to the plugin's defaults), as `install` prints them.
pub fn plugin_lines(kind: &str, name: &str) -> String {
    format!("    {name}:\n      plugin: {kind}")
}

/// The services of a compose file that run a built-in by hand (`sekimore-relay sidecar <kind>`),
/// as `(service, kind)`: what docs before #743 had people write, and what `sgw update --migrate`
/// moved into compose.local.yml.
pub fn hand_written(compose_yml: &str) -> Vec<(String, String)> {
    let Ok(v) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(compose_yml) else {
        return Vec::new();
    };
    let kinds = kinds();
    let mut out = Vec::new();
    for (name, svc) in v
        .get("services")
        .and_then(|s| s.as_mapping())
        .into_iter()
        .flatten()
    {
        let Some(name) = name.as_str() else { continue };
        let words: Vec<String> = ["entrypoint", "command"]
            .iter()
            .filter_map(|k| svc.get(*k))
            .flat_map(|e| match e {
                serde_yaml_ng::Value::Sequence(s) => s
                    .iter()
                    .filter_map(|w| w.as_str().map(str::to_string))
                    .collect::<Vec<_>>(),
                serde_yaml_ng::Value::String(s) => {
                    s.split_whitespace().map(str::to_string).collect()
                }
                _ => Vec::new(),
            })
            .collect();
        if let Some(kind) = words
            .windows(2)
            .find(|w| w[0] == "sidecar" && kinds.contains(&w[1].as_str()))
            .map(|w| w[1].clone())
        {
            out.push((name.to_string(), kind));
        }
    }
    out
}

/// Whether `install` takes `name` for an instance of `kind`.
fn installable_as(kind: &str, name: &str) -> bool {
    valid_instance(name) && (name == kind || !kinds().contains(&name))
}

/// `sgw plugin install <kind>` for `name`: `--as <name>` when the name is not the kind.
fn install_cmd(kind: &str, name: &str) -> String {
    if kind == name {
        format!("sgw plugin install {kind}")
    } else {
        format!("sgw plugin install {kind} --as {name}")
    }
}

/// What the project's files say about its plugins that the operator should act on: a built-in
/// sidecar in config.yml no plugin runs (a service written by hand before #743, which `sgw
/// update` took out of sgw's files), one compose.local.yml or the relay file runs by hand, a
/// configured socket that is not where the installed plugin listens, and `builtin:` where
/// `plugin:` replaces it (#835: a service by hand and `builtin:` are deprecated). Said by
/// `sgw recreate`, `check`, `verify` and `plugin list`.
pub fn warnings(root: &Path) -> Vec<String> {
    let toml = std::fs::read_to_string(root.join(super::sgwtoml::NAME))
        .map(|t| SgwToml::parse(&t))
        .unwrap_or_default();
    let config = std::fs::read_to_string(root.join(CONFIG_YML)).unwrap_or_default();
    // #835: compose.local.yml, and sgw's relay file, where a project from before #743 may
    // still run one (the docs had people write the built-ins there). The names come from files
    // dev can write, and go to the operator's terminal: only those the gateway takes as a
    // sidecar's (`sekimore-<word>`), and the socket escaped
    let mut by_hand: Vec<(&str, String, String)> = Vec::new();
    for file in [super::local::COMPOSE_LOCAL, RELAY_FILE] {
        let text = std::fs::read_to_string(root.join(file)).unwrap_or_default();
        for (service, kind) in hand_written(&text) {
            let usable = service
                .strip_prefix("sekimore-")
                .is_some_and(crate::config::valid_word);
            if usable && !by_hand.iter().any(|(_, s, _)| *s == service) {
                by_hand.push((file, service, kind));
            }
        }
    }
    let mut out = Vec::new();
    for (file, service, kind) in &by_hand {
        let name = service.strip_prefix("sekimore-").unwrap_or(service);
        if !installable_as(kind, name) {
            out.push(tf("sgw.plugin.w_rename", &[("name", name), ("kind", kind)]));
            continue;
        }
        out.push(tf(
            "sgw.plugin.w_by_hand",
            &[
                ("file", file),
                ("service", service),
                ("kind", kind),
                ("cmd", &install_cmd(kind, name)),
                ("name", name),
                ("socket", &socket_of(name)),
            ],
        ));
    }
    for c in configured_builtins(&config) {
        if !kinds().contains(&c.kind.as_str()) || !crate::config::valid_word(&c.name) {
            continue;
        }
        match toml.plugins.get(&c.name) {
            None => {
                if by_hand
                    .iter()
                    .any(|(_, s, _)| *s == super::docker::sidecar_service(&c.name))
                {
                    continue;
                }
                if !installable_as(&c.kind, &c.name) {
                    out.push(tf(
                        "sgw.plugin.w_rename",
                        &[("name", &c.name), ("kind", &c.kind)],
                    ));
                    continue;
                }
                out.push(tf(
                    "sgw.plugin.w_not_installed",
                    &[
                        ("name", &c.name),
                        ("kind", &c.kind),
                        ("cmd", &install_cmd(&c.kind, &c.name)),
                        ("socket", &socket_of(&c.name)),
                    ],
                ));
            }
            Some(spec) => {
                if runnable(&c.name, spec).is_some() && c.socket != socket_of(&c.name) {
                    out.push(tf(
                        "sgw.plugin.w_socket",
                        &[
                            ("name", &c.name),
                            ("socket", &super::approvals::escape(&c.socket)),
                            ("want", &socket_of(&c.name)),
                        ],
                    ));
                }
            }
        }
    }
    // #835: `builtin:` is deprecated, gone in 0.4.0. Said only where the gateway the project
    // runs reads `plugin:` (`install` tells an older one `builtin:`). A name `install` does not
    // take is not given the lines: they would not load until it is renamed, as said above
    if reads_plugin_key(&gateway_pin(root, &toml)) {
        for (name, kind) in builtin_spelled(&config) {
            if !kinds().contains(&kind.as_str()) || !installable_as(&kind, &name) {
                continue;
            }
            let key = if name == kind {
                "sgw.plugin.w_builtin"
            } else {
                "sgw.plugin.w_builtin_renamed"
            };
            out.push(tf(
                key,
                &[
                    ("name", &name),
                    ("kind", &kind),
                    ("socket", &socket_of(&name)),
                    ("lines", &plugin_lines(&kind, &name)),
                ],
            ));
        }
    }
    out
}

/// sgw's relay file, under the project's root
const RELAY_FILE: &str = ".devcontainer/docker-compose.relay.yml";

/// The plugins sgw writes the file from in `update` (#743): sgw.toml's, and those installed on
/// this host that it no longer lists. An sgw from before #740 drops `[plugins]` when it rewrites
/// sgw.toml (#744 closes that), and sgw does not take a plugin away that the person did not
/// remove: `sgw plugin remove` does. The second map is what was kept.
pub fn for_update(
    root: &Path,
    listed: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let kept: BTreeMap<String, String> = recorded_plugins(root)
        .into_iter()
        .filter(|(i, _)| !listed.contains_key(i))
        .collect();
    let mut all = listed.clone();
    all.extend(kept.clone());
    (all, kept)
}

/// #908: a plugin sgw.toml lists that this host has not installed, as `sgw plugin install`
/// would install it: `instance` runs `kind` at the gateway's version (`spec`, sgw.toml's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub instance: String,
    pub kind: String,
    pub spec: String,
}

impl Pending {
    /// What this host's record holds once it is installed (`install` writes the same).
    pub fn recorded(&self) -> String {
        format!("{}@{GATEWAY}", self.kind)
    }

    /// The command that installs it on its own.
    pub fn install_cmd(&self) -> String {
        install_cmd(&self.kind, &self.instance)
    }
}

/// #908: the plugins in `listed` (sgw.toml's `[plugins]`, which dev can write) this host's
/// record does not have, of those `sgw plugin install` takes for a project on gateway `gw`: one
/// of the gateway's kinds at its version, under a name `install` gives it, and on a gateway
/// before `plugin:` a kind no other entry of `listed` runs. Any other entry runs nothing (`plugin
/// list` says why).
pub fn not_installed_here(
    root: &Path,
    listed: &BTreeMap<String, String>,
    gw: &str,
) -> Vec<Pending> {
    pending_of(&recorded_plugins(root), listed, gw)
}

fn pending_of(
    recorded: &BTreeMap<String, String>,
    listed: &BTreeMap<String, String>,
    gw: &str,
) -> Vec<Pending> {
    let mut out: Vec<Pending> = Vec::new();
    for (instance, spec) in listed {
        let Some(kind) = runnable(instance, spec) else {
            continue;
        };
        if !installable_as(kind, instance) {
            continue;
        }
        if recorded.get(instance).is_some_and(|r| same_spec(r, spec)) {
            continue;
        }
        // as `install` refuses it: another entry of the kind beside it, on a gateway before
        // `plugin:`
        if !reads_plugin_key(gw)
            && listed
                .iter()
                .any(|(i, s)| i != instance && parse_spec(s).0 == kind)
        {
            continue;
        }
        out.push(Pending {
            instance: instance.clone(),
            kind: kind.to_string(),
            spec: spec.clone(),
        });
    }
    out
}

/// The record of this host, its plugins.
fn recorded_plugins(root: &Path) -> BTreeMap<String, String> {
    super::hostkey::load_record(root)
        .map(|r| r.plugins)
        .unwrap_or_default()
}

/// The project's sgw.toml, refused when there is none or it pins no version (a project from
/// before #740: `sgw update --apply` gives it one).
fn read_toml(root: &Path) -> anyhow::Result<SgwToml> {
    let text = std::fs::read_to_string(root.join(super::sgwtoml::NAME))
        .ok()
        .context(t("sgw.plugin.no_toml"))?;
    let toml = SgwToml::parse(&text);
    if !toml.pinned {
        bail!(t("sgw.plugin.no_toml"));
    }
    Ok(toml)
}

/// Writes this host's record of `plugins`, then the plugins file from them at the project's pin
/// and sgw.toml. The record first: when the host's key cannot be had, nothing is written. True
/// when the file it replaced was neither as sgw wrote it here nor as sgw.toml gives it.
fn write_all(
    root: &Path,
    mut toml: SgwToml,
    plugins: BTreeMap<String, String>,
    record: impl FnOnce(&mut BTreeMap<String, String>),
) -> anyhow::Result<bool> {
    super::update::refuse_linked(root, &[FILE, super::sgwtoml::NAME])?;
    let gw = gateway_pin(root, &toml);
    let text = render_at(&plugins, &gw, &gw, None);
    let before = std::fs::read(root.join(FILE)).ok();
    // a file edited since sgw wrote it here is replaced, and said to have been
    let rec = super::hostkey::load_record(root);
    let edited = before.as_ref().is_some_and(|b| {
        let sha = sha256_hex(b);
        let ours = rec
            .as_ref()
            .and_then(|r| r.files.get(FILE))
            .is_some_and(|s| *s == sha);
        let as_toml = sha == sha256_hex(render_at(&toml.plugins, &gw, &gw, None).as_bytes());
        !ours && !as_toml
    });
    toml.plugins = plugins;
    toml.files.insert(
        FILE.to_string(),
        sha256_hex(render(&toml.plugins).as_bytes()),
    );
    super::hostkey::update_record(root, |r| {
        record(&mut r.plugins);
        r.files
            .insert(FILE.to_string(), sha256_hex(text.as_bytes()));
    })?;
    super::update::write_file(&root.join(FILE), text.as_bytes(), false)?;
    super::update::write_file(
        &root.join(super::sgwtoml::NAME),
        toml.render().as_bytes(),
        false,
    )?;
    Ok(edited)
}

/// devcontainer.json lists the plugins file: a project from before #743 does not until `sgw
/// update --apply`, and a Rebuild would leave the plugins out.
fn listed(root: &Path) -> bool {
    std::fs::read_to_string(root.join(super::local::DEVCONTAINER_JSON)).is_ok_and(|t| listed_in(&t))
}

/// Whether a devcontainer.json's `dockerComposeFile` lists the plugins file.
pub fn listed_in(devcontainer_json: &str) -> bool {
    super::local::parse_jsonc(devcontainer_json)
        .ok()
        .and_then(|v| v.get("dockerComposeFile").cloned())
        .is_some_and(|v| match v {
            serde_yaml_ng::Value::Sequence(s) => s.iter().any(|f| f.as_str() == Some(NAME)),
            serde_yaml_ng::Value::String(f) => f == NAME,
            _ => false,
        })
}

/// What config.yml takes for a plugin `kind` named `name`: the lines to add under
/// `relay.sidecars`, with every credential the kind takes. #743: `plugin:`, whose socket and
/// resources (`[<name>]`) the gateway knows; for a gateway from before it (`plugin_key` false),
/// `builtin:` with both written out.
fn config_snippet(kind: &str, name: &str, plugin_key: bool) -> Vec<String> {
    let Some(b) = crate::forge::builtin::kind(kind) else {
        return Vec::new();
    };
    let mut l = vec![
        "relay:".to_string(),
        "  sidecars:".to_string(),
        format!("    {name}:"),
    ];
    if plugin_key {
        l.push(format!("      plugin: {kind}"));
    } else {
        l.push(format!("      builtin: {kind}"));
        l.push(format!("      socket: {}", socket_of(name)));
        l.push(format!("      resources: [{}]", b.resources().join(", ")));
    }
    if b.needs_host() {
        l.push(format!(
            "      host: {kind}.example.com     # also under domain_handlers, handler: https-relay"
        ));
    }
    let deployments = b.deployments();
    match deployments.split_first() {
        None => {
            l.push("      credentials:".to_string());
            for c in b.credentials(None) {
                l.push(format!("        {c}: \"{{{name}/{c}}}\""));
            }
        }
        Some((first, rest)) => {
            let others: Vec<&str> = rest.to_vec();
            l.push(format!(
                "      deployment: {first}{}",
                if others.is_empty() {
                    String::new()
                } else {
                    format!("            # or {}", others.join(", "))
                }
            ));
            l.push(format!("      credentials:                 # {first}"));
            for c in b.credentials(Some(first)) {
                l.push(format!("        {c}: \"{{{name}/{c}}}\""));
            }
            for d in rest {
                l.push(format!("      # credentials:               # {d}"));
                for c in b.credentials(Some(d)) {
                    l.push(format!("      #   {c}: \"{{{name}/{c}}}\""));
                }
            }
        }
    }
    l
}

/// The credential names `kind` takes in any deployment, each once, in order.
fn credential_names(kind: &str) -> Vec<&'static str> {
    let Some(b) = crate::forge::builtin::kind(kind) else {
        return Vec::new();
    };
    let mut out: Vec<&'static str> = Vec::new();
    let ds: Vec<Option<&str>> = if b.deployments().is_empty() {
        vec![None]
    } else {
        b.deployments().iter().map(|d| Some(*d)).collect()
    };
    for d in ds {
        for c in b.credentials(d) {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

/// `sgw plugin install <plugin>[@<version>] [--as <instance>]`.
pub fn install(root: &Path, spec: &str, as_: Option<&str>) -> anyhow::Result<i32> {
    let (plugin, version) = parse_spec(spec);
    let kinds = kinds();
    if !kinds.contains(&plugin) {
        bail!(tf(
            "sgw.plugin.unknown",
            &[("plugin", plugin), ("kinds", &kinds.join(", "))]
        ));
    }
    let toml = read_toml(root)?;
    let gw = gateway_pin(root, &toml);
    // phase 1: the gateway's own kinds, at its version
    if version != GATEWAY && version != gw {
        bail!(tf(
            "sgw.plugin.version",
            &[("plugin", plugin), ("version", version), ("gw", &gw)]
        ));
    }
    let instance = as_.unwrap_or(plugin);
    if !valid_instance(instance) || (instance != plugin && kinds.contains(&instance)) {
        bail!(tf("sgw.plugin.bad_name", &[("name", instance)]));
    }
    if !listed(root) {
        bail!(tf("sgw.plugin.not_listed", &[("file", NAME)]));
    }
    let want = format!("{plugin}@{GATEWAY}");
    if let Some(have) = toml.plugins.get(instance) {
        if !same_spec(have, &want) {
            bail!(tf(
                "sgw.plugin.taken",
                &[
                    ("name", instance),
                    ("spec", &super::approvals::escape(have))
                ]
            ));
        }
    }
    // #743: a gateway from before plugin: gives a kind's resources to one sidecar
    let plugin_key = reads_plugin_key(&gw);
    if !plugin_key {
        if let Some((other, _)) = toml
            .plugins
            .iter()
            .find(|(i, s)| i.as_str() != instance && parse_spec(s).0 == plugin)
        {
            bail!(tf(
                "sgw.plugin.one_per_kind",
                &[
                    ("plugin", plugin),
                    ("other", &super::approvals::escape(other)),
                    ("gw", &gw)
                ]
            ));
        }
    }
    let recorded = recorded_plugins(root);
    let holds = |m: &BTreeMap<String, String>| m.get(instance).is_some_and(|s| same_spec(s, &want));
    let again = holds(&toml.plugins) && holds(&recorded);
    // sgw.toml's other plugins this host did not install are written too: said, so the person
    // does not take them for this one when sgw recreate asks about them
    let others: Vec<String> = toml
        .plugins
        .iter()
        .filter(|(i, s)| {
            i.as_str() != instance && !recorded.get(*i).is_some_and(|r| same_spec(r, s))
        })
        .map(|(i, s)| super::approvals::escape(&format!("{i} ({s})")))
        .collect();
    let mut plugins = toml.plugins.clone();
    plugins.insert(instance.to_string(), want.clone());
    let edited = write_all(root, toml, plugins, |r| {
        r.insert(instance.to_string(), want.clone());
    })?;
    // #841: what was installed, then its state, then the steps
    println!(
        "{}",
        tf(
            "sgw.plugin.installed",
            &[("name", instance), ("spec", &want), ("gw", &gw)]
        )
    );
    println!(
        "{}",
        t(if again {
            "sgw.plugin.state_again"
        } else {
            "sgw.plugin.state_new"
        })
    );
    if edited {
        println!("{}", tf("sgw.plugin.replaced_edit", &[("file", FILE)]));
    }
    if !others.is_empty() {
        println!(
            "{}",
            tf("sgw.plugin.others", &[("plugins", &others.join(", "))])
        );
    }
    println!(
        "{}",
        tf(
            "sgw.plugin.wrote",
            &[
                (
                    "toml",
                    &format!("sgw.toml [plugins] {instance} = \"{want}\"")
                ),
                ("file", FILE)
            ]
        )
    );
    // compose.local.yml still running it by hand: Compose would merge the two
    let local = std::fs::read_to_string(root.join(super::local::COMPOSE_LOCAL)).unwrap_or_default();
    let service = super::docker::sidecar_service(instance);
    if hand_written(&local).iter().any(|(s, _)| *s == service) {
        println!(
            "{}",
            tf(
                "sgw.plugin.delete_by_hand",
                &[("service", &service), ("file", super::local::COMPOSE_LOCAL)]
            )
        );
    }
    println!("{}", t("sgw.plugin.next"));
    let config = std::fs::read_to_string(root.join(CONFIG_YML)).unwrap_or_default();
    let mut step = 1;
    match configured_builtins(&config)
        .into_iter()
        .find(|c| c.name == instance)
    {
        Some(c) if c.socket == socket_of(instance) => {}
        Some(c) => {
            // #841: the entry's lines to paste, not only a sentence
            println!(
                "  {step}. {}",
                tf(
                    "sgw.plugin.next_socket",
                    &[
                        ("name", instance),
                        ("socket", &super::approvals::escape(&c.socket)),
                        ("want", &socket_of(instance)),
                        ("file", CONFIG_YML)
                    ]
                )
            );
            for l in switch_lines(plugin, instance, plugin_key) {
                println!("       {l}");
            }
            step += 1;
        }
        None => {
            println!(
                "  {step}. {}",
                tf(
                    "sgw.plugin.next_config",
                    &[("file", CONFIG_YML), ("doc", &format!("docs/{plugin}.md"))]
                )
            );
            for l in config_snippet(plugin, instance, plugin_key) {
                println!("       {l}");
            }
            step += 1;
            println!("  {step}. {}", t("sgw.plugin.next_var"));
            for c in credential_names(plugin) {
                println!("       sgw var set {instance}/{c} --secret");
            }
            step += 1;
        }
    }
    println!("  {step}. {}", t("sgw.plugin.next_recreate"));
    println!("       sgw recreate");
    // #842: the last step is dev's: its sgw-agent reaches the plugin once its setup ran again
    step += 1;
    println!("  {step}. {}", t("sgw.plugin.next_refresh"));
    println!("       sgw plugin list");
    println!("       sgw refresh");
    Ok(0)
}

/// #841: the lines of `relay.sidecars.<name>` that make it the installed plugin, as they are
/// pasted over the entry's `builtin:` / `plugin:`, `socket:` and `resources:` lines.
fn switch_lines(kind: &str, name: &str, plugin_key: bool) -> Vec<String> {
    let mut l = vec![
        "relay:".to_string(),
        "  sidecars:".to_string(),
        format!("    {name}:"),
    ];
    if plugin_key {
        l.push(format!("      plugin: {kind}"));
        l.push(format!("      socket: {}", socket_of(name)));
    } else if let Some(b) = crate::forge::builtin::kind(kind) {
        l.push(format!("      builtin: {kind}"));
        l.push(format!("      socket: {}", socket_of(name)));
        l.push(format!("      resources: [{}]", b.resources().join(", ")));
    }
    l
}

/// `sgw plugin remove <instance>`.
pub fn remove(root: &Path, instance: &str) -> anyhow::Result<i32> {
    let toml = read_toml(root)?;
    let recorded = recorded_plugins(root);
    if !toml.plugins.contains_key(instance) && !recorded.contains_key(instance) {
        bail!(tf("sgw.plugin.not_installed", &[("name", instance)]));
    }
    let spec = toml
        .plugins
        .get(instance)
        .or_else(|| recorded.get(instance))
        .cloned()
        .unwrap_or_default();
    let mut plugins = toml.plugins.clone();
    plugins.remove(instance);
    write_all(root, toml, plugins, |r| {
        r.remove(instance);
    })?;
    // #841: what was removed, its state, then the steps
    println!(
        "{}",
        tf(
            "sgw.plugin.removed",
            &[
                ("name", instance),
                ("spec", &super::approvals::escape(&spec)),
                ("file", FILE)
            ]
        )
    );
    println!(
        "{}",
        tf(
            "sgw.plugin.removed_state",
            &[("service", &super::docker::sidecar_service(instance))]
        )
    );
    println!("{}", t("sgw.plugin.next"));
    let mut step = 1;
    let config = std::fs::read_to_string(root.join(CONFIG_YML)).unwrap_or_default();
    if configured_builtins(&config)
        .iter()
        .any(|c| c.name == instance)
    {
        println!(
            "  {step}. {}",
            tf(
                "sgw.plugin.removed_config",
                &[("name", instance), ("file", CONFIG_YML)]
            )
        );
        step += 1;
    }
    println!("  {step}. {}", t("sgw.plugin.removed_recreate"));
    println!("       sgw recreate");
    Ok(0)
}

/// #841: the socket volumes of this project's plugins (`sekimore-plugin-<instance>.<id>`) that
/// no plugin of sgw.toml or of this host's record names any more, and no container mounts: what
/// `sgw plugin remove` left for `sgw recreate` to offer to delete. Nothing when the project has
/// no recorded id or docker cannot say.
pub fn left_volumes(docker: &super::docker::Docker, root: &Path) -> Vec<String> {
    let Some(id) = super::hostkey::load_record(root).and_then(|r| r.devcontainer_id) else {
        return Vec::new();
    };
    // an sgw.toml that cannot be read, or has no pin, names no plugin: every volume would look
    // left, so none is offered
    let Ok(toml) = read_toml(root) else {
        return Vec::new();
    };
    let Some(all) = super::volumes::all(docker) else {
        return Vec::new();
    };
    let recorded = recorded_plugins(root);
    all.into_iter()
        .filter(|v| volume_of_id(v, &id))
        .filter(|v| {
            let instance = v
                .strip_prefix(VOLUME_PREFIX)
                .and_then(|r| r.split_once('.'))
                .map_or("", |(i, _)| i);
            !toml.plugins.contains_key(instance) && !recorded.contains_key(instance)
        })
        // a container (of any project, running or not) still mounting it: not left
        .filter(|v| mounted_by_none(docker, v))
        .collect()
}

/// No container at all (compose's or not) mounts `volume`; false when docker cannot say.
fn mounted_by_none(docker: &super::docker::Docker, volume: &str) -> bool {
    let args: Vec<String> = ["ps", "-a", "-q", "--filter", &format!("volume={volume}")]
        .iter()
        .map(|s| s.to_string())
        .collect();
    docker
        .run_capture(&args, None)
        .is_ok_and(|c| c.code == 0 && c.stdout.trim().is_empty())
}

/// #841: after `sgw recreate`, each socket volume a removed plugin left: deleted when the
/// operator says so on this terminal, else the command to delete it.
pub fn offer_to_delete_left_volumes(docker: &super::docker::Docker, root: &Path, no_tty: bool) {
    use std::io::IsTerminal;
    let asks = !no_tty && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let mut ask = super::update::ask;
    let lines = settle_left_volumes(
        &left_volumes(docker, root),
        if asks {
            Some(&mut ask as &mut dyn FnMut(&str) -> bool)
        } else {
            None
        },
        |args| docker.run_capture(args, None).is_ok_and(|c| c.code == 0),
    );
    for (to_stderr, line) in lines {
        if to_stderr {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
}

/// What [`offer_to_delete_left_volumes`] does with `volumes`: each one `ask` says yes to is
/// deleted with `rm` (`docker volume rm <v>`, true when it was); without `ask` (no terminal) or
/// on a no, the command to delete it. The lines to print, each with whether it goes to stderr.
fn settle_left_volumes(
    volumes: &[String],
    mut ask: Option<&mut dyn FnMut(&str) -> bool>,
    mut rm: impl FnMut(&[String]) -> bool,
) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    for v in volumes {
        let left = (false, tf("sgw.plugin.volume_left", &[("volume", v)]));
        let yes = match ask.as_mut() {
            Some(ask) => ask(&tf("sgw.plugin.volume_ask", &[("volume", v)])),
            None => false,
        };
        if !yes {
            out.push(left);
            continue;
        }
        let args = ["volume".to_string(), "rm".to_string(), v.clone()];
        if rm(&args) {
            out.push((false, tf("sgw.plugin.volume_deleted", &[("volume", v)])));
        } else {
            out.push((true, left.1));
        }
    }
    out
}

/// One row of `sgw plugin list`.
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub instance: String,
    pub plugin: String,
    pub version: String,
    pub state: String,
}

/// #841: what runs, as `sgw plugin list` reads it from docker.
#[derive(Debug, Default)]
pub struct Live {
    /// the instances whose service has a running container of this stack
    pub running: std::collections::BTreeSet<String>,
    /// the command sidecars dev's `sgw-agent` lists (the relays its setup saved); None when dev
    /// is not up or its list cannot be read
    pub dev: Option<DevRelays>,
}

/// #841: the command sidecars in dev's saved list, by name only: what dev wrote there is not
/// for the host's terminal.
#[derive(Debug, Default)]
pub struct DevRelays {
    pub available: std::collections::BTreeSet<String>,
    /// listed, and not available (`sgw-agent --show-unavailable` in dev says why)
    pub unavailable: std::collections::BTreeSet<String>,
}

/// Where `sgw-agent setup` saves the relays in dev (`cli::agent::sidecars::DEFAULT_RELAYS_FILE`).
const DEV_RELAYS_FILE: &str = "/etc/sekimore-agent/relays.json";

/// #841: the most of dev's relays.json read: the file is dev's, which may make it a FIFO,
/// `/dev/zero` or huge.
const DEV_RELAYS_MAX: u64 = 256 * 1024;

/// #841: the longest the read of dev's relays.json may take.
fn dev_read_limit() -> std::time::Duration {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = std::env::var("SGW_TEST_EXEC_LIMIT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return std::time::Duration::from_millis(ms);
    }
    std::time::Duration::from_secs(5)
}

/// What runs of `names`, and what dev has picked up. None when docker cannot say.
pub fn live(docker: &super::docker::Docker, names: &[String]) -> Option<Live> {
    let all = docker.containers().ok()?;
    let running = names
        .iter()
        .filter(|n| {
            docker
                .find_in(&all, &super::docker::sidecar_service(n))
                .is_ok()
        })
        .cloned()
        .collect();
    let dev = docker
        .find_in(&all, super::docker::DEV)
        .ok()
        .and_then(|cid| {
            let argv = ["cat".to_string(), DEV_RELAYS_FILE.to_string()];
            // past the limit or the cap: not read, as a file that is not there
            docker
                .exec_capture_capped(
                    &cid,
                    &argv,
                    dev_read_limit(),
                    DEV_RELAYS_MAX,
                    "dev's relays.json",
                )
                .ok()
        })
        .filter(|(code, _)| *code == 0)
        .and_then(|(_, out)| serde_json::from_slice::<crate::forge::command::RelayList>(&out).ok())
        .map(|l| {
            let mut d = DevRelays::default();
            for r in l.relays.into_iter().filter(|r| r.kind == "command") {
                if r.available {
                    d.available.insert(r.name);
                } else {
                    d.unavailable.insert(r.name);
                }
            }
            d
        });
    Some(Live { running, dev })
}

/// The rows of `sgw plugin list`: sgw.toml's plugins and this host's, each with what holds it
/// back, the first that applies, or whether it runs (`live`; None: docker did not say).
pub fn rows(root: &Path, live: Option<&Live>) -> anyhow::Result<Vec<Row>> {
    let toml = read_toml(root)?;
    let gw = gateway_pin(root, &toml);
    let recorded = recorded_plugins(root);
    let config =
        configured_builtins(&std::fs::read_to_string(root.join(CONFIG_YML)).unwrap_or_default());
    let mut names: Vec<&String> = toml.plugins.keys().chain(recorded.keys()).collect();
    names.sort();
    names.dedup();
    let mut out = Vec::new();
    for name in names {
        let spec = toml
            .plugins
            .get(name)
            .or_else(|| recorded.get(name))
            .cloned()
            .unwrap_or_default();
        let (plugin, version) = parse_spec(&spec);
        let shown_version = if version == GATEWAY {
            format!("{gw} ({GATEWAY})")
        } else {
            version.to_string()
        };
        let state = if runnable(name, &spec).is_none() {
            tf(
                "sgw.plugin.s_unknown",
                &[("name", &super::approvals::escape(name))],
            )
        } else if !toml.plugins.contains_key(name) {
            tf(
                "sgw.plugin.s_not_in_toml",
                &[("name", &super::approvals::escape(name))],
            )
        } else if !recorded.get(name).is_some_and(|r| same_spec(r, &spec)) {
            tf(
                "sgw.plugin.s_not_here",
                &[("cmd", &install_cmd(plugin, name))],
            )
        } else {
            match config.iter().find(|c| c.name == *name) {
                None => tf("sgw.plugin.s_no_config", &[("name", name)]),
                Some(c) if c.socket != socket_of(name) => {
                    tf("sgw.plugin.s_socket", &[("want", &socket_of(name))])
                }
                // #841: configured: whether it runs, and whether dev has picked it up
                Some(_) => match live {
                    None => t("sgw.plugin.s_docker_silent"),
                    Some(l) if l.running.contains(name.as_str()) => match &l.dev {
                        // listed, not available: why is dev's to say, in dev
                        Some(dev) if dev.unavailable.contains(name.as_str()) => {
                            t("sgw.plugin.s_dev_unavailable")
                        }
                        // not listed at all: dev's setup ran before the sidecar did
                        Some(dev) if !dev.available.contains(name.as_str()) => {
                            t("sgw.plugin.s_dev_stale")
                        }
                        _ => t("sgw.plugin.s_running"),
                    },
                    Some(_) => t("sgw.plugin.s_not_running"),
                },
            }
        };
        out.push(Row {
            // sgw.toml is dev's to write, and this goes to the operator's terminal
            instance: super::approvals::escape(name),
            plugin: super::approvals::escape(plugin),
            version: super::approvals::escape(&shown_version),
            state,
        });
    }
    Ok(out)
}

/// `sgw plugin list`.
pub fn list(root: &Path, docker: &super::docker::Docker) -> anyhow::Result<i32> {
    // #818: a record that is not to be believed is said, not listed as nothing installed here
    if let super::hostkey::RecordState::Unread(e) = super::hostkey::record_state(root) {
        bail!(e);
    }
    let names: Vec<String> = read_toml(root)?
        .plugins
        .into_keys()
        .chain(recorded_plugins(root).into_keys())
        .filter(|n| valid_instance(n))
        .collect();
    let live = if names.is_empty() {
        None
    } else {
        live(docker, &names)
    };
    let rows = rows(root, live.as_ref())?;
    if rows.is_empty() {
        println!(
            "{}",
            tf("sgw.plugin.none", &[("kinds", &kinds().join(" | "))])
        );
    } else {
        let w =
            |f: &dyn Fn(&Row) -> usize, h: &str| rows.iter().map(f).max().unwrap_or(0).max(h.len());
        let (wi, wp, wv) = (
            w(&|r| r.instance.len(), "INSTANCE"),
            w(&|r| r.plugin.len(), "PLUGIN"),
            w(&|r| r.version.len(), "VERSION"),
        );
        println!(
            "{:<wi$}  {:<wp$}  {:<wv$}  STATE",
            "INSTANCE", "PLUGIN", "VERSION"
        );
        for r in &rows {
            println!(
                "{:<wi$}  {:<wp$}  {:<wv$}  {}",
                r.instance, r.plugin, r.version, r.state
            );
        }
    }
    // the file as sgw last wrote it here, or as sgw.toml gives it
    if let Ok(text) = std::fs::read(root.join(FILE)) {
        let sha = sha256_hex(&text);
        let toml = read_toml(root)?;
        let gw = gateway_pin(root, &toml);
        let ours = super::hostkey::load_record(root)
            .and_then(|r| r.files.get(FILE).cloned())
            .is_some_and(|s| s == sha);
        if !ours && sha != sha256_hex(render_at(&toml.plugins, &gw, &gw, None).as_bytes()) {
            println!("{}", tf("sgw.plugin.file_edited", &[("file", FILE)]));
        }
    }
    for w in warnings(root) {
        println!("{w}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// #908: what update --apply offers to install: sgw.toml's entries `install` would take and
    /// the record lacks; never one installed already, one of another version or kind, or a
    /// name that is another kind's
    #[test]
    fn only_what_install_would_take_and_the_record_lacks_is_offered() {
        let gw = env!("CARGO_PKG_VERSION");
        let listed = map(&[
            ("jira", "jira@gateway"),
            ("wiki", "confluence"),
            ("redmine", "redmine@gateway"),
            ("old", "jira@0.1.0"),
            ("evil", "elsewhere@gateway"),
            ("confluence", "jira@gateway"),
            ("bad name", "jira@gateway"),
        ]);
        let recorded = map(&[("redmine", "redmine@gateway")]);
        let got = pending_of(&recorded, &listed, gw);
        let names: Vec<(&str, &str, &str)> = got
            .iter()
            .map(|p| (p.instance.as_str(), p.kind.as_str(), p.spec.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("jira", "jira", "jira@gateway"),
                ("wiki", "confluence", "confluence")
            ]
        );
        assert_eq!(got[1].recorded(), "confluence@gateway");
        assert_eq!(
            got[1].install_cmd(),
            "sgw plugin install confluence --as wiki"
        );
        // recorded under another spelling of the same (bare or `@gateway`, either way round):
        // installed already
        let recorded = map(&[("jira", "jira"), ("wiki", "confluence@gateway")]);
        assert!(pending_of(&recorded, &listed, gw)
            .iter()
            .all(|p| p.instance != "jira" && p.instance != "wiki"));
        // installed as another kind: offered, as `install` would replace it
        let recorded = map(&[("jira", "confluence@gateway")]);
        assert!(pending_of(&recorded, &listed, gw)
            .iter()
            .any(|p| p.instance == "jira"));
    }

    /// #908: a bare `<plugin>` is `<plugin>@gateway`; another kind or version is not
    #[test]
    fn a_bare_plugin_is_the_same_as_at_gateway() {
        assert!(same_spec("jira", "jira@gateway"));
        assert!(same_spec("jira@gateway", " jira "));
        assert!(!same_spec("jira", "jira@0.1.0"));
        assert!(!same_spec("jira", "confluence"));
    }

    /// #908: on a gateway from before `plugin:`, an instance whose kind another entry of
    /// sgw.toml runs is not offered, as `install` refuses it; a kind alone is
    #[test]
    fn a_gateway_before_plugin_instances_is_offered_a_kind_no_sibling_runs() {
        let old = "0.3.2-beta.11";
        let listed = map(&[
            ("jira", "jira@gateway"),
            ("jira-legacy", "jira@gateway"),
            ("confluence", "confluence@gateway"),
        ]);
        let names =
            |got: Vec<Pending>| -> Vec<String> { got.into_iter().map(|p| p.instance).collect() };
        assert_eq!(
            names(pending_of(&BTreeMap::new(), &listed, old)),
            ["confluence"]
        );
        // one of them installed here already: the other is still refused
        let recorded = map(&[("jira", "jira@gateway")]);
        assert_eq!(names(pending_of(&recorded, &listed, old)), ["confluence"]);
        assert_eq!(
            names(pending_of(&BTreeMap::new(), &listed, PLUGIN_KEY_SINCE)),
            ["confluence", "jira", "jira-legacy"]
        );
    }

    /// With no plugin, the file is the template's, byte for byte: what `init` writes and
    /// `sgw.toml` records
    #[test]
    fn no_plugin_is_the_template() {
        assert_eq!(
            render(&BTreeMap::new()),
            super::super::templates::template_of(FILE)
        );
        assert!(render(&BTreeMap::new()).ends_with("services: {}\n"));
    }

    #[test]
    fn a_plugin_is_a_service_on_its_own_socket_volume() {
        let p = BTreeMap::from([
            ("jira".to_string(), "jira@gateway".to_string()),
            ("wiki".to_string(), "confluence@gateway".to_string()),
            // not one sgw can run: left out
            ("notes".to_string(), "notes@1.0.0".to_string()),
            ("old".to_string(), "jira@0.3.1".to_string()),
            ("github".to_string(), "jira@gateway".to_string()),
        ]);
        let text = render_at(&p, "0.3.9", "0.3.9", None);
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).unwrap();
        let svcs = v["services"].as_mapping().unwrap();
        let names: Vec<&str> = svcs.keys().map(|k| k.as_str().unwrap()).collect();
        assert_eq!(names, ["sekimore-gw", "sekimore-jira", "sekimore-wiki"]);
        let wiki = &v["services"]["sekimore-wiki"];
        assert_eq!(wiki["image"], "ghcr.io/amakata/sekimore-gw:0.3.9");
        let ep: Vec<&str> = wiki["entrypoint"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert_eq!(
            ep,
            [
                "sekimore-relay",
                "sidecar",
                "confluence",
                "--name=wiki",
                "--socket=/run/sekimore-plugins/wiki/plugin.sock",
                "--via=sekimore-gw"
            ]
        );
        assert_eq!(wiki["labels"][INSTANCE_LABEL], "wiki");
        assert_eq!(
            wiki["volumes"][0],
            "sekimore-plugin-wiki:/run/sekimore-plugins/wiki"
        );
        let gwv: Vec<&str> = v["services"]["sekimore-gw"]["volumes"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert_eq!(
            gwv,
            [
                "sekimore-plugin-jira:/run/sekimore-plugins/jira",
                "sekimore-plugin-wiki:/run/sekimore-plugins/wiki"
            ]
        );
        assert_eq!(
            v["volumes"]["sekimore-plugin-jira"]["name"],
            "sekimore-plugin-jira.${DEVCONTAINER_ID}"
        );
        assert!(text.contains("# sgw-plugins: jira=jira@gateway wiki=confluence@gateway\n"));
        // the pin follows the project, as the other files' do
        assert!(super::super::update::pins_off(&text, "0.3.9").is_empty());
    }

    #[test]
    fn a_name_is_a_word_and_no_service_or_command_of_sgws() {
        for ok in ["jira", "jira-legacy", "wiki_2"] {
            assert!(valid_instance(ok), "{ok}");
        }
        for bad in [
            "gw",
            "github",
            "version",
            "template",
            "pr",
            "help",
            "milestone",
            "Jira",
            "-x",
            "a b",
            "",
        ] {
            assert!(!valid_instance(bad), "{bad}");
        }
    }

    #[test]
    fn the_built_ins_are_read_from_config_and_from_a_hand_written_service() {
        let config = "relay:\n  sidecars:\n    github: { socket: /run/s/g.sock, resources: [pr] }\n    tracker:\n      builtin: redmine\n      socket: /run/sekimore-sidecars/redmine.sock\n";
        assert_eq!(
            configured_builtins(config),
            [Configured {
                name: "tracker".into(),
                kind: "redmine".into(),
                socket: "/run/sekimore-sidecars/redmine.sock".into()
            }]
        );
        assert!(configured_builtins("not: [yaml").is_empty());
        // #743: `plugin:`, its socket the gateway's default when not written
        let config = "relay:\n  sidecars:\n    jira-legacy: { plugin: jira }\n    wiki: { plugin: confluence, socket: /run/x.sock }\n";
        assert_eq!(
            configured_builtins(config),
            [
                Configured {
                    name: "jira-legacy".into(),
                    kind: "jira".into(),
                    socket: "/run/sekimore-plugins/jira-legacy/plugin.sock".into()
                },
                Configured {
                    name: "wiki".into(),
                    kind: "confluence".into(),
                    socket: "/run/x.sock".into()
                }
            ]
        );
        let local ="services:\n  sekimore-jira:\n    image: ghcr.io/amakata/sekimore-gw:0.3.2\n    entrypoint: [sekimore-relay, sidecar, jira, --name=jira]\n  db:\n    image: postgres\n  other:\n    command: sekimore-relay sidecar redmine --name=other\n";
        assert_eq!(
            hand_written(local),
            [
                ("sekimore-jira".to_string(), "jira".to_string()),
                ("other".to_string(), "redmine".to_string())
            ]
        );
    }

    #[test]
    fn the_config_snippet_names_every_credential_of_the_kind() {
        let s = config_snippet("jira", "ops", true).join("\n");
        assert!(
            s.contains("    ops:\n      plugin: jira\n      host: "),
            "{s}"
        );
        assert!(!s.contains("socket:") && !s.contains("resources:"), "{s}");
        assert!(s.contains("email: \"{ops/email}\""), "{s}");
        assert!(s.contains("#   token: \"{ops/token}\""), "{s}");
        assert_eq!(credential_names("jira"), ["api_token", "email", "token"]);
        assert_eq!(credential_names("redmine"), ["api_key"]);
        // what the snippet says loads as YAML once the comments are read as such
        let v: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&config_snippet("redmine", "redmine", true).join("\n"))
                .unwrap();
        assert_eq!(v["relay"]["sidecars"]["redmine"]["plugin"], "redmine");
        // #743: for a gateway from before plugin:, builtin: with the socket and resources
        let s = config_snippet("jira", "ops", false).join("\n");
        assert!(
            s.contains("    ops:\n      builtin: jira\n      socket: /run/sekimore-plugins/ops/plugin.sock\n      resources: [jira]\n"),
            "{s}"
        );
        assert!(reads_plugin_key(env!("CARGO_PKG_VERSION")));
        assert!(reads_plugin_key("0.3.2-beta.12") && reads_plugin_key("0.3.3"));
        assert!(!reads_plugin_key("0.3.2-beta.10") && !reads_plugin_key("0.2.63"));
        assert!(!reads_plugin_key("latest") && !reads_plugin_key(""));
    }

    /// #841: a yes deletes the volume with `docker volume rm <v>`; a no, no terminal, or a
    /// delete that fails leaves it, with the command (on stderr when the delete failed).
    #[test]
    fn left_volumes_are_deleted_only_on_a_yes() {
        let vols = [
            "sekimore-plugin-a.x".to_string(),
            "sekimore-plugin-b.x".to_string(),
        ];
        let left = |v: &str| {
            format!("{v}, the socket volume of a removed plugin, is left: docker volume rm {v}")
        };

        // yes to a, no to b; the delete works
        let mut asked = Vec::new();
        let mut rms: Vec<Vec<String>> = Vec::new();
        let mut ask = |q: &str| {
            asked.push(q.to_string());
            q.contains("plugin-a.")
        };
        let out = settle_left_volumes(&vols, Some(&mut ask), |a| {
            rms.push(a.to_vec());
            true
        });
        assert_eq!(
            asked,
            [
                "Delete sekimore-plugin-a.x, the socket volume of a removed plugin? [y/N] ",
                "Delete sekimore-plugin-b.x, the socket volume of a removed plugin? [y/N] ",
            ]
        );
        assert_eq!(rms, [["volume", "rm", "sekimore-plugin-a.x"]]);
        assert_eq!(
            out,
            [
                (false, "deleted sekimore-plugin-a.x".to_string()),
                (false, left("sekimore-plugin-b.x")),
            ]
        );

        // yes, and the delete fails: left, said on stderr
        let mut yes = |_: &str| true;
        let out = settle_left_volumes(&vols[..1], Some(&mut yes), |_| false);
        assert_eq!(out, [(true, left("sekimore-plugin-a.x"))]);

        // no terminal: nothing asked, nothing deleted
        let mut rms = 0;
        let out = settle_left_volumes(&vols, None, |_| {
            rms += 1;
            true
        });
        assert_eq!(rms, 0);
        assert_eq!(
            out,
            [
                (false, left("sekimore-plugin-a.x")),
                (false, left("sekimore-plugin-b.x")),
            ]
        );
    }
}
