//! Loading of `/etc/sekimore/config.yml`, the same file the Python side (sekimore-gw) reads.
//!
//! - The top level is lenient - unknown keys, and unknown `handler` values, are ignored - so that
//!   extensions on the Python side keep working
//! - Everything under `relay:` is owned by the relay, so it is strict: an unknown key is a typo and an error
//! - So is each `domain_handlers` entry. The keys there are the relay's too, and a typo in one
//!   loosens rather than breaks: `max_uploads_bytes` reads as no cap and falls back to the
//!   default, which `check` then prints as unlimited without complaint
//! - Only one domain may use the `git-relay` handler, because an SSH exec request carries only the
//!   repository path

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use url::Url;

use crate::policy::{Mode, Project, RepoPolicy, ServiceTarget, SigningMode, DEFAULT_PUSH_GLOBS};

/// #793: the configuration every reader in the gateway reads: the one the host approved, written
/// from the gateway's database at start (`config-approvals materialize`). Not on a volume: dev
/// shares none of the gateway's paths under `/var/lib`.
pub const EFFECTIVE_CONFIG_PATH: &str = "/var/lib/sekimore/config.yml";
pub const DEFAULT_CONFIG_PATH: &str = EFFECTIVE_CONFIG_PATH;
/// #793: the project's `config.yml`, mounted from the workspace: a request, which applies only
/// once the host approved it. Read for `check` and the Web UI's pending changes, never to run.
pub const REQUEST_CONFIG_PATH: &str = "/etc/sekimore/config.yml";
/// The GitHub CLI's public client id. The device flow needs no client secret.
pub const DEFAULT_OAUTH_CLIENT_ID: &str = "178c6fc778ccc68e1d6a";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HandlerKind {
    Splice,
    /// SSH git plus the forge's API. `github` is the name to write; `git-relay` is the original
    /// spelling from 0.1.0 and stays accepted, because the SSH git half is not GitHub-specific
    /// but the API half is. 0.3.0 will pick the API dialect with a separate key.
    #[serde(alias = "git-relay")]
    Github,
    /// 0.2.2: pass only 443 through the relay's passthrough, for domains that need an upload cap. No SSH or API
    HttpsRelay,
    Deny,
    /// Kinds the Python side may add later; the relay ignores them
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Deserialize)]
// A key that is not recognised here is a typo, and the ones worth typing are the ones that
// loosen something: `max_uploads_bytes` for `max_upload_bytes` reads as "no cap set", falls
// back to relay.https_max_upload_bytes, and `check` prints it as unlimited without complaint.
#[serde(deny_unknown_fields)]
pub struct DomainHandler {
    #[serde(default = "default_handler")]
    pub handler: HandlerKind,
    /// 0.2.0: the relay-side SSH port that serves this upstream. Defaults to the port of `relay.ssh_listen`,
    /// which belongs to the default upstream. Every git-relay domain after the first needs its own port,
    /// because an SSH exec request has no hostname and the port is the only thing that distinguishes them
    #[serde(default)]
    pub ssh_port: Option<u16>,
    /// 0.2.0: the upstream host, defaulting to the domain name. For GHES the API is derived as `https://<upstream>/api/v3`
    #[serde(default)]
    pub upstream: Option<String>,
    /// 0.2.0: the upstream's SSH port. Defaults to `relay.upstream_ssh_port`
    #[serde(default)]
    pub upstream_ssh_port: Option<u16>,
    /// 0.2.0: the OAuth client id for the device flow. Defaults to `relay.oauth_client_id`; GHES uses a different app
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    /// 0.2.0: make this the default upstream, the one a repo written as a bare `Org/Repo` belongs to. If unset,
    /// the entry without an `ssh_port` wins, and failing that the first in lexicographic order
    #[serde(default)]
    pub default: bool,
    /// 0.2.1: options passed to the upstream ssh with `-o`, such as `ProxyJump=bastion`. They apply to this
    /// upstream only, and cannot override what the relay enforces (BatchMode, StrictHostKeyChecking,
    /// UserKnownHostsFile and so on)
    #[serde(default)]
    pub ssh_options: Vec<String>,
    /// 0.2.1: this upstream's REST / GraphQL base URLs. Derived from `upstream` when unset; the default upstream also honours `relay.api_base`
    #[serde(default)]
    pub api_base: Option<Url>,
    #[serde(default)]
    pub graphql_base: Option<Url>,
    /// 0.2.2: the per-connection byte cap on what dev may send upstream through the 443 passthrough
    /// (git-relay and https-relay alike). Defaults to `relay.https_max_upload_bytes`; `-1` means unlimited
    /// and `0` is a configuration error
    #[serde(default)]
    pub max_upload_bytes: Option<i64>,
}

fn default_handler() -> HandlerKind {
    HandlerKind::Splice
}

impl Default for DomainHandler {
    fn default() -> Self {
        DomainHandler {
            handler: default_handler(),
            ssh_port: None,
            upstream: None,
            upstream_ssh_port: None,
            oauth_client_id: None,
            default: false,
            ssh_options: Vec::new(),
            api_base: None,
            graphql_base: None,
            max_upload_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProxyConfig {
    /// Whether Squid is enabled. The Python side only uses `upstream_proxy` when `enabled` is true, and the
    /// relay matches that (the sample config leaves an `upstream_proxy: proxy.example.com:…` placeholder in
    /// place with `enabled: false`)
    #[serde(default)]
    pub enabled: bool,
    /// The port Squid listens on (`proxy.port`; Python's default is 3128). #205 needs it: when the
    /// upstream proxy speaks TLS the relay sends its CONNECT to the local Squid instead of taking
    /// the TLS hop itself, and this is where Squid is.
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    pub upstream_proxy: Option<String>,
    #[serde(default)]
    pub upstream_proxy_tls: bool,
    pub upstream_proxy_username: Option<String>,
    pub upstream_proxy_password: Option<String>,
    /// #212: whether dev's ordinary traffic to `allow_domains` may leave the gateway directly.
    /// `allow` (the default) is what every version before this one did: the DNS answer admits the
    /// address into the firewall's ipset and the packet is NATed straight out, so it never reaches
    /// Squid and never reaches the upstream proxy. `deny` stops admitting those addresses, leaving
    /// Squid as the only way out. The Python gateway owns the behaviour; the relay reads the key so
    /// `check` can say which mode is in force. Mirrors `ProxyConfig.direct_egress` in src/config.py.
    #[serde(default = "default_direct_egress")]
    pub direct_egress: DirectEgress,
    /// #212: extra `NO_PROXY` entries the gateway hands the dev container. Read here only so an
    /// unknown-key check does not trip over it; the list itself is served by `/api/proxy-env`.
    #[serde(default)]
    pub no_proxy: Vec<String>,
}

/// `proxy.direct_egress`. Mirrors the Literal in src/config.py.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirectEgress {
    Allow,
    Deny,
}

impl Default for DirectEgress {
    fn default() -> Self {
        Self::Allow
    }
}

/// `proxy.direct_egress`'s default: `allow`, i.e. what every version before #212 did.
fn default_direct_egress() -> DirectEgress {
    DirectEgress::Allow
}

/// `proxy.port`'s default, matching Python's `ProxyConfig.port` (src/config.py).
fn default_proxy_port() -> u16 {
    3128
}

/// The top level. Keys owned by Python are skipped.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GatewayConfig {
    #[serde(default)]
    pub domain_handlers: BTreeMap<String, DomainHandler>,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub relay: Option<RelayConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpsMode {
    Passthrough,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BootstrapMode {
    Auto,
    Manual,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "d_cmd_max")]
    pub cmd_max_bytes: usize,
    #[serde(default = "d_adv_max")]
    pub adv_max_bytes: usize,
    #[serde(default = "d_api_body_max")]
    pub api_body_max_bytes: usize,
    /// #730: the largest JSON answer read from the GitHub API, by the gateway and by a forge
    /// sidecar it calls. Not `api_body_max_bytes`, which bounds what the agent sends
    #[serde(default = "d_upstream_body_max")]
    pub upstream_body_max_bytes: usize,
    #[serde(default = "d_session_timeout", with = "humantime_serde")]
    pub session_timeout: Duration,
    #[serde(default = "d_idle_timeout", with = "humantime_serde")]
    pub idle_timeout: Duration,
    #[serde(default = "d_adv_timeout", with = "humantime_serde")]
    pub adv_timeout: Duration,
    #[serde(default = "d_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "d_max_passthrough")]
    pub max_passthrough_conns: usize,
}

fn d_cmd_max() -> usize {
    1 << 20
}
fn d_adv_max() -> usize {
    16 << 20
}
fn d_api_body_max() -> usize {
    1 << 20
}
fn d_upstream_body_max() -> usize {
    crate::github::RESPONSE_CAP
}
/// #730: below this a listing of a few pull requests no longer fits.
pub const UPSTREAM_BODY_MIN: usize = 64 << 10;
fn d_session_timeout() -> Duration {
    Duration::from_secs(3600)
}
fn d_idle_timeout() -> Duration {
    Duration::from_secs(300)
}
fn d_adv_timeout() -> Duration {
    Duration::from_secs(60)
}
fn d_max_sessions() -> usize {
    32
}
fn d_max_passthrough() -> usize {
    256
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            cmd_max_bytes: d_cmd_max(),
            adv_max_bytes: d_adv_max(),
            api_body_max_bytes: d_api_body_max(),
            upstream_body_max_bytes: d_upstream_body_max(),
            session_timeout: d_session_timeout(),
            idle_timeout: d_idle_timeout(),
            adv_timeout: d_adv_timeout(),
            max_sessions: d_max_sessions(),
            max_passthrough_conns: d_max_passthrough(),
        }
    }
}

/// How API permissions are written: either `[pr:create, …]`, which is allow-only, or `{allow: […], deny: […]}`.
/// Written on a repo it becomes a delta on the project defaults, and **a deny wins at whatever layer it is
/// written** - the same direction as GitHub rulesets, which restrict even where write permission is granted.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum PermissionSpec {
    List(Vec<String>),
    Rules {
        #[serde(default)]
        allow: Vec<String>,
        #[serde(default)]
        deny: Vec<String>,
    },
}

impl PermissionSpec {
    pub fn allow(&self) -> &[String] {
        match self {
            PermissionSpec::List(v) => v,
            PermissionSpec::Rules { allow, .. } => allow,
        }
    }
    pub fn deny(&self) -> &[String] {
        match self {
            PermissionSpec::List(_) => &[],
            PermissionSpec::Rules { deny, .. } => deny,
        }
    }
}

impl Default for PermissionSpec {
    fn default() -> Self {
        PermissionSpec::List(Vec::new())
    }
}

/// #412: `relay.project.permissions`. The two forms a repo's permissions take, and beside
/// `allow` / `deny` a map per service: service › logical name › target.
///
/// ```yaml
/// permissions:
///   allow: [pr:read]            # the project's defaults, for repos[] (as before)
///   github:
///     app:                      # logical name: lower-case, unique within the service
///       repo: example-org/app
///       mode: read-write
///       bases: [main]
///       allow: [pr:create, issue:read]   # the whole set: the defaults above are not added
///       deny: [pr:merge]
/// ```
///
/// What a target may hold is the service's to say; `resolve` checks it. `allow` and `deny` are
/// therefore not service names.
///
/// 0.3.1 read only `allow` / `deny` and ignored every other key. So a key here is kept as
/// written, whatever it holds; which keys are services is known only with `relay.sidecars`, and
/// one that is not is ignored with a warning ([`ignored_permission_keys`]), as 0.3.1 ignored it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProjectPermissions {
    pub spec: PermissionSpec,
    /// Each key beside `allow` / `deny`, with what it holds as written (the first, when written
    /// twice). For a service, logical name › target, checked by `Loaded::resolve`; a Mapping
    /// keeps the order written: the first GitHub target is a Projects call's anchor when
    /// `repos[]` is empty
    pub services: BTreeMap<String, serde_yaml_ng::Value>,
    /// Keys of `services` written more than once: refused for a service, ignored otherwise
    pub duplicates: BTreeSet<String>,
    /// Keys that are not strings (`3: x`), as written: never a service, so only ignored
    pub unnamed: Vec<String>,
}

impl<'de> Deserialize<'de> for ProjectPermissions {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ProjectPermissions;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a list [pr:create, …], or a map {allow, deny, <service>: …}")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> Result<Self::Value, A::Error> {
                let list =
                    Vec::<String>::deserialize(serde::de::value::SeqAccessDeserializer::new(seq))?;
                Ok(ProjectPermissions {
                    spec: PermissionSpec::List(list),
                    ..Default::default()
                })
            }
            // A visitor, not a Value: Value refuses a key written twice anywhere, and 0.3.1
            // let a stray key beside allow / deny be written twice
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                let mut allow: Option<Vec<String>> = None;
                let mut deny: Option<Vec<String>> = None;
                let mut p = ProjectPermissions::default();
                while let Some(k) = map.next_key::<serde_yaml_ng::Value>()? {
                    let serde_yaml_ng::Value::String(k) = k else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                        let written = serde_yaml_ng::to_string(&k).unwrap_or_default();
                        p.unnamed.push(written.trim().to_string());
                        continue;
                    };
                    let slot = match k.as_str() {
                        "allow" => &mut allow,
                        "deny" => &mut deny,
                        _ => {
                            let v = map.next_value::<serde_yaml_ng::Value>()?;
                            match p.services.entry(k) {
                                std::collections::btree_map::Entry::Occupied(e) => {
                                    p.duplicates.insert(e.key().clone());
                                }
                                std::collections::btree_map::Entry::Vacant(e) => {
                                    e.insert(v);
                                }
                            }
                            continue;
                        }
                    };
                    if slot.is_some() {
                        return Err(A::Error::custom(format!(
                            "permissions: duplicate entry with key {k:?}"
                        )));
                    }
                    let v = map.next_value::<serde_yaml_ng::Value>()?;
                    *slot = Some(
                        serde_yaml_ng::from_value(v)
                            .map_err(|e| A::Error::custom(format!("permissions.{k}: {e}")))?,
                    );
                }
                p.spec = PermissionSpec::Rules {
                    allow: allow.unwrap_or_default(),
                    deny: deny.unwrap_or_default(),
                };
                Ok(p)
            }
        }
        d.deserialize_any(V)
    }
}

/// #412: a service's targets as written, `relay.project.permissions.<service>`: logical name ›
/// target, in the order written.
fn service_targets(
    p: &ProjectPermissions,
    service: &str,
) -> Result<Vec<(String, serde_yaml_ng::Value)>, ConfigError> {
    let Some(v) = p.services.get(service) else {
        return Ok(Vec::new());
    };
    let not_targets = |why: String| {
        ConfigError::Invalid(format!(
            "relay.project.permissions.{service}: {why}; a service holds its targets by logical name"
        ))
    };
    if p.duplicates.contains(service) {
        return Err(not_targets("written more than once (duplicate)".into()));
    }
    // `github:` with its targets commented out: none, as 0.3.1 read it
    if v.is_null() {
        return Ok(Vec::new());
    }
    let m: serde_yaml_ng::Mapping =
        serde_yaml_ng::from_value(v.clone()).map_err(|e| not_targets(e.to_string()))?;
    let mut out = Vec::new();
    for (name, t) in m {
        let serde_yaml_ng::Value::String(name) = name else {
            return Err(not_targets(format!("{name:?} is not a name")));
        };
        out.push((name, t));
    }
    Ok(out)
}

/// #412: whether `key` under `relay.project.permissions` is a service: `github`, or a command
/// sidecar under `relay.sidecars`.
fn is_service(relay: &RelayConfig, key: &str) -> bool {
    key == GITHUB_SERVICE || (relay.sidecars.contains_key(key) && SidecarConfig::is_command(key))
}

/// #412: the keys beside `allow` / `deny` that are not a service. 0.3.1 ignored every such key,
/// and a config that started on it still starts: they are ignored, and `resolve` warns.
pub fn ignored_permission_keys(relay: &RelayConfig) -> Vec<String> {
    let p = &relay.project.permissions;
    p.services
        .keys()
        .filter(|k| !is_service(relay, k))
        .cloned()
        .chain(p.unnamed.iter().cloned())
        .collect()
}

/// #412: a GitHub target, `relay.project.permissions.github.<name>`. A `repos[]` entry's keys,
/// with `repo` for `name` and `allow` / `deny` for `permissions`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubTarget {
    /// `Org/Repo`, or `host/Org/Repo` for another upstream
    pub repo: String,
    pub mode: String,
    #[serde(default)]
    pub bases: Vec<String>,
    pub push: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    pub delete: Option<bool>,
    pub force_push: Option<bool>,
    pub delete_merged_branch: Option<bool>,
    pub merge_any_head: Option<bool>,
    pub signed_tags: Option<bool>,
    pub signing: Option<SigningMode>,
    /// The whole set: the project's and the upstream layer's allow are not added
    #[serde(default)]
    pub allow: Vec<String>,
    /// Taken away, as is every deny above
    #[serde(default)]
    pub deny: Vec<String>,
}

impl GithubTarget {
    /// The `repos[]` entry it reads as, so both spellings go through one resolution.
    fn as_repo(&self) -> RepoConfig {
        RepoConfig {
            name: self.repo.clone(),
            mode: self.mode.clone(),
            bases: self.bases.clone(),
            push: self.push.clone(),
            tags: self.tags.clone(),
            delete: self.delete,
            force_push: self.force_push,
            delete_merged_branch: self.delete_merged_branch,
            merge_any_head: self.merge_any_head,
            signed_tags: self.signed_tags,
            signing: self.signing,
            permissions: Some(PermissionSpec::Rules {
                allow: self.allow.clone(),
                deny: self.deny.clone(),
            }),
        }
    }
}

/// #412: a command sidecar's target, `relay.project.permissions.<sidecar>.<name>`: a Redmine
/// project, a Confluence space. `allow` / `deny` hold the sidecar's permission names; the other
/// keys (`project`, `space`, `include`, `exclude`, …) are the sidecar's, kept as written.
#[derive(Debug, Clone, Deserialize)]
pub struct SidecarTarget {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(flatten)]
    pub scope: BTreeMap<String, serde_yaml_ng::Value>,
}

/// The service a GitHub target is written under.
pub const GITHUB_SERVICE: &str = "github";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub name: String,
    pub mode: String,
    #[serde(default)]
    pub bases: Vec<String>,
    /// Branch globs that direct pushes are allowed to. Defaults to the project's `push`, itself `sekimore/*`
    pub push: Option<Vec<String>>,
    /// Tag globs that pushes are allowed to, matched against the name with `refs/tags/` stripped. Defaults to the project's `tags`; `[]` denies everything
    pub tags: Option<Vec<String>>,
    /// Whether deleting branches and tags is allowed. Defaults to the project's `delete`
    pub delete: Option<bool>,
    /// #289: whether a push may move a branch to a commit that does not descend from its tip. Defaults to the project's `force_push`
    pub force_push: Option<bool>,
    /// 0.2.9: delete the head branch after a merge through `pr merge`. Defaults to the project's
    /// `delete_merged_branch`. Unrelated to `delete` above, which is about git-level ref deletion
    pub delete_merged_branch: Option<bool>,
    /// #553: whether `pr merge` may merge a pull request whose head is outside `push` or in a
    /// fork. Defaults to the project's `merge_any_head`
    pub merge_any_head: Option<bool>,
    /// 0.2.27: whether a pushed tag must be an annotated tag object with a signature block. Defaults to the project's `signed_tags`
    pub signed_tags: Option<bool>,
    /// 0.2.29 (#59): required | optional | off. Defaults to the project's `signing`
    pub signing: Option<SigningMode>,
    /// Delta on the project defaults: allow adds, deny removes. A plain list means additional allows
    pub permissions: Option<PermissionSpec>,
}

/// 0.2.1: `project.upstreams.<domain>` - defaults and deltas shared by every repo on that upstream.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamPolicyConfig {
    /// Delta on the project defaults: allow adds, deny removes. A plain list means additional allows. Applied before the repo's own delta
    pub permissions: Option<PermissionSpec>,
    /// Defaults for repos on this upstream, falling back to the project defaults
    pub push: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    pub delete: Option<bool>,
    pub force_push: Option<bool>,
    pub delete_merged_branch: Option<bool>,
    pub merge_any_head: Option<bool>,
    pub signed_tags: Option<bool>,
    pub signing: Option<SigningMode>,
    /// Repos on this upstream, written as `Org/Repo`. A host prefix is unnecessary, and if given it must match this upstream
    #[serde(default)]
    pub repos: Vec<RepoConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    pub name: String,
    #[serde(default)]
    pub repos: Vec<RepoConfig>,
    /// 0.2.1: a per-upstream (git-relay domain) layer that sits between the project defaults and the repos.
    /// `permissions` adds and denies, `push` / `tags` / `delete` are the defaults for repos on that upstream,
    /// and `repos` are the repos on it
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamPolicyConfig>,
    /// The project's default permissions, written as `[…]` or `{allow, deny}`; #412: and the
    /// targets per service beside them
    #[serde(default)]
    pub permissions: ProjectPermissions,
    /// Default branch globs that direct pushes are allowed to; `sekimore/*` when unset
    pub push: Option<Vec<String>>,
    /// Default tag globs that pushes are allowed to; denied when unset
    #[serde(default)]
    pub tags: Vec<String>,
    /// Default for deleting branches and tags; false when unset
    #[serde(default)]
    pub delete: bool,
    /// #289: default for moving a branch to a commit that does not descend from its current tip;
    /// false when unset. Overridable per upstream and per repo
    #[serde(default)]
    pub force_push: bool,
    /// 0.2.9: after `pr merge` succeeds, delete the branch that was merged. False when unset.
    ///
    /// A forge can be configured to do this itself, and many are; this is for the ones that are
    /// not, and it keeps the agent's own `sekimore/*` branches from accumulating. It is not the
    /// same authority as `delete`: this removes only the branch the agent just merged, whereas
    /// `delete` allows deleting any ref the push policy admits
    #[serde(default)]
    pub delete_merged_branch: bool,
    /// #553: whether `pr merge` may merge a pull request the agent could not have opened itself —
    /// a head outside `push`, or in a fork (a teammate's branch, a dependency bot's). False when
    /// unset: the agent merges its own work. `bases` limits the merge either way
    #[serde(default)]
    pub merge_any_head: bool,
    /// 0.2.27 (#89): a pushed tag has to be an annotated tag object carrying a signature block —
    /// `git tag -s`, in whichever format. A lightweight tag or one made with `tag.gpgsign=false`
    /// is refused. **True when unset**: a tag names a release, and the relay had let an unsigned
    /// one through under a name every other tag signs. The signature is checked for presence,
    /// not validity; verifying it needs a trusted-signer list this file does not hold yet
    #[serde(default = "d_signed_tags")]
    pub signed_tags: bool,
    /// 0.2.29 (#59): whether a push to a branch may carry an unsigned commit —
    /// `required` | `optional` | `off`. **`optional` when unset**, unlike `signed_tags`: a tag
    /// names a release and there are few of them, while turning this on refuses pushes an
    /// existing project makes every day, and nothing about an existing project said it wanted
    /// that. Presence of a signature is what is checked, not validity
    #[serde(default)]
    pub signing: SigningMode,
    /// 0.3.0 (#158): how the relay names the branch it creates for `refs/for/<base>`, and what it
    /// does when that name is already upstream.
    ///
    /// The name used to be `sekimore/<base>-<sha7>` with no way to change it, which a project
    /// whose branches follow its own convention cannot use, and which puts the string `sekimore`
    /// in a history that has no other reason to carry it.
    #[serde(default)]
    pub branch: BranchConfig,
    /// 0.2.7: the Projects v2 boards this project may touch.
    ///
    /// A board is named the way it appears in its URL — `github.com/orgs/<org>/projects/<number>`
    /// or `github.com/users/<user>/projects/<number>` — because the node id the API wants
    /// (`PVT_…`) is opaque and appears nowhere a person can copy it from. The relay resolves each
    /// entry to its node id at startup and accepts only those ids afterwards.
    ///
    /// Empty means no board at all: a project id is otherwise unbounded, so `project:add_item`
    /// would reach any board the upstream token can see, whether or not it belongs to this project.
    #[serde(default)]
    pub boards: Vec<BoardRef>,
}

/// What the relay does when the branch it is about to create is already upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnExists {
    /// Refuse the push and say which branch is in the way
    #[default]
    Reject,
    /// Update it, the way a push to an existing branch would
    Update,
}

impl OnExists {
    pub fn as_str(&self) -> &'static str {
        match self {
            OnExists::Reject => "reject",
            OnExists::Update => "update",
        }
    }
}

/// 0.3.0 (#158): how `refs/for/<base>` names the branch it creates.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchConfig {
    /// `{branch}`, `{base}` and `{sha}` are substituted; anything else is an error at load time.
    ///
    /// The default reproduces what the relay did before this was configurable. `{branch}` and
    /// `{base}` are the same string on this path — `refs/for/<base>` carries no branch name of
    /// its own — and both are accepted so a template reads the way its author meant it.
    #[serde(default = "d_branch_template")]
    pub template: String,
    /// What to do when the rendered name is already upstream. A template without `{sha}` can
    /// collide with work that is not this push, so refusing is the default.
    #[serde(default)]
    pub on_exists: OnExists,
}

fn d_branch_template() -> String {
    "sekimore/{branch}-{sha}".to_string()
}

impl Default for BranchConfig {
    fn default() -> Self {
        BranchConfig {
            template: d_branch_template(),
            on_exists: OnExists::default(),
        }
    }
}

/// The placeholders a branch template may use.
pub const BRANCH_PLACEHOLDERS: &[&str] = &["branch", "base", "sha"];

impl BranchConfig {
    /// Rejects a template whose placeholders are not ones this relay substitutes.
    ///
    /// An unknown placeholder is a typo that would otherwise reach a branch name literally —
    /// `{brnach}` would push a branch called `{brnach}-abc1234` — and a lone `{` or `}` means the
    /// author meant something the renderer will not do. Both are found at load time, where the
    /// person who wrote the file is still looking, rather than at the first push.
    pub fn validate(&self) -> Result<(), String> {
        let mut rest = self.template.as_str();
        let mut saw_any = false;
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            let close = after.find('}').ok_or_else(|| {
                format!(
                    "branch template {:?} has a '{{' with no '}}'",
                    self.template
                )
            })?;
            let name = &after[..close];
            if !BRANCH_PLACEHOLDERS.contains(&name) {
                return Err(format!(
                    "branch template {:?} uses unknown placeholder {{{name}}} (known: {})",
                    self.template,
                    BRANCH_PLACEHOLDERS
                        .iter()
                        .map(|p| format!("{{{p}}}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
            }
            saw_any = true;
            rest = &after[close + 1..];
        }
        if rest.contains('}') {
            return Err(format!(
                "branch template {:?} has a '}}' with no '{{'",
                self.template
            ));
        }
        if !saw_any {
            return Err(format!(
                "branch template {:?} has no placeholder, so every push would name the same branch",
                self.template
            ));
        }
        Ok(())
    }
}

/// One Projects v2 board, written the way its URL reads.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BoardRef {
    /// The organization that owns the board (`github.com/orgs/<org>/projects/<n>`)
    #[serde(default)]
    pub org: Option<String>,
    /// The user that owns it (`github.com/users/<user>/projects/<n>`). Exactly one of org / user
    #[serde(default)]
    pub user: Option<String>,
    /// The number in the URL
    pub number: u32,
    /// #291: the git-relay domain the board lives on, when it is not the default upstream
    /// (`ghe.example.com` for a board on that GHE). Resolution and every Projects call go to
    /// this upstream, so `--board` alone names the board wherever `--repo` / `SEKIMORE_REPO`
    /// point
    #[serde(default)]
    pub upstream: Option<String>,
    /// #277: this board's delta on the project's permissions, the way a repo's is written: a
    /// plain list adds, `allow` / `deny` add and take away, and a deny wins at any layer. Only
    /// `project:*` keys are accepted here. Omitted, the board takes the anchor repository's
    /// effective permissions
    #[serde(default)]
    pub permissions: Option<PermissionSpec>,
    /// #350: what the board is for, in the operator's words. A board is named by owner and
    /// number, which tells an agent reading `whoami` nothing about which board holds what
    #[serde(default)]
    pub comment: Option<String>,
}

impl BoardRef {
    /// `orgs/acme/projects/3`, for messages and for keying the resolved ids.
    pub fn label(&self) -> String {
        match (&self.org, &self.user) {
            (Some(o), None) => format!("orgs/{o}/projects/{}", self.number),
            (None, Some(u)) => format!("users/{u}/projects/{}", self.number),
            _ => format!("projects/{}", self.number),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match (&self.org, &self.user) {
            (Some(_), Some(_)) => Err(format!(
                "project board {}: give either org or user, not both",
                self.number
            )),
            (None, None) => Err(format!(
                "project board {}: needs an org or a user (from its URL)",
                self.number
            )),
            _ if self.number == 0 => Err("project board: number must not be 0".to_string()),
            // whoami gives each board one line, and an agent reads it line by line
            _ if self
                .comment
                .as_deref()
                .is_some_and(|c| c.contains(['\n', '\r'])) =>
            {
                Err(format!(
                    "project board {}: comment must be one line",
                    self.label()
                ))
            }
            _ => Ok(()),
        }
    }
}

/// The `relay:` section. It is owned by the relay, so an unknown key is an error.
/// How the secret store is unlocked when the relay starts.
///
/// `prompt` is the default and the one to use. The passphrase then exists in a person's head and
/// in the gateway's memory, and nowhere else — which is the whole of what the store is for.
///
/// `file` and `env` exist for **developing this project**, where the gateway is recreated many
/// times an hour and typing a passphrase each time stops being a safeguard and starts being
/// something to work around. They put the passphrase at rest, which is the thing `prompt` avoids:
/// whoever can read that file or that environment can open the store. **Not a deployment setting.**
///
/// `env` must not be set through `.devcontainer/.env`: that file is the dev service's `env_file`,
/// so the agent can both read it and write it. The gateway has its own `env_file`
/// (`SEKIMORE_SECRET_ENV`) that points outside the worktree, which is the place for it. Even then
/// an environment variable shows up in `docker inspect`, which `file` does not.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase", tag = "unlock")]
pub enum StoreUnlock {
    /// A person runs `sgw unlock`. Nothing at rest opens the store
    #[default]
    Prompt,
    /// Read the passphrase from a file outside the worktree, 0600. For development only
    File { path: PathBuf },
    /// Read the passphrase from an environment variable. For development only
    Env { var: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
pub struct StoreConfig {
    #[serde(flatten, default)]
    pub unlock: StoreUnlock,
}

/// 0.2.29 (#59): where the signing key the dev container commits with comes from.
///
/// The key is the operator's property, registered with the forge once and kept for as long as the
/// person is. It never enters the dev container: the relay speaks to the host ssh-agent that holds
/// it and offers dev a **filtered** agent socket instead (`git/agent_proxy.rs`), which answers for
/// this one fingerprint and signs nothing that is not an SSHSIG blob in `namespace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SigningKeySource {
    /// The host ssh-agent mounted into the gateway (`SSH_AUTH_SOCK`). The only source in 0.2.29
    Agent,
    /// The secret store, for platforms where agent forwarding is unreliable. Declared so that
    /// adding it later is not a parse break; writing it today is a configuration error rather
    /// than an unknown-variant message that says nothing about when it will work
    Store,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningKeyConfig {
    #[serde(default = "d_signing_source")]
    pub source: SigningKeySource,
    /// `SHA256:…` as `ssh-keygen -lf` prints it. Matched against base64(sha256(key blob)) with the
    /// blob kept opaque, so `sk-*` and certificate-bearing keys work without a special case.
    /// #859: or `{name}`, a per-person value from the secret store (`sgw var set name`), checked
    /// as a fingerprint each time it is read
    pub fingerprint: String,
    /// The SSHSIG namespace the filter admits. git signs commits and tags under `git`; `file` and
    /// `email` are the other namespaces `ssh-keygen -Y sign` can be asked for, and neither belongs
    /// on this socket
    #[serde(default = "d_signing_namespace")]
    pub namespace: String,
    /// How long one round trip to the host agent may take. A hardware key waiting for a touch is
    /// the reason this is seconds rather than milliseconds
    #[serde(default = "d_signing_timeout", with = "humantime_serde")]
    pub timeout: Duration,
    /// Where the filtered socket is created. It has to be on a volume both the gateway and dev
    /// mount, because `SSH_AUTH_SOCK` is a path
    #[serde(default = "d_signing_socket")]
    pub socket: PathBuf,
    /// The uid the socket is given, so the dev container's user can open it. The mode is 0600, so
    /// no other uid on that volume can reach it. #339: unset, the socket follows the dev user's
    /// actual uid, which `sgw-agent setup` reports on every start — 1000 (`vscode` in the
    /// devcontainer images) until it does, and whatever Dev Containers' `updateRemoteUserUID`
    /// made it on a Linux host. Set, it is fixed.
    #[serde(default)]
    pub socket_uid: Option<u32>,
}

impl SigningKeyConfig {
    /// The uid the socket starts with.
    pub fn socket_uid(&self) -> u32 {
        self.socket_uid.unwrap_or_else(d_signing_socket_uid)
    }

    /// #339: whether the socket follows the uid the dev container reports.
    pub fn follows_dev_uid(&self) -> bool {
        self.socket_uid.is_none()
    }
}

fn d_signing_source() -> SigningKeySource {
    SigningKeySource::Agent
}
fn d_signing_namespace() -> String {
    "git".to_string()
}
fn d_signing_timeout() -> Duration {
    Duration::from_secs(15)
}
fn d_signing_socket() -> PathBuf {
    PathBuf::from("/run/sekimore/signing-agent.sock")
}
fn d_signing_socket_uid() -> u32 {
    1000
}

/// #329: a forge relay reached over a Unix socket. #366: or, under any other name, a command
/// sidecar — a relay with resources and commands of its own, which a third party can write.
// No deny_unknown_fields: a plugin's own settings are taken (`extra`), and any other unknown key
// is refused in `validate`, where it is known whether the sidecar is a plugin.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct SidecarConfig {
    /// Where the sidecar listens, on a volume the gateway and the sidecar share and the dev
    /// container does not. #743: with `plugin:`, [`plugin_socket`] when not written
    #[serde(default)]
    pub socket: PathBuf,
    /// The resources it may serve (`pr`, `issue`, …). A sidecar that claims one not listed here is
    /// not connected: the claim is checked against this, not trusted. #743: with `plugin:`,
    /// `[<name>]` when not written
    #[serde(default)]
    pub resources: Vec<String>,
    /// The upstreams (git-relay domains) whose API it serves. Empty: every upstream. A forge
    /// relay's only
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// #366: what a command sidecar is sent with each call, by name: each a reference to a value
    /// in the secret store (`"{notes/api_key}"`). A forge relay gets the upstream token instead
    #[serde(default)]
    pub credentials: BTreeMap<String, String>,
    /// #894: a command sidecar only some people on the project use. A credential it alone refers
    /// to may have no value: `sgw login` lets the person skip it, `sgw check` warns instead of
    /// failing, and a call to the sidecar is refused as not set up. Off by default
    #[serde(default)]
    pub optional: bool,
    /// #595: a command sidecar built into the gateway's image (`echo`; later `redmine`,
    /// `confluence`, `jira`), run as `sekimore-relay sidecar <kind> --name <name>`. Only a
    /// built-in's commands may act on a target
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin: Option<String>,
    /// #743: the plugin this instance runs (`jira`), the spelling of `builtin` that gives each
    /// instance resources of its own (`[<name>]`) and a socket on its own volume by default, so
    /// several instances of one kind can run side by side. Not with `builtin`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    /// #595: the host a built-in reaches (an `https-relay` domain), sent with each call
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// #666: the context path the service is served under on `host` (`/confluence`); every
    /// call goes under it. Absent: the host's root
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// #596 / #651: which deployment of the service a built-in reaches (`cloud`, `datacenter`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
    /// #676: the time zone a built-in reads a date in when a command names none (`--tz`): an
    /// IANA name (`Asia/Tokyo`) or a fixed offset (`+09:00`). Absent: UTC
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// #685: the largest attachment a built-in returns, in bytes (1 to
    /// [`crate::forge::builtin::attachment::MAX_MAX`]). Absent: 20 MiB
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_max: Option<u64>,
    /// #718: how fast a built-in calls its service: `{per_second, burst}`. Absent: about 10 a
    /// second, 20 at once
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<crate::forge::builtin::pace::Rate>,
    /// #715: a built-in's secrets masked in what it returns: `secrets`, `off`, or a map with the
    /// mode and own rules. Over `relay.redact`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redact: Option<crate::redact::Settings>,
    /// #715: `relay.redact`, set on each sidecar when the configuration is resolved, so a sidecar
    /// built from this alone has the project-wide rules too. Never read from the file
    #[serde(skip)]
    pub inherited_redact: Option<crate::redact::Settings>,
    /// #743: a plugin's settings this gateway does not know (a newer plugin's). Held to the
    /// plugin's `config_schema` when it connects, and sent with each call beside the known ones.
    /// Refused on anything but `plugin:`
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_yaml_ng::Value>,
    /// #743: the `https-relay` domains, set when the configuration is resolved: a setting the
    /// plugin's schema marks as a host has to be one. Never read from the file
    #[serde(skip)]
    pub https_domains: Vec<String>,
}

/// The forge relays that exist. A sidecar named one of these is that forge relay; any other name
/// is a command sidecar (#366).
pub const FORGE_RELAYS: &[&str] = &["github"];

/// #743: whether every number in `v` is finite.
fn finite(v: &serde_yaml_ng::Value) -> bool {
    use serde_yaml_ng::Value as Y;
    match v {
        Y::Number(n) => n.as_f64().is_none_or(f64::is_finite),
        Y::Sequence(xs) => xs.iter().all(finite),
        Y::Mapping(m) => m.values().all(finite),
        Y::Tagged(t) => finite(&t.value),
        _ => true,
    }
}

/// #743: where a plugin instance listens when `relay.sidecars.<name>.socket` is not written: on
/// the volume of its own sgw mounts for it and the gateway (`sgw plugin install`).
pub fn plugin_socket(name: &str) -> PathBuf {
    plugin_socket_in(Path::new(PLUGIN_SOCKET_ROOT), name)
}

/// #743: where every plugin's socket volume is mounted in the gateway, one directory per instance.
pub const PLUGIN_SOCKET_ROOT: &str = "/run/sekimore-plugins";

fn plugin_socket_in(root: &Path, name: &str) -> PathBuf {
    root.join(name).join("plugin.sock")
}

/// #743: the root a plugin's socket is held under: [`PLUGIN_SOCKET_ROOT`], or in a test build
/// `relay.plugin_socket_root` (a directory the test can make).
fn plugin_socket_root(relay: &RelayConfig) -> PathBuf {
    #[cfg(feature = "test-hooks")]
    if let Some(r) = &relay.plugin_socket_root {
        return r.clone();
    }
    let _ = relay;
    PathBuf::from(PLUGIN_SOCKET_ROOT)
}

/// #743: a plugin instance's socket and resources, where `config.yml` leaves them out: the
/// socket on its own volume, and the instance's name as its one resource (`jira-legacy:read`), so
/// two instances of one kind never claim one resource. Done when the file is read, so every
/// reader of the configuration sees them.
fn fill_plugin_defaults(relay: &mut RelayConfig) {
    let root = plugin_socket_root(relay);
    for (name, s) in relay.sidecars.iter_mut() {
        // a forge relay is not a plugin, and is told so where it is checked
        if s.plugin.is_none() || !SidecarConfig::is_command(name) {
            continue;
        }
        if s.socket.as_os_str().is_empty() {
            s.socket = plugin_socket_in(&root, name);
        }
        if s.resources.is_empty() {
            s.resources = vec![name.clone()];
        }
    }
}

/// #330: `sgw-agent`'s own first words. A command sidecar's name sits beside them, so it may not
/// be one of them. A test holds this to the CLI.
pub const AGENT_COMMANDS: &[&str] = &[
    "setup", "guide", "whoami", "github", "pr", "issue", "ci", "project", "release", "repo",
    "security", "search", "help",
];

/// #652: first words the CLI took after a command sidecar could be named. A configuration with a
/// sidecar by one of these names loads as it did and the sidecar keeps the word; the CLI's own
/// command is then reached as `github <word>`.
pub const AGENT_COMMANDS_SINCE_SIDECARS: &[&str] = &["milestone"];

/// #366: a sidecar's name, a resource it declares, a word of a command or an argument: lower-case
/// letters, digits, `_` and `-`, starting with a letter. Each ends up as a CLI word and in a
/// permission key, so nothing that needs quoting.
pub fn valid_word(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

impl SidecarConfig {
    /// #743: the kind it runs, `plugin` or its older spelling `builtin`; `None` for a sidecar of
    /// one's own.
    pub fn kind_name(&self) -> Option<&str> {
        self.plugin.as_deref().or(self.builtin.as_deref())
    }

    /// Whether this is a command sidecar rather than a forge relay.
    pub fn is_command(name: &str) -> bool {
        !FORGE_RELAYS.contains(&name)
    }

    pub fn validate(&self, name: &str, domains: &[String]) -> Result<(), ConfigError> {
        let bad = |m: String| ConfigError::Invalid(format!("relay.sidecars.{name}: {m}"));
        if !Self::is_command(name) && (self.builtin.is_some() || self.plugin.is_some()) {
            return Err(bad(
                "builtin, plugin, host, path, deployment, timezone, attachment_max, rate and redact are for a built-in command sidecar; a forge relay is built in already"
                    .to_string(),
            ));
        }
        // #743: a key the gateway does not know is a plugin's own setting, or a mistake
        if let Some(k) = self.extra.keys().next() {
            if self.plugin.is_none() || !Self::is_command(name) {
                return Err(bad(format!(
                    "unknown field `{}`{}",
                    k.escape_debug(),
                    if self.builtin.is_some() {
                        "; a setting the gateway does not know is taken with plugin: <kind> (builtin's newer spelling) only"
                    } else {
                        ", expected one of socket, resources, upstreams, credentials, optional, builtin, plugin, host, path, deployment, timezone, attachment_max, rate, redact"
                    }
                )));
            }
        }
        if self.socket.as_os_str().is_empty() {
            return Err(bad(
                "socket is missing: where the sidecar listens, on a volume the gateway and the sidecar share"
                    .to_string(),
            ));
        }
        if !self.socket.is_absolute() {
            return Err(bad(format!(
                "socket {} must be an absolute path on a volume the gateway and the sidecar share",
                self.socket.display()
            )));
        }
        if Self::is_command(name) {
            return self.validate_command(name);
        }
        if self.resources.is_empty() {
            return Err(bad(
                "resources is empty; list what the sidecar serves (pr, issue, release, ci, project, search, repo, security)"
                    .to_string(),
            ));
        }
        for r in &self.resources {
            crate::policy::parse_resource(r).map_err(bad)?;
        }
        for u in &self.upstreams {
            if !domains.iter().any(|d| d.eq_ignore_ascii_case(u)) {
                return Err(bad(format!(
                    "upstream {u} is not a git-relay domain; the domains are {}",
                    domains.join(", ")
                )));
            }
        }
        if !self.credentials.is_empty() {
            return Err(bad(
                "credentials are for a command sidecar; a forge relay is given the upstream token"
                    .to_string(),
            ));
        }
        if self.optional {
            return Err(bad(
                "optional is for a command sidecar; a forge relay is given the upstream token, which sgw login always asks for"
                    .to_string(),
            ));
        }
        if self.builtin.is_some()
            || self.plugin.is_some()
            || self.host.is_some()
            || self.path.is_some()
            || self.deployment.is_some()
            || self.timezone.is_some()
            || self.attachment_max.is_some()
            || self.rate.is_some()
            || self.redact.is_some()
        {
            return Err(bad(
                "builtin, plugin, host, path, deployment, timezone, attachment_max, rate and redact are for a built-in command sidecar; a forge relay is built in already"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// #366: a command sidecar names resources of its own, never one the gateway already serves,
    /// and its credentials are references to the secret store, never values.
    fn validate_command(&self, name: &str) -> Result<(), ConfigError> {
        let bad = |m: String| ConfigError::Invalid(format!("relay.sidecars.{name}: {m}"));
        if !valid_word(name) {
            return Err(bad(format!(
                "{name:?} is not a usable name: lower-case letters, digits, _ and -, starting with a letter. (The forge relays are {}.)",
                FORGE_RELAYS.join(", ")
            )));
        }
        // #330: the name is the agent's first word (`sgw-agent notes …`), so not one it already has
        if AGENT_COMMANDS.contains(&name) {
            return Err(bad(format!(
                "{name:?} is an sgw-agent command already; give the sidecar another name"
            )));
        }
        if self.resources.is_empty() {
            return Err(bad(
                "resources is empty; list the resources its permissions are written with (notes, for notes:read)"
                    .to_string(),
            ));
        }
        for r in &self.resources {
            if crate::policy::parse_resource(r).is_ok() {
                return Err(bad(format!(
                    "resource {r:?} is the gateway's own; a command sidecar names resources of its own"
                )));
            }
            if !valid_word(r) {
                return Err(bad(format!(
                    "resource {r:?}: lower-case letters, digits, _ and -, starting with a letter"
                )));
            }
        }
        if !self.upstreams.is_empty() {
            return Err(bad(
                "upstreams is for a forge relay; a command sidecar reaches its service through the gateway's 443 passthrough (domain_handlers)"
                    .to_string(),
            ));
        }
        if self.builtin.is_some() && self.plugin.is_some() {
            return Err(bad(
                "builtin and plugin name the same thing; keep plugin (builtin is its older spelling)"
                    .to_string(),
            ));
        }
        if self.kind_name().is_none()
            && (self.host.is_some()
                || self.path.is_some()
                || self.deployment.is_some()
                || self.timezone.is_some()
                || self.attachment_max.is_some()
                || self.rate.is_some()
                || self.redact.is_some())
        {
            return Err(bad(
                "host, path, deployment, timezone, attachment_max, rate and redact are for a built-in sidecar (plugin: <kind>); a sidecar of your own reaches its service through domain_handlers"
                    .to_string(),
            ));
        }
        for (k, v) in &self.credentials {
            if !valid_word(k) {
                return Err(bad(format!(
                    "credential name {k:?}: lower-case letters, digits, _ and -, starting with a letter"
                )));
            }
            if crate::proxy_credential::reference(Some(v)).is_none() {
                return Err(bad(format!(
                    "credentials.{k} must be a reference to the secret store, written \"{{name}}\" (set the value with sgw var set name); a value written here would be readable from dev"
                )));
            }
        }
        Ok(())
    }

    /// #743: the settings the plugin's `config_schema` is held to: the instance's keys but the
    /// gateway's own (`plugin`, `builtin`, `socket`, `resources`, `redact`), with `credentials`
    /// as written (references, never values).
    pub fn plugin_settings(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut out = self.service_settings().known();
        if !self.credentials.is_empty() {
            out.insert(
                "credentials".into(),
                serde_json::to_value(&self.credentials).unwrap_or_default(),
            );
        }
        // the path as written: the schema is the plugin's, not the gateway's normalised form
        if let Some(p) = &self.path {
            out.insert("path".into(), serde_json::Value::from(p.clone()));
        }
        out.extend(self.extra_settings());
        out
    }

    /// #743: [`SidecarConfig::extra`] as JSON. Checked to convert when the configuration is
    /// loaded; a value that does not is left out here.
    pub fn extra_settings(&self) -> serde_json::Map<String, serde_json::Value> {
        self.extra
            .iter()
            .filter_map(|(k, v)| Some((k.clone(), serde_json::to_value(v).ok()?)))
            .collect()
    }

    /// The secret-store keys its credentials refer to.
    pub fn credential_refs(&self) -> Vec<String> {
        self.credentials
            .values()
            .filter_map(|v| crate::proxy_credential::reference(Some(v)))
            .collect()
    }

    /// Whether this sidecar serves the API of `domain`.
    pub fn serves(&self, domain: &str) -> bool {
        self.upstreams.is_empty()
            || self
                .upstreams
                .iter()
                .any(|u| u.eq_ignore_ascii_case(domain))
    }
}

impl SidecarConfig {
    /// #595: the built-in kind it names, held to what the kind needs: its resources, a host
    /// among the `https-relay` domains when it reaches a service, a deployment it knows, and
    /// exactly the credentials it takes. `None` for a sidecar of one's own.
    pub fn builtin_kind(
        &self,
        name: &str,
        https_domains: &[String],
    ) -> Result<Option<&'static dyn crate::forge::builtin::Builtin>, ConfigError> {
        let Some(kind) = self.kind_name() else {
            return Ok(None);
        };
        let key = if self.plugin.is_some() {
            "plugin"
        } else {
            "builtin"
        };
        let bad = |m: String| ConfigError::Invalid(format!("relay.sidecars.{name}: {m}"));
        let b = crate::forge::builtin::kind(kind).ok_or_else(|| {
            bad(if kind == crate::forge::builtin::EXAMPLE {
                format!("{key} {kind} is the example for the tests, and a release build does not have it")
            } else {
                format!(
                    "{key} {kind:?} is not a built-in sidecar of this gateway; the built-in ones are {}",
                    crate::forge::builtin::kinds_named()
                )
            })
        })?;
        // #743: a plugin instance serves the resource named after it (the kind's one, renamed),
        // so two instances of one kind never claim one; `builtin` keeps the kind's, as before
        if self.plugin.is_some() && b.resources().len() != 1 {
            return Err(bad(format!(
                "plugin {kind} serves {} resources, and an instance renames one: write builtin: {kind}",
                b.resources().len()
            )));
        }
        let mut want: Vec<&str> = if self.plugin.is_some() {
            vec![name]
        } else {
            b.resources().to_vec()
        };
        want.sort_unstable();
        let mut have: Vec<&str> = self.resources.iter().map(String::as_str).collect();
        have.sort_unstable();
        if want != have {
            return Err(bad(if self.plugin.is_some() {
                format!(
                    "a plugin instance serves the resource named after it; write resources: [{name}], or leave resources out"
                )
            } else {
                format!(
                    "builtin {kind} serves the resources [{}]; write resources: [{}]",
                    want.join(", "),
                    want.join(", ")
                )
            }));
        }
        match (&self.host, b.needs_host()) {
            (None, true) => {
                return Err(bad(format!(
                    "builtin {kind} needs host: the service's host name, listed under domain_handlers with handler: https-relay"
                )))
            }
            (Some(h), true) if !https_domains.iter().any(|d| d.eq_ignore_ascii_case(h)) => {
                return Err(bad(format!(
                    "host {h} is not an https-relay domain; list it under domain_handlers with handler: https-relay (and under allow_domains), so the sidecar can reach it through the gateway"
                )))
            }
            (Some(_), false) => {
                return Err(bad(format!(
                    "builtin {kind} reaches no service; remove host"
                )))
            }
            _ => {}
        }
        // #743: a plugin's own settings travel as JSON, which has no NaN or infinity (they would
        // arrive as null)
        for (k, v) in &self.extra {
            if !finite(v) {
                return Err(bad(format!(
                    "{}: .nan and .inf are not values a setting can have",
                    k.escape_debug()
                )));
            }
            serde_json::to_value(v).map_err(|e| bad(format!("{}: {e}", k.escape_debug())))?;
        }
        // #718
        if let Some(rate) = &self.rate {
            rate.check().map_err(bad)?;
        }
        // #676: a zone the sidecar could not read would refuse every listing with a date
        if let Some(z) = &self.timezone {
            crate::forge::builtin::since::Zone::parse(z)
                .map_err(|e| bad(format!("timezone {e}")))?;
        }
        // #685: an attachment, as base64 in the reply, has to fit in what the gateway reads
        if let Some(n) = self.attachment_max {
            let max = crate::forge::builtin::attachment::MAX_MAX;
            if !(1..=max).contains(&n) {
                return Err(bad(format!(
                    "attachment_max {n}: 1 to {max} bytes (23 MiB), what a reply can carry"
                )));
            }
        }
        // #666: the context path narrows where on the host the calls go, never which host: the
        // gateway's passthrough is still by host
        if let Some(p) = &self.path {
            if self.host.is_none() {
                return Err(bad(format!(
                    "path is where on host the service is served; builtin {kind} has no host"
                )));
            }
            if crate::forge::builtin::context_path(p)
                .map_err(bad)?
                .is_some()
                && self.deployment.as_deref() == Some("cloud")
            {
                return Err(bad(
                    "a Cloud site is served at its host's root; remove path".to_string(),
                ));
            }
        }
        let deployments = b.deployments();
        match &self.deployment {
            None if !deployments.is_empty() => {
                return Err(bad(format!(
                    "builtin {kind} needs deployment: one of {}",
                    deployments.join(", ")
                )))
            }
            Some(d) if !deployments.contains(&d.as_str()) => {
                return Err(bad(if deployments.is_empty() {
                    format!("builtin {kind} has no deployments; remove deployment")
                } else {
                    format!("deployment {d:?} is not one of {}", deployments.join(", "))
                }))
            }
            _ => {}
        }
        // #902: Basic auth for a proxy in front of the service: both or neither, on a kind that
        // reaches a service and does not need `Authorization` for its own credential
        let basic: Vec<&str> = self
            .credentials
            .keys()
            .map(String::as_str)
            .filter(|k| crate::forge::builtin::BASIC_CREDENTIALS.contains(k))
            .collect();
        if !basic.is_empty() {
            let pair = format!(
                "credentials.{} and {}",
                crate::forge::builtin::BASIC_USERNAME,
                crate::forge::builtin::BASIC_PASSWORD
            );
            if !b.needs_host() {
                return Err(bad(format!(
                    "{pair} are Basic auth in front of a service, and builtin {kind} reaches none; remove them"
                )));
            }
            if let Some(why) = b.basic_refused(self.deployment.as_deref()) {
                return Err(bad(format!("{pair} cannot be set: {why}")));
            }
            if basic.len() != 2 {
                return Err(bad(format!(
                    "{pair} go together (HTTP Basic auth for a proxy in front of the service); credentials lists only {}",
                    basic[0]
                )));
            }
        }
        let mut want: Vec<&str> = b.credentials(self.deployment.as_deref());
        want.sort_unstable();
        let have: Vec<&str> = self
            .credentials
            .keys()
            .map(String::as_str)
            .filter(|k| !basic.contains(k))
            .collect();
        if want != have {
            return Err(bad(format!(
                "builtin {kind}{} takes the credentials [{}]; credentials lists [{}]",
                self.deployment
                    .as_deref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default(),
                want.join(", "),
                have.join(", ")
            )));
        }
        Ok(Some(b))
    }

    /// #595: a built-in's host, path (#666, normalised) and deployment, as each call carries them.
    /// #743: and a plugin's own settings, as written.
    pub fn service_settings(&self) -> crate::forge::builtin::ServiceSettings {
        crate::forge::builtin::ServiceSettings {
            extra: self.extra_settings(),
            host: self.host.clone(),
            // checked when the configuration was loaded
            path: self
                .path
                .as_deref()
                .and_then(|p| crate::forge::builtin::context_path(p).ok().flatten()),
            deployment: self.deployment.clone(),
            timezone: self.timezone.clone(),
            attachment_max: self.attachment_max,
            rate: self.rate,
        }
    }
}

/// Every sidecar on its own, and across them: two command sidecars may not claim one resource,
/// or a permission key would not say which of them it lets act (#366).
fn validate_sidecars(
    relay: &RelayConfig,
    domains: &[String],
    https_domains: &[String],
) -> Result<(), ConfigError> {
    // #715: each section's patterns compile, and the two together (a rule named in both)
    if let Some(r) = &relay.redact {
        r.validate()
            .map_err(|e| ConfigError::Invalid(format!("relay.redact: {e}")))?;
    }
    let mut owner: BTreeMap<&str, &str> = BTreeMap::new();
    // #743: one socket is one sidecar: another listening there would answer as it, and be sent
    // its credentials
    let mut sockets: BTreeMap<PathBuf, &str> = BTreeMap::new();
    let root = plugin_socket_root(relay);
    for (name, s) in &relay.sidecars {
        s.validate(name, domains)?;
        // compared as paths, `.` and `..` taken out (`/a/./b`, `/a/x/../b`)
        let mut at = PathBuf::new();
        for c in s.socket.components() {
            match c {
                std::path::Component::ParentDir => {
                    at.pop();
                }
                std::path::Component::CurDir => {}
                c => at.push(c),
            }
        }
        if let Some(other) = sockets.insert(at, name) {
            return Err(ConfigError::Invalid(format!(
                "relay.sidecars: {other} and {name} have one socket ({}); each sidecar listens on its own",
                s.socket.display()
            )));
        }
        // #743: a plugin's socket is on the volume sgw mounts for it alone, in the gateway and in
        // its own container: anywhere else (the shared sidecar volume) another can bind it
        if s.plugin.is_some() && SidecarConfig::is_command(name) {
            let own = root.join(name);
            if !s.socket.starts_with(&own)
                || s.socket
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(ConfigError::Invalid(format!(
                    "relay.sidecars.{name}: socket {} is not on the plugin's own volume; leave socket out (it is {}) or put it under {}/",
                    s.socket.display(),
                    plugin_socket_in(&root, name).display(),
                    own.display()
                )));
            }
        }
        if !SidecarConfig::is_command(name) {
            continue;
        }
        s.builtin_kind(name, https_domains)?;
        if let Some(own) = &s.redact {
            crate::redact::Redactor::build(relay.redact.as_ref(), Some(own))
                .map_err(|e| ConfigError::Invalid(format!("relay.sidecars.{name}.redact: {e}")))?;
        }
        for r in &s.resources {
            if let Some(other) = owner.insert(r, name) {
                return Err(ConfigError::Invalid(format!(
                    "relay.sidecars: resource {r:?} is claimed by both {other} and {name}"
                )));
            }
        }
    }
    Ok(())
}

/// #412: a logical name: what an agent and the config call a target by. Lower-case, as a CLI
/// word is, so the same rule as a sidecar's name.
fn check_logical_name(service: &str, name: &str) -> Result<(), ConfigError> {
    if valid_word(name) {
        return Ok(());
    }
    Err(ConfigError::Invalid(format!(
        "relay.project.permissions.{service}: {name:?} is not a usable logical name: lower-case letters, digits, _ and -, starting with a letter"
    )))
}

/// #412: `relay.project.permissions.github`, each target as the `repos[]` entry it reads as,
/// by logical name. Two names for one repository are refused here; the same repository in
/// `repos[]` too is refused where the project is built, as any repository listed twice is.
pub fn github_targets(p: &ProjectPermissions) -> Result<Vec<(String, RepoConfig)>, ConfigError> {
    let mut out: Vec<(String, RepoConfig)> = Vec::new();
    for (name, v) in &service_targets(p, GITHUB_SERVICE)? {
        check_logical_name(GITHUB_SERVICE, name)?;
        let at = format!("relay.project.permissions.{GITHUB_SERVICE}.{name}");
        let t: GithubTarget = serde_yaml_ng::from_value(v.clone())
            .map_err(|e| ConfigError::Invalid(format!("{at}: {e}")))?;
        let r = t.as_repo();
        if let Some((other, _)) = out
            .iter()
            .find(|(_, o)| o.name.trim().eq_ignore_ascii_case(r.name.trim()))
        {
            return Err(ConfigError::Invalid(format!(
                "{at}: repo {:?} is also relay.project.permissions.{GITHUB_SERVICE}.{other}; a repository is one target",
                r.name
            )));
        }
        out.push((name.clone(), r));
    }
    Ok(out)
}

/// #412: the command sidecars' targets, `relay.project.permissions.<sidecar>.<name>`, as
/// (service, logical name, target). A permission name is a word, or `resource:action` with one
/// of the sidecar's resources. Which words a sidecar has is its own to declare: that check
/// belongs with the sidecar's describe, and is not made here. A key that is not a command
/// sidecar under `relay.sidecars` is not a service: skipped, see [`ignored_permission_keys`].
pub fn sidecar_targets(
    relay: &RelayConfig,
) -> Result<Vec<(String, String, SidecarTarget)>, ConfigError> {
    let mut out = Vec::new();
    for service in relay.project.permissions.services.keys() {
        if service == GITHUB_SERVICE || !is_service(relay, service) {
            continue;
        }
        let Some(sidecar) = relay.sidecars.get(service) else {
            continue;
        };
        let at = format!("relay.project.permissions.{service}");
        for (name, v) in &service_targets(&relay.project.permissions, service)? {
            check_logical_name(service, name)?;
            let at = format!("{at}.{name}");
            let t: SidecarTarget = serde_yaml_ng::from_value(v.clone())
                .map_err(|e| ConfigError::Invalid(format!("{at}: {e}")))?;
            for k in t.allow.iter().chain(&t.deny) {
                let ok = match k.split_once(':') {
                    Some((r, a)) => sidecar.resources.iter().any(|x| x == r) && valid_word(a),
                    None => valid_word(k),
                };
                if !ok {
                    return Err(ConfigError::Invalid(format!(
                        "{at}: {k:?} is not a permission of {service}: a word (read), or resource:action with one of its resources ({})",
                        sidecar.resources.join(", ")
                    )));
                }
            }
            // #595: a built-in's targets are what it acts on: their names and settings are its
            // kind's, checked now — a misspelt deny or exclude would otherwise widen the target
            if let Some(kind) = sidecar.kind_name().and_then(crate::forge::builtin::kind) {
                let names = crate::forge::builtin::target_permissions(kind);
                if let Some(k) = t.allow.iter().chain(&t.deny).find(|k| !names.contains(k)) {
                    return Err(ConfigError::Invalid(format!(
                        "{at}: {k:?} is not a permission of the built-in {}; its permissions are {}",
                        kind.kind(),
                        names.join(", ")
                    )));
                }
                let mut settings = target_settings(&t, true)
                    .map_err(|e| ConfigError::Invalid(format!("{at}: {e}")))?;
                // #743: a plugin's target setting this gateway does not know is the plugin's to
                // check (its target_schema and its rule, when it connects); the ones it knows are
                // checked here, as for builtin:
                if sidecar.plugin.is_some() {
                    let known = known_target_keys(kind);
                    if !known.is_empty() {
                        settings.retain(|k, _| known.iter().any(|x| x == k));
                    }
                }
                for p in &names {
                    kind.scope_rule(&settings, p)
                        .map_err(|e| ConfigError::Invalid(format!("{at}: {e}")))?;
                }
            }
            out.push((service.clone(), name.clone(), t));
        }
    }
    Ok(out)
}

/// #743: the target settings a kind of this gateway knows: the keys of its target schema.
pub fn known_target_keys(kind: &dyn crate::forge::builtin::Builtin) -> Vec<String> {
    kind.target_schema()
        .and_then(|s| {
            s.get("properties")
                .and_then(|p| p.as_object())
                .map(|p| p.keys().cloned().collect())
        })
        .unwrap_or_default()
}

/// #595: a target's settings (its keys but `allow` / `deny`) as the JSON a call carries. For a
/// built-in, a value JSON cannot hold refuses the configuration; for a sidecar of one's own,
/// whose targets grant nothing, such a key is left out.
pub fn target_settings(
    t: &SidecarTarget,
    strict: bool,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let mut out = serde_json::Map::new();
    for (k, v) in &t.scope {
        match serde_json::to_value(v) {
            Ok(j) => {
                out.insert(k.clone(), j);
            }
            Err(e) if strict => return Err(format!("{k}: {e}")),
            Err(_) => {}
        }
    }
    Ok(out)
}

/// #366: the resources command sidecars declare, each with the sidecar that serves it.
pub fn command_resources(relay: &RelayConfig) -> BTreeMap<String, String> {
    relay
        .sidecars
        .iter()
        .filter(|(name, _)| SidecarConfig::is_command(name))
        .flat_map(|(name, s)| s.resources.iter().map(move |r| (r.clone(), name.clone())))
        .collect()
}

/// #366: whether `key` (`notes:read`) is a command sidecar's permission.
fn is_command_key(key: &str, resources: &BTreeMap<String, String>) -> bool {
    key.split_once(':')
        .is_some_and(|(r, _)| resources.contains_key(r.trim()))
}

/// #851: a project-wide key of a sidecar that has a kind (a built-in or a plugin) is held to what
/// that kind can be asked for, as a target's own `allow` / `deny` is (#595): `jira:raed` has the
/// right shape and matches no permission, so it would deny nothing. The action is a name a
/// target may grant, or the action of a command that needs no target (`echo:ping`). A sidecar of
/// one's own declares its words itself, so its keys are checked for shape only.
fn check_kind_actions(
    relay: &RelayConfig,
    owners: &BTreeMap<String, String>,
    keys: &[String],
    at: &str,
) -> Result<(), ConfigError> {
    for key in keys {
        let Some((resource, action)) = key.split_once(':') else {
            continue;
        };
        let (resource, action) = (resource.trim(), action.trim());
        let Some(service) = owners.get(resource) else {
            continue;
        };
        let Some(kind) = relay
            .sidecars
            .get(service)
            .and_then(SidecarConfig::kind_name)
            .and_then(crate::forge::builtin::kind)
        else {
            continue;
        };
        let names = crate::forge::builtin::target_permissions(kind);
        let commands: Vec<String> = kind
            .commands()
            .into_iter()
            .filter(|c| !c.target)
            .map(|c| {
                let p = c.permission;
                p.split_once(':').map(|(_, a)| a.to_string()).unwrap_or(p)
            })
            .collect();
        let known = names.iter().any(|n| n == action)
            || commands.iter().any(|n| n == action)
            || names.iter().any(|n| n == &format!("{resource}:{action}"));
        if !known {
            let mut valid = names;
            valid.extend(commands);
            valid.sort();
            valid.dedup();
            return Err(ConfigError::Invalid(format!(
                "{at}: {key:?} is not a permission of {service} (the {} kind); its actions are {}",
                kind.kind(),
                valid.join(", ")
            )));
        }
    }
    Ok(())
}

/// #366: a command sidecar's permission, checked for shape: one of its resources and an action
/// written as a CLI word would be.
fn check_command_key(key: &str) -> Result<String, String> {
    let (r, a) = key
        .split_once(':')
        .ok_or_else(|| format!("{key:?}: must be resource:action"))?;
    let (r, a) = (r.trim(), a.trim());
    if !valid_word(a) {
        return Err(format!(
            "{key:?}: the action must be lower-case letters, digits, _ and -, starting with a letter"
        ));
    }
    Ok(format!("{r}:{a}"))
}
/// #59: whether `fp` is a key fingerprint as `ssh-keygen -lf` prints it: `SHA256:` and the 43
/// characters of unpadded base64 a sha256 digest is, and nothing else. The reason when it is
/// not, worded to follow the value.
pub fn check_fingerprint(fp: &str) -> Result<(), String> {
    let Some(b64) = fp.strip_prefix("SHA256:") else {
        return Err(
            "must be the SHA256 form `ssh-keygen -lf <key>.pub` prints, e.g. SHA256:BPnhv9Y0VNYlhPNIiXwzhO9SAdWH9wgtxfOUtvGJko"
                .to_string(),
        );
    };
    // 32 bytes of sha256 in unpadded base64 is exactly 43 characters; anything else is a
    // truncated paste, and a prefix match would then accept a key nobody chose
    if b64.len() != 43
        || !b64
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    {
        return Err(
            "is not 43 characters of base64 after SHA256: (that is what a sha256 digest is); copy the whole line from `ssh-keygen -lf <key>.pub`"
                .to_string(),
        );
    }
    Ok(())
}

/// #859: the fingerprint in what a person pasted: the value itself, or the one `SHA256:` token of
/// a whole `ssh-keygen -l` / `ssh-add -l` line (`256 SHA256:… comment (ED25519)`), with whether it
/// was taken out of such a line. `None` when there is none, or more than one.
pub fn fingerprint_in(text: &str) -> Option<(String, bool)> {
    let text = text.trim();
    if check_fingerprint(text).is_ok() {
        return Some((text.to_string(), false));
    }
    let mut found = text
        .split_whitespace()
        .filter(|w| check_fingerprint(w).is_ok());
    let fp = found.next()?;
    if found.next().is_some() {
        return None;
    }
    Some((fp.to_string(), true))
}

/// #859: the key `fingerprint` is when it is one `{name}` and nothing else.
pub fn fingerprint_var(fingerprint: &str) -> Option<String> {
    let key = fingerprint.trim().strip_prefix('{')?.strip_suffix('}')?;
    crate::vars::valid_key(key).then(|| key.to_string())
}

impl SigningKeyConfig {
    /// #859: the per-person value the fingerprint is, when it is written as one `{name}` and
    /// nothing else. config.yml is shared; the key is each person's.
    pub fn fingerprint_var(&self) -> Option<String> {
        fingerprint_var(&self.fingerprint)
    }

    /// Everything that can be decided without talking to the agent.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: String| ConfigError::Invalid(format!("relay.signing_key: {m}"));
        if self.source != SigningKeySource::Agent {
            return Err(bad(
                "source: store is not implemented yet; use source: agent (the host ssh-agent mounted into the gateway) and keep the key there"
                    .to_string(),
            ));
        }
        let fp = self.fingerprint.trim();
        // #859: a `{name}` is checked as a fingerprint each time its value is read
        if self.fingerprint_var().is_none() {
            if fp.contains(['{', '}']) {
                return Err(bad(format!(
                    "fingerprint {fp:?} must be a fingerprint, or one {{name}} and nothing else: \"{{signing_key}}\", filled in from sgw var set signing_key"
                )));
            }
            check_fingerprint(fp).map_err(|e| bad(format!("fingerprint {fp:?} {e}")))?;
        }
        if self.namespace.is_empty() || self.namespace.bytes().any(|c| !(0x21..=0x7e).contains(&c))
        {
            return Err(bad(format!(
                "namespace {:?} must be a non-empty printable ASCII word (git signs under `git`)",
                self.namespace
            )));
        }
        if !self.socket.is_absolute() {
            return Err(bad(format!(
                "socket {} must be an absolute path on a volume the dev container also mounts",
                self.socket.display()
            )));
        }
        if self.timeout.is_zero() {
            return Err(bad("timeout must be greater than zero".to_string()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    #[serde(default = "d_ssh_listen")]
    pub ssh_listen: SocketAddr,
    #[serde(default = "d_api_listen")]
    pub api_listen: SocketAddr,
    #[serde(default = "d_https_listen")]
    pub https_listen: SocketAddr,
    #[serde(default = "d_https")]
    pub https: HttpsMode,
    /// 0.2.2: the default per-connection byte cap on what dev may send upstream through the 443 passthrough;
    /// downloads are not counted. Exceeding it drops the connection and audits `https_upload_capped`.
    /// `-1` means unlimited, the default is 1 MiB, and a handler's `max_upload_bytes` overrides it.
    /// The cap exists to stop exfiltration over HTTPS with credentials smuggled in by a hostile prompt;
    /// ordinary GET and API calls send far less than this
    #[serde(default = "d_https_max_upload")]
    pub https_max_upload_bytes: i64,
    #[serde(default = "d_state_dir")]
    pub state_dir: PathBuf,
    /// 0.2.17: how the secret store is unlocked at start-up. The default asks a person, which
    /// means a restart needs one; the other two trade that for a secret at rest
    #[serde(default)]
    pub store: StoreConfig,
    /// The upstream host. Defaults to the git-relay domain
    pub upstream: Option<String>,
    #[serde(default = "d_upstream_ssh_port")]
    pub upstream_ssh_port: u16,
    /// Config file passed to the upstream ssh with `-F`, for things like ProxyCommand. Defaults to /dev/null
    pub ssh_config: Option<PathBuf>,
    /// 0.2.1: options passed with `-o` to the ssh of every upstream. They come before a handler's `ssh_options`
    #[serde(default)]
    pub ssh_options: Vec<String>,
    pub api_base: Option<Url>,
    pub graphql_base: Option<Url>,
    #[serde(default = "d_client_id")]
    pub oauth_client_id: String,
    #[serde(default = "d_token_ttl", with = "humantime_serde")]
    pub token_ttl: Duration,
    #[serde(default = "d_cache_ttl", with = "humantime_serde")]
    pub upstream_token_cache_ttl: Duration,
    /// A PEM bundle to trust in addition to `SSL_CERT_FILE`
    pub ca_file: Option<PathBuf>,
    /// Deprecated since 0.1.9, moved to `project.delete`. Still read as the default, with a warning
    #[serde(default)]
    pub allow_delete: bool,
    /// Deprecated since 0.1.9, moved to the `project.tags` globs. true is equivalent to `project.tags: ["*"]`
    #[serde(default)]
    pub allow_tags: bool,
    #[serde(default = "d_bootstrap")]
    pub bootstrap: BootstrapMode,
    #[serde(default)]
    pub limits: Limits,
    /// 0.2.29 (#59): the signing key dev commits with, offered through a filtered agent socket.
    /// Absent means commits from dev are not signed: the dev container never makes a key of its
    /// own (#756)
    #[serde(default)]
    pub signing_key: Option<SigningKeyConfig>,
    /// #329: forge relays that run as sidecars, by name (`github`). One that is not listed runs
    /// built in. The git path and the operator's commands use the built-in one either way
    #[serde(default)]
    pub sidecars: BTreeMap<String, SidecarConfig>,
    /// #715: secrets masked in what every built-in sidecar returns; a sidecar's own `redact`
    /// adds to it and its mode wins
    #[serde(default)]
    pub redact: Option<crate::redact::Settings>,
    pub project: ProjectConfig,
    /// Test only: run a command instead of the upstream ssh (the parent directory for `["git", "receive-pack", "<bare-dir>"]`)
    #[cfg(feature = "test-hooks")]
    pub upstream_local_root: Option<PathBuf>,
    /// Test only (0.2.0): a local root per upstream domain. Domains without one fall back to `upstream_local_root`
    #[cfg(feature = "test-hooks")]
    #[serde(default)]
    pub upstream_local_roots: BTreeMap<String, PathBuf>,
    /// Test only (#743): the root plugin sockets are held under, in place of
    /// `/run/sekimore-plugins`
    #[cfg(feature = "test-hooks")]
    #[serde(default)]
    pub plugin_socket_root: Option<PathBuf>,
}

fn d_signed_tags() -> bool {
    true
}
fn d_ssh_listen() -> SocketAddr {
    "0.0.0.0:22".parse().unwrap()
}
fn d_api_listen() -> SocketAddr {
    "0.0.0.0:8420".parse().unwrap()
}
fn d_https_listen() -> SocketAddr {
    "0.0.0.0:443".parse().unwrap()
}
fn d_https() -> HttpsMode {
    HttpsMode::Passthrough
}
fn d_https_max_upload() -> i64 {
    1024 * 1024
}
fn d_state_dir() -> PathBuf {
    PathBuf::from("/data/relay")
}
fn d_upstream_ssh_port() -> u16 {
    22
}
fn d_client_id() -> String {
    DEFAULT_OAUTH_CLIENT_ID.to_string()
}
fn d_token_ttl() -> Duration {
    Duration::from_secs(12 * 3600)
}
fn d_cache_ttl() -> Duration {
    Duration::from_secs(2 * 3600)
}
fn d_bootstrap() -> BootstrapMode {
    BootstrapMode::Auto
}

#[derive(Debug)]
pub enum ConfigError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Parse {
        path: PathBuf,
        message: String,
    },
    InvalidDomainKey {
        key: String,
        reason: &'static str,
    },
    NoGitRelayDomain,
    NoRelaySection,
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io { path, source } => write!(f, "cannot read {}: {source}", path.display()),
            ConfigError::Parse { path, message } => write!(f, "cannot parse {}: {message}", path.display()),
            ConfigError::InvalidDomainKey { key, reason } => {
                write!(f, "domain_handlers key {key:?} is invalid: {reason}")
            }
            ConfigError::NoGitRelayDomain => {
                write!(f, "no domain_handlers entry with handler: git-relay (relay is not needed)")
            }
            ConfigError::NoRelaySection => write!(
                f,
                "domain_handlers has a git-relay entry but the relay: section is missing (project definition required)"
            ),
            ConfigError::Invalid(msg) => write!(f, "invalid relay configuration: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A loaded configuration, offering the `needs_relay` decision and `resolve`.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub path: PathBuf,
    pub gateway: GatewayConfig,
    /// Handler map, keyed by the normalized domain (lowercased, trailing `.` removed)
    handlers: BTreeMap<String, HandlerKind>,
    /// Every handler field under the same keys (0.2.0: ssh_port, upstream and the rest)
    handler_specs: BTreeMap<String, DomainHandler>,
}

/// Reads the file. A missing file yields an empty configuration, matching Python's `load_config`.
pub fn load(path: &Path) -> Result<Loaded, ConfigError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source: e,
            })
        }
    };
    parse(path, &text)
}

pub fn parse(path: &Path, text: &str) -> Result<Loaded, ConfigError> {
    let mut gateway: GatewayConfig = if text.trim().is_empty() {
        GatewayConfig::default()
    } else {
        serde_yaml_ng::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?
    };
    // #743
    if let Some(relay) = gateway.relay.as_mut() {
        fill_plugin_defaults(relay);
    }
    let mut handlers = BTreeMap::new();
    let mut handler_specs = BTreeMap::new();
    for (key, h) in &gateway.domain_handlers {
        let norm = key.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return Err(ConfigError::InvalidDomainKey {
                key: key.clone(),
                reason: "empty",
            });
        }
        if norm.starts_with('.') || norm.contains('*') {
            return Err(ConfigError::InvalidDomainKey {
                key: key.clone(),
                reason: "must be an exact FQDN (wildcards would redirect every subdomain, e.g. api.github.com)",
            });
        }
        if handlers.insert(norm.clone(), h.handler).is_some() {
            return Err(ConfigError::InvalidDomainKey {
                key: key.clone(),
                reason: "duplicate after normalization",
            });
        }
        handler_specs.insert(norm, h.clone());
    }
    Ok(Loaded {
        path: path.to_path_buf(),
        gateway,
        handlers,
        handler_specs,
    })
}

impl Loaded {
    pub fn handlers(&self) -> &BTreeMap<String, HandlerKind> {
        &self.handlers
    }

    pub fn git_relay_domains(&self) -> Vec<String> {
        self.handlers
            .iter()
            .filter(|(_, k)| **k == HandlerKind::Github)
            .map(|(d, _)| d.clone())
            .collect()
    }

    /// 0.2.2: the domains using the `https-relay` handler, which pass only 443 through the relay's passthrough.
    pub fn https_relay_domains(&self) -> Vec<String> {
        self.handlers
            .iter()
            .filter(|(_, k)| **k == HandlerKind::HttpsRelay)
            .map(|(d, _)| d.clone())
            .collect()
    }

    /// Whether the relay should start, that is whether there is at least one `git-relay` handler.
    /// 0.2.0: several git-relay domains are separated by port; a duplicate port and the like are invalid (`Err`).
    /// 0.2.2: `https-relay` without any git-relay is invalid too, since the 443 passthrough starts alongside git-relay.
    pub fn needs_relay(&self) -> Result<bool, ConfigError> {
        if self.git_relay_domains().is_empty() {
            if !self.https_relay_domains().is_empty() {
                return Err(ConfigError::Invalid(
                    "https-relay needs at least one git-relay domain in this version (the 443 passthrough is started with it)".into(),
                ));
            }
            return Ok(false);
        }
        let relay = self
            .gateway
            .relay
            .as_ref()
            .ok_or(ConfigError::NoRelaySection)?;
        self.resolve_https_targets(relay, &self.resolve_upstreams(relay)?)?;
        let relay = self
            .gateway
            .relay
            .as_ref()
            .ok_or(ConfigError::NoRelaySection)?;
        self.resolve_upstreams(relay)?;
        // `needs-relay` is what start-relay.sh asks before exec'ing `serve`, so a signing_key the
        // relay would refuse at start-up has to be an invalid configuration here too — otherwise
        // the gateway comes up and the failure only shows in the relay's own log.
        if let Some(sk) = &relay.signing_key {
            sk.validate()?;
        }
        validate_sidecars(
            relay,
            &self.git_relay_domains(),
            &self.https_relay_domains(),
        )?;
        Ok(true)
    }

    /// Builds the upstream for each git-relay domain (0.2.0).
    ///
    /// - Default upstream: the handler with `default: true`, else the one without an `ssh_port`, else the
    ///   first in lexicographic order
    /// - The default upstream listens on `relay.ssh_listen` and uses `relay.upstream` / `api_base` /
    ///   `graphql_base` / `paths.upstream_token` / `paths.known_hosts`, exactly as in 0.1.x
    /// - Every other upstream needs an `ssh_port` and listens on the same IP as `relay.ssh_listen`,
    ///   with its state under `upstreams/<host>/`
    fn resolve_upstreams(&self, relay: &RelayConfig) -> Result<Vec<Upstream>, ConfigError> {
        let domains = self.git_relay_domains();
        if domains.is_empty() {
            return Err(ConfigError::NoGitRelayDomain);
        }
        let spec = |d: &str| self.handler_specs.get(d).cloned().unwrap_or_default();
        let explicit_default: Vec<&String> = domains.iter().filter(|d| spec(d).default).collect();
        if explicit_default.len() > 1 {
            return Err(ConfigError::Invalid(format!(
                "domain_handlers: more than one git-relay entry has default: true ({})",
                explicit_default
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        let no_port: Vec<&String> = domains
            .iter()
            .filter(|d| spec(d).ssh_port.is_none())
            .collect();
        let default_domain = match explicit_default.first() {
            Some(d) => (*d).clone(),
            None => match no_port.as_slice() {
                [] => domains[0].clone(),
                [one] => (*one).clone(),
                many => {
                    return Err(ConfigError::Invalid(format!(
                        "domain_handlers has {} git-relay entries without ssh_port ({}); every git-relay domain but the default one needs its own ssh_port because the SSH exec request carries only the repository path, not the hostname",
                        many.len(),
                        many.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                    )))
                }
            },
        };
        let base_dir = relay.state_dir.join("upstreams");
        let mut out = Vec::new();
        for d in &domains {
            let h = spec(d);
            let is_default = *d == default_domain;
            let host = h
                .upstream
                .clone()
                .or_else(|| {
                    if is_default {
                        relay.upstream.clone()
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| d.clone())
                .trim()
                .to_ascii_lowercase();
            if host.is_empty() || host.contains('/') || host.contains(':') {
                return Err(ConfigError::Invalid(format!(
                    "domain_handlers.{d}.upstream {host:?} must be a bare hostname"
                )));
            }
            let listen = match h.ssh_port {
                Some(port) => SocketAddr::new(relay.ssh_listen.ip(), port),
                None => relay.ssh_listen,
            };
            // 0.2.1: the handler's api_base / graphql_base take precedence; the default upstream also honours relay.api_base / graphql_base
            let (api_over, gql_over) = if is_default {
                (
                    h.api_base.clone().or_else(|| relay.api_base.clone()),
                    h.graphql_base
                        .clone()
                        .or_else(|| relay.graphql_base.clone()),
                )
            } else {
                (h.api_base.clone(), h.graphql_base.clone())
            };
            let (api_base, graphql_base) = derive_api_bases(&host, api_over, gql_over)?;
            // 0.2.1: validate ssh_options - Key=Value, and nothing the relay enforces may be overridden
            let mut ssh_options: Vec<String> = Vec::new();
            for opt in relay.ssh_options.iter().chain(h.ssh_options.iter()) {
                let opt = opt.trim();
                // #334: a `{name}` in the value is filled in from the secret store when ssh is
                // spawned; here the option is checked with each one standing in as a value that fits
                crate::vars::ssh_option_shape(opt)
                    .and_then(|shape| validate_ssh_option(&shape))
                    .map_err(|why| {
                        ConfigError::Invalid(format!("ssh_options for {d}: {opt:?} {why}"))
                    })?;
                ssh_options.push(opt.to_string());
            }
            let (upstream_token, known_hosts) = if is_default {
                let p = Paths::under(&relay.state_dir);
                (p.upstream_token, p.known_hosts)
            } else {
                let dir = base_dir.join(&host);
                (dir.join("upstream_token"), dir.join("known_hosts"))
            };
            out.push(Upstream {
                domain: d.clone(),
                host,
                listen,
                upstream_ssh_port: h.upstream_ssh_port.unwrap_or(relay.upstream_ssh_port),
                api_base,
                graphql_base,
                oauth_client_id: h
                    .oauth_client_id
                    .clone()
                    .unwrap_or_else(|| relay.oauth_client_id.clone()),
                upstream_token,
                known_hosts,
                ssh_options,
                max_upload: upload_cap(
                    h.max_upload_bytes.unwrap_or(relay.https_max_upload_bytes),
                    &format!("domain_handlers.{d}"),
                )?,
                is_default,
            });
        }
        // put the default upstream first
        out.sort_by_key(|u| !u.is_default);
        for (i, a) in out.iter().enumerate() {
            for b in &out[i + 1..] {
                if a.listen.port() == b.listen.port() {
                    return Err(ConfigError::Invalid(format!(
                        "git-relay domains {} and {} would both listen on ssh port {}; give one of them a different ssh_port",
                        a.domain,
                        b.domain,
                        a.listen.port()
                    )));
                }
                if a.host == b.host {
                    return Err(ConfigError::Invalid(format!(
                        "git-relay domains {} and {} both point at upstream {}; each domain needs its own upstream",
                        a.domain, b.domain, a.host
                    )));
                }
            }
        }
        Ok(out)
    }

    /// Resolves everything the relay needs in order to run.
    pub fn resolve(&self) -> Result<Resolved, ConfigError> {
        if self.git_relay_domains().is_empty() {
            return Err(ConfigError::NoGitRelayDomain);
        }
        let relay = self
            .gateway
            .relay
            .clone()
            .ok_or(ConfigError::NoRelaySection)?;
        for b in &relay.project.boards {
            b.validate().map_err(ConfigError::Invalid)?;
        }
        if relay.limits.upstream_body_max_bytes < UPSTREAM_BODY_MIN {
            return Err(ConfigError::Invalid(format!(
                "relay.limits.upstream_body_max_bytes: {} is below {UPSTREAM_BODY_MIN} bytes, \
                 where a listing of a few pull requests no longer fits",
                relay.limits.upstream_body_max_bytes
            )));
        }
        // A template is checked here rather than at the first push, so a typo is found by the
        // person who just wrote it.
        relay
            .project
            .branch
            .validate()
            .map_err(ConfigError::Invalid)?;
        if let Some(sk) = &relay.signing_key {
            sk.validate()?;
        }
        validate_sidecars(
            &relay,
            &self.git_relay_domains(),
            &self.https_relay_domains(),
        )?;
        // #715: every built-in carries the project-wide redact with its own
        let mut relay = relay;
        let inherited = relay.redact.clone();
        let https = self.https_relay_domains();
        for s in relay.sidecars.values_mut() {
            s.inherited_redact = inherited.clone();
            s.https_domains = https.clone();
        }

        let upstreams = self.resolve_upstreams(&relay)?;
        let default_up = upstreams[0].clone();
        let domain = default_up.domain.clone();
        let upstream = default_up.host.clone();
        let api_base = default_up.api_base.clone();
        let graphql_base = default_up.graphql_base.clone();

        // project defaults; the old relay.allow_tags / allow_delete fold into them (moved under project in 0.1.9)
        let pc = &relay.project;
        let default_push: Vec<String> = pc
            .push
            .clone()
            .unwrap_or_else(|| DEFAULT_PUSH_GLOBS.iter().map(|s| s.to_string()).collect());
        let mut default_tags = pc.tags.clone();
        if relay.allow_tags && default_tags.is_empty() {
            eprintln!("[relay] WARNING: relay.allow_tags is deprecated; write `tags: [\"*\"]` under relay.project (or per repo)");
            default_tags = vec!["*".to_string()];
        }
        let default_delete = pc.delete || relay.allow_delete;
        if relay.allow_delete {
            eprintln!("[relay] WARNING: relay.allow_delete is deprecated; write `delete: true` under relay.project (or per repo)");
        }
        // 0.2.1: the upstream layer, keyed by git-relay domain (an upstream hostname also works)
        let known = || {
            upstreams
                .iter()
                .map(|u| u.domain.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let resolve_host = |name: &str| -> Result<String, ConfigError> {
            let h = name.trim().trim_end_matches('.').to_ascii_lowercase();
            upstreams
                .iter()
                .find(|u| u.domain == h || u.host == h)
                .map(|u| u.domain.clone())
                .ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "{name:?} is not a git-relay domain (known: {})",
                        known()
                    ))
                })
        };
        let mut layers: BTreeMap<String, &UpstreamPolicyConfig> = BTreeMap::new();
        for (key, up) in &pc.upstreams {
            let d = resolve_host(key)
                .map_err(|e| ConfigError::Invalid(format!("project.upstreams: {e}")))?;
            if layers.insert(d.clone(), up).is_some() {
                return Err(ConfigError::Invalid(format!(
                    "project.upstreams: {d} is listed more than once"
                )));
            }
        }
        // collect (repo config, owning upstream domain, upstream layer) from project.repos, with its host prefix, and upstreams.<d>.repos
        let mut entries: Vec<(&RepoConfig, String)> = Vec::new();
        for r in &pc.repos {
            // 0.2.0: `host/Org/Repo` names the upstream explicitly; a bare `Org/Repo` means the default upstream
            let (host, _) = split_repo_host(r.name.trim());
            let d = match host {
                Some(h) => resolve_host(h)
                    .map_err(|e| ConfigError::Invalid(format!("repo {:?}: {e}", r.name)))?,
                None => domain.clone(),
            };
            entries.push((r, d));
        }
        for (d, up) in &layers {
            for r in &up.repos {
                if let (Some(h), _) = split_repo_host(r.name.trim()) {
                    let hd = resolve_host(h)
                        .map_err(|e| ConfigError::Invalid(format!("repo {:?}: {e}", r.name)))?;
                    if &hd != d {
                        return Err(ConfigError::Invalid(format!(
                            "project.upstreams.{d}.repos: {:?} names another upstream ({hd})",
                            r.name
                        )));
                    }
                }
                entries.push((r, d.clone()));
            }
        }
        // #412: the GitHub targets, after repos[] so the first repo (a Projects call's anchor)
        // stays what it was. Each reads as a repos[] entry whose allow is the whole set
        let targets = github_targets(&pc.permissions)?;
        let mut entries: Vec<(&RepoConfig, String, Option<&str>)> =
            entries.into_iter().map(|(r, d)| (r, d, None)).collect();
        for (name, r) in &targets {
            let (host, _) = split_repo_host(r.name.trim());
            let d = match host {
                Some(h) => resolve_host(h).map_err(|e| {
                    ConfigError::Invalid(format!(
                        "relay.project.permissions.{GITHUB_SERVICE}.{name}: {e}"
                    ))
                })?,
                None => domain.clone(),
            };
            entries.push((r, d, Some(name.as_str())));
        }
        let mut repos = Vec::new();
        for (r, host, target) in entries {
            let mode = Mode::parse(&r.mode).map_err(ConfigError::Invalid)?;
            let (_, full_name) = split_repo_host(r.name.trim());
            let layer = layers.get(&host).copied();
            let l_push = layer.and_then(|l| l.push.clone());
            let l_tags = layer.and_then(|l| l.tags.clone());
            let l_delete = layer.and_then(|l| l.delete);
            let l_force = layer.and_then(|l| l.force_push);
            let l_dmb = layer.and_then(|l| l.delete_merged_branch);
            let l_any_head = layer.and_then(|l| l.merge_any_head);
            let l_signed = layer.and_then(|l| l.signed_tags);
            let l_signing = layer.and_then(|l| l.signing);
            let mut rp = RepoPolicy::new(full_name, mode);
            rp.host = host;
            rp.bases = r.bases.clone();
            rp.push = r
                .push
                .clone()
                .or(l_push)
                .unwrap_or_else(|| default_push.clone());
            rp.tags = r
                .tags
                .clone()
                .or(l_tags)
                .unwrap_or_else(|| default_tags.clone());
            rp.delete = r.delete.or(l_delete).unwrap_or(default_delete);
            rp.force_push = r.force_push.or(l_force).unwrap_or(pc.force_push);
            rp.delete_merged_branch = r
                .delete_merged_branch
                .or(l_dmb)
                .unwrap_or(pc.delete_merged_branch);
            rp.merge_any_head = r.merge_any_head.or(l_any_head).unwrap_or(pc.merge_any_head);
            rp.signed_tags = r.signed_tags.or(l_signed).unwrap_or(pc.signed_tags);
            rp.signing = r.signing.or(l_signing).unwrap_or(pc.signing);
            // permissions: the upstream layer's delta, then the repo's; in both, allow adds and deny wins.
            // #412: a target's allow is the whole set, so only the layer's deny reaches it
            rp.target = target.map(str::to_string);
            rp.inherit = target.is_none();
            if let Some(p) = layer.and_then(|l| l.permissions.as_ref()) {
                if rp.inherit {
                    rp.allow.extend(p.allow().iter().cloned());
                }
                rp.deny.extend(p.deny().iter().cloned());
            }
            if let Some(p) = &r.permissions {
                rp.allow.extend(p.allow().iter().cloned());
                rp.deny.extend(p.deny().iter().cloned());
            }
            rp.allow.sort();
            rp.allow.dedup();
            rp.deny.sort();
            rp.deny.dedup();
            repos.push(rp);
        }
        // #366: a command sidecar's keys are the project's alone. A repository, an upstream or a
        // board has no say over a relay that is not about repositories
        let ext = command_resources(&relay);
        let mut layered: Vec<(String, &PermissionSpec)> = Vec::new();
        for (d, l) in &pc.upstreams {
            if let Some(p) = &l.permissions {
                layered.push((format!("relay.project.upstreams.{d}.permissions"), p));
            }
            for r in &l.repos {
                if let Some(p) = &r.permissions {
                    layered.push((format!("relay.project.repos[{}].permissions", r.name), p));
                }
            }
        }
        for r in &pc.repos {
            if let Some(p) = &r.permissions {
                layered.push((format!("relay.project.repos[{}].permissions", r.name), p));
            }
        }
        for (name, r) in &targets {
            if let Some(p) = &r.permissions {
                layered.push((
                    format!("relay.project.permissions.{GITHUB_SERVICE}.{name}"),
                    p,
                ));
            }
        }
        for b in &pc.boards {
            if let Some(p) = &b.permissions {
                layered.push((
                    format!("relay.project.boards[{}].permissions", b.label()),
                    p,
                ));
            }
        }
        for (at, p) in &layered {
            if let Some(k) = p
                .allow()
                .iter()
                .chain(p.deny())
                .find(|k| is_command_key(k, &ext))
            {
                return Err(ConfigError::Invalid(format!(
                    "{at}: {k} is a sidecar's permission (relay.sidecars.{}); those are set in relay.project.permissions only",
                    ext[k.split_once(':').map(|(r, _)| r.trim()).unwrap_or_default()]
                )));
            }
        }
        let split = |keys: &[String]| -> Result<(Vec<String>, Vec<String>), ConfigError> {
            let mut own = Vec::new();
            let mut theirs = Vec::new();
            for k in keys {
                if is_command_key(k, &ext) {
                    theirs.push(check_command_key(k).map_err(ConfigError::Invalid)?);
                } else {
                    own.push(k.clone());
                }
            }
            Ok((own, theirs))
        };
        let (allow, ext_allow) = split(pc.permissions.spec.allow())?;
        let (deny, ext_deny) = split(pc.permissions.spec.deny())?;
        check_kind_actions(&relay, &ext, &ext_allow, "relay.project.permissions.allow")?;
        check_kind_actions(&relay, &ext, &ext_deny, "relay.project.permissions.deny")?;
        let mut project = Project::try_new_rules(pc.name.clone(), repos, &allow, &deny)
            .map_err(ConfigError::Invalid)?;
        // #849: a project-wide deny reaches the targets of the sidecar whose resource it names
        project.set_extensions(&ext_allow, &ext_deny, ext);
        // #412: a key 0.3.1 ignored is still ignored; said, since a misspelt service is one
        for k in ignored_permission_keys(&relay) {
            let mut known = vec![GITHUB_SERVICE];
            known.extend(
                relay
                    .sidecars
                    .keys()
                    .filter(|n| *n != GITHUB_SERVICE && is_service(&relay, n))
                    .map(String::as_str),
            );
            eprintln!(
                "[relay] WARNING: relay.project.permissions.{k} is ignored: beside allow and deny a key is a service ({})",
                known.join(", ")
            );
        }
        project.targets = sidecar_targets(&relay)?
            .into_iter()
            .map(|(service, name, t)| ServiceTarget {
                settings: target_settings(&t, false).unwrap_or_default(),
                service,
                name,
                allow: t.allow.into_iter().collect(),
                deny: t.deny.into_iter().collect(),
            })
            .collect();
        // #277: the boards' own deltas, validated to project:* keys
        project
            .set_boards(
                relay
                    .project
                    .boards
                    .iter()
                    .filter_map(|b| {
                        b.permissions.as_ref().map(|p| crate::policy::BoardPolicy {
                            label: b.label(),
                            allow: p.allow().to_vec(),
                            deny: p.deny().to_vec(),
                        })
                    })
                    .collect(),
            )
            .map_err(ConfigError::Invalid)?;
        project.set_default_host(&domain);
        project.branch = pc.branch.clone();
        if project.name.trim().is_empty() {
            return Err(ConfigError::Invalid("project.name is required".into()));
        }
        // when the same Org/Repo exists on several upstreams, point out that a bare `Org/Repo` in an API call resolves to the default upstream
        for (i, a) in project.repos.iter().enumerate() {
            if project.repos[i + 1..]
                .iter()
                .any(|b| b.full_name.eq_ignore_ascii_case(&a.full_name))
            {
                eprintln!(
                    "[relay] NOTE: {} exists on more than one upstream; API calls must name the host ({}/{}) unless they mean the default upstream {}",
                    a.full_name, a.host, a.full_name, domain
                );
            }
        }

        // #291: a board's upstream has to be one of the git-relay domains
        for b in &relay.project.boards {
            if let Some(u) = &b.upstream {
                if !upstreams.iter().any(|x| x.domain.eq_ignore_ascii_case(u)) {
                    return Err(ConfigError::Invalid(format!(
                        "project board {}: upstream {u:?} is not a git-relay domain of this gateway ({})",
                        b.label(),
                        upstreams.iter().map(|x| x.domain.as_str()).collect::<Vec<_>>().join(", ")
                    )));
                }
            }
        }
        let https_targets = self.resolve_https_targets(&relay, &upstreams)?;
        let proxy = resolve_proxy(&self.gateway.proxy)?;
        let paths = Paths::under(&relay.state_dir);
        Ok(Resolved {
            domain,
            upstream,
            api_base,
            graphql_base,
            paths,
            proxy,
            project,
            relay,
            upstreams,
            https_targets,
        })
    }

    /// 0.2.2: the destinations of the 443 passthrough - the git-relay upstreams, with their caps, plus the https-relay domains.
    fn resolve_https_targets(
        &self,
        relay: &RelayConfig,
        upstreams: &[Upstream],
    ) -> Result<Vec<HttpsTarget>, ConfigError> {
        let mut out: Vec<HttpsTarget> = upstreams
            .iter()
            .map(|u| HttpsTarget {
                domain: u.domain.clone(),
                host: u.host.clone(),
                max_upload: u.max_upload,
                kind: HandlerKind::Github,
            })
            .collect();
        for d in self.https_relay_domains() {
            let h = self.handler_specs.get(&d).cloned().unwrap_or_default();
            let host = h
                .upstream
                .clone()
                .unwrap_or_else(|| d.clone())
                .trim()
                .to_ascii_lowercase();
            if host.is_empty() || host.contains('/') || host.contains(':') {
                return Err(ConfigError::Invalid(format!(
                    "domain_handlers.{d}.upstream {host:?} must be a bare hostname"
                )));
            }
            if h.ssh_port.is_some() || !h.ssh_options.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "domain_handlers.{d}: ssh_port / ssh_options only apply to git-relay (https-relay carries 443 only)"
                )));
            }
            out.push(HttpsTarget {
                domain: d.clone(),
                host,
                max_upload: upload_cap(
                    h.max_upload_bytes.unwrap_or(relay.https_max_upload_bytes),
                    &format!("domain_handlers.{d}"),
                )?,
                kind: HandlerKind::HttpsRelay,
            });
        }
        Ok(out)
    }
}

/// Turns `max_upload_bytes` into a cap: `-1` is unlimited (None) and a positive value is a byte count. `0` and anything else is an error.
pub fn upload_cap(v: i64, what: &str) -> Result<Option<u64>, ConfigError> {
    match v {
        -1 => Ok(None),
        n if n > 0 => Ok(Some(n as u64)),
        0 => Err(ConfigError::Invalid(format!(
            "{what}: max_upload_bytes 0 would block every HTTPS request (TLS itself sends bytes); use -1 for unlimited or a positive size"
        ))),
        n => Err(ConfigError::Invalid(format!(
            "{what}: max_upload_bytes {n} is invalid; use -1 for unlimited or a positive size"
        ))),
    }
}

/// Options the relay enforces on the upstream ssh. `ssh_options` may not override them - they are listed first
/// and would win anyway, but they are also rejected at configuration time.
pub const ENFORCED_SSH_OPTIONS: &[&str] = &[
    "batchmode",
    "stricthostkeychecking",
    "userknownhostsfile",
    "globalknownhostsfile",
    "updatehostkeys",
];

/// Requires the `Key=Value` form, on a single line, and not one of the enforced options.
pub fn validate_ssh_option(opt: &str) -> Result<(), String> {
    let (key, value) = opt
        .split_once('=')
        .ok_or_else(|| "must be Key=Value (e.g. ProxyJump=bastion.example.com)".to_string())?;
    let key = key.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("has an invalid option name".into());
    }
    if value.trim().is_empty() {
        return Err("has an empty value".into());
    }
    if opt.contains(['\n', '\r', '\0']) {
        return Err("must be a single line".into());
    }
    if ENFORCED_SSH_OPTIONS.contains(&key.to_ascii_lowercase().as_str()) {
        return Err(format!(
            "cannot override {key}; the relay enforces it (BatchMode / StrictHostKeyChecking / known_hosts files)"
        ));
    }
    Ok(())
}

/// `host/Org/Repo` becomes (Some(host), "Org/Repo") and `Org/Repo` becomes (None, "Org/Repo").
/// Only a three-part name whose first part contains a `.` is read as a host, since a GitHub org name cannot contain one.
pub fn split_repo_host(name: &str) -> (Option<&str>, &str) {
    let trimmed = name.trim_start_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() == 3 && parts[0].contains('.') {
        let rest = &trimmed[parts[0].len() + 1..];
        (Some(parts[0]), rest)
    } else {
        (None, trimmed)
    }
}

fn derive_api_bases(
    upstream: &str,
    api: Option<Url>,
    graphql: Option<Url>,
) -> Result<(Url, Url), ConfigError> {
    let (da, dg) = if upstream == "github.com" {
        (
            "https://api.github.com".to_string(),
            "https://api.github.com/graphql".to_string(),
        )
    } else {
        (
            format!("https://{upstream}/api/v3"),
            format!("https://{upstream}/api/graphql"),
        )
    };
    let api = match api {
        Some(u) => u,
        None => Url::parse(&da).map_err(|e| ConfigError::Invalid(format!("api_base: {e}")))?,
    };
    let graphql = match graphql {
        Some(u) => u,
        None => Url::parse(&dg).map_err(|e| ConfigError::Invalid(format!("graphql_base: {e}")))?,
    };
    Ok((api, graphql))
}

/// The upstream proxy: `proxy.upstream_proxy` (host:port) from `config.yml`, plus credentials that environment variables may override.
///
/// #151: the credential in the secret store wins over both when there is one; `stored` is where the
/// running relay keeps it, and `credential()` is what a connection presents.
///
/// #205: `url` is the *configured* proxy, which is what the operator reads in a log line or in
/// `check`. What a connection actually dials is `connect_url()`, and the two differ on the
/// via-Squid route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySpec {
    pub url: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub stored: crate::proxy_credential::StoredProxyCredential,
    /// #205: Squid's port, when the relay reaches the upstream proxy *through* the local Squid
    /// rather than by itself. Set when `upstream_proxy_tls` and `proxy.enabled` hold together.
    ///
    /// The relay's TLS is rustls, which implements no RSA key exchange; an upstream that offers
    /// only TLS 1.2 with RSA shares no cipher suite with it and answers `handshake_failure`. Squid
    /// is in the same container, speaks OpenSSL, and already reaches that upstream with
    /// `cache_peer ... tls`. So the relay sends its CONNECT to `http://127.0.0.1:<port>` in plain
    /// text over loopback and lets Squid take the TLS hop.
    pub via_squid: Option<u16>,
    /// #212: whether dev's ordinary traffic may still leave the gateway directly, bypassing this
    /// proxy. Carried here so `check` can print it next to the proxy it concerns.
    pub direct_egress: DirectEgress,
}

impl ProxySpec {
    /// Where a connection dials: the local Squid on the via-Squid route (#205), the configured
    /// proxy otherwise.
    pub fn connect_url(&self) -> String {
        match self.via_squid {
            Some(port) => format!("http://127.0.0.1:{port}"),
            None => self.url.clone(),
        }
    }

    /// The credential to present to the proxy now: the secret store's, when it holds one; otherwise
    /// `SEKIMORE_UPSTREAM_PROXY_*` or `config.yml`, as before 0.2.22.
    ///
    /// #205: `None` on the via-Squid route. The credential belongs to the *upstream* proxy, and
    /// Squid presents it there itself (`cache_peer ... login=`). Sending it to the local Squid,
    /// which asks for no authentication, would only put the upstream's password on a hop that has
    /// no use for it.
    pub fn credential(&self) -> Option<crate::proxy_credential::Credential> {
        if self.via_squid.is_some() {
            return None;
        }
        self.stored.get().or_else(|| {
            self.literal_username()
                .map(|u| (u, self.literal_password().unwrap_or_default()))
        })
    }

    /// #334: a field that is a `{name}` is a reference into the secret store, never the value itself.
    fn literal_username(&self) -> Option<String> {
        self.username
            .clone()
            .filter(|u| crate::proxy_credential::reference(Some(u)).is_none())
    }

    fn literal_password(&self) -> Option<String> {
        self.password
            .clone()
            .filter(|p| crate::proxy_credential::reference(Some(p)).is_none())
    }

    /// Where `credential()` comes from, for `check` and for the message when the proxy refuses it.
    pub fn credential_source(&self) -> &'static str {
        if self.stored.get().is_some() {
            "the secret store (sgw proxy-credential)"
        } else if self.literal_username().is_some() {
            "SEKIMORE_UPSTREAM_PROXY_* or config.yml"
        } else {
            "none"
        }
    }
}

fn resolve_proxy(p: &ProxyConfig) -> Result<Option<ProxySpec>, ConfigError> {
    if !p.enabled {
        return Ok(None);
    }
    let Some(hp) = p
        .upstream_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let url = if hp.contains("://") {
        hp.to_string()
    } else if p.upstream_proxy_tls {
        format!("https://{hp}")
    } else {
        format!("http://{hp}")
    };
    Url::parse(&url).map_err(|e| ConfigError::Invalid(format!("proxy.upstream_proxy: {e}")))?;
    let username = std::env::var("SEKIMORE_UPSTREAM_PROXY_USERNAME")
        .ok()
        .or_else(|| p.upstream_proxy_username.clone());
    let password = std::env::var("SEKIMORE_UPSTREAM_PROXY_PASSWORD")
        .ok()
        .or_else(|| p.upstream_proxy_password.clone());
    // #205: a TLS upstream proxy is reached through the local Squid, which speaks OpenSSL and has
    // the RSA key exchange rustls does not. Only when Squid is actually running -- `p.enabled` is
    // checked at the top of this function, and with it off there is nothing to go through, so the
    // relay keeps taking the TLS hop itself. A plain `http://` proxy never needed the detour.
    let via_squid = url.starts_with("https://").then_some(p.port);
    Ok(Some(ProxySpec {
        url,
        username,
        password,
        stored: Default::default(),
        via_squid,
        direct_egress: p.direct_egress,
    }))
}

/// The file layout under `state_dir`.
#[derive(Debug, Clone)]
pub struct Paths {
    pub state_dir: PathBuf,
    pub host_key: PathBuf,
    pub authorized_keys: PathBuf,
    pub known_hosts: PathBuf,
    pub tokens: PathBuf,
    pub upstream_token: PathBuf,
    pub audit: PathBuf,
    pub bootstrap_disabled: PathBuf,
    /// 0.2.15: the secret store, and the socket a person unlocks it through. Both live here
    /// because the dev container does not mount this volume — the agent must not be able to
    /// reach the unlock channel any more than it can reach the key
    pub secrets: PathBuf,
    pub control_sock: PathBuf,
}

impl Paths {
    pub fn under(dir: &Path) -> Self {
        Paths {
            state_dir: dir.to_path_buf(),
            host_key: dir.join("host_key"),
            authorized_keys: dir.join("authorized_keys"),
            known_hosts: dir.join("known_hosts"),
            tokens: dir.join("tokens.json"),
            upstream_token: dir.join("upstream_token"),
            audit: dir.join("audit.jsonl"),
            bootstrap_disabled: dir.join("bootstrap.disabled"),
            secrets: dir.join("secrets.db"),
            control_sock: dir.join("control.sock"),
        }
    }
}

/// A single upstream, that is one git-relay domain. Since 0.2.0 there can be more than one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// The domain DNS points at the relay: the name the agent writes in a URL, and the host prefix on a repo
    pub domain: String,
    /// The host of the upstream git / API
    pub host: String,
    /// The address on which the relay accepts SSH for this upstream
    pub listen: SocketAddr,
    pub upstream_ssh_port: u16,
    pub api_base: Url,
    pub graphql_base: Url,
    pub oauth_client_id: String,
    pub upstream_token: PathBuf,
    pub known_hosts: PathBuf,
    /// 0.2.1: `-o` options added to the upstream ssh (relay.ssh_options followed by handler.ssh_options)
    pub ssh_options: Vec<String>,
    /// 0.2.2: upload cap for the 443 passthrough (None = unlimited)
    pub max_upload: Option<u64>,
    pub is_default: bool,
}

/// 0.2.2: one destination of the 443 passthrough - a git-relay upstream or an https-relay domain. Selected by SNI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsTarget {
    pub domain: String,
    pub host: String,
    /// Upload cap (None = unlimited)
    pub max_upload: Option<u64>,
    pub kind: HandlerKind,
}

/// The resolved configuration the relay runs on.
///
/// `domain` / `upstream` / `api_base` / `graphql_base` / `paths` describe the **default upstream**, which keeps
/// them backward compatible with 0.1.x. Every upstream is in `upstreams`, the default one first.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// The domain DNS points at the relay, for the default upstream
    pub domain: String,
    /// The host of the upstream git / API, for the default upstream
    pub upstream: String,
    pub api_base: Url,
    pub graphql_base: Url,
    pub paths: Paths,
    pub proxy: Option<ProxySpec>,
    pub project: Project,
    pub relay: RelayConfig,
    /// 0.2.0: every upstream, the default one first
    pub upstreams: Vec<Upstream>,
    /// 0.2.2: the destinations of the 443 passthrough - git-relay upstreams plus https-relay, selected by SNI
    pub https_targets: Vec<HttpsTarget>,
}

impl Resolved {
    /// #334: the per-person values the config refers to (`{name}` in ssh_options, the proxy
    /// credential, the signing key's fingerprint and the command sidecars' credentials), each once.
    pub fn var_refs(&self) -> Vec<String> {
        self.var_refs_with(|_| true)
    }

    /// #894: the keys only optional sidecars (`relay.sidecars.<name>.optional`) refer to, each
    /// with the names of those sidecars. `sgw login` lets a person skip these, and `sgw check`
    /// only warns of them. A key anything else refers to as well — an ssh option, the proxy
    /// credential, the signing key, a sidecar that is not optional — is not one of them.
    pub fn optional_var_refs(&self) -> BTreeMap<String, Vec<String>> {
        let needed = self.var_refs_with(|s| !s.optional);
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, s) in self.relay.sidecars.iter().filter(|(_, s)| s.optional) {
            for k in s.credential_refs() {
                if !needed.contains(&k) {
                    let names = out.entry(k).or_default();
                    if !names.contains(name) {
                        names.push(name.clone());
                    }
                }
            }
        }
        out
    }

    /// [`Self::var_refs`], with only the sidecars `sidecar` takes.
    fn var_refs_with(&self, sidecar: impl Fn(&SidecarConfig) -> bool) -> Vec<String> {
        let mut out = crate::vars::refs(self.upstreams.iter().flat_map(|u| u.ssh_options.iter()));
        // and the proxy credential's, when `upstream_proxy_username` / `_password` name one
        if let Some(px) = &self.proxy {
            for f in [px.username.as_deref(), px.password.as_deref()] {
                if let Some(k) = crate::proxy_credential::reference(f) {
                    if !out.contains(&k) {
                        out.push(k);
                    }
                }
            }
        }
        // #859: and the signing key's fingerprint, when it is one
        if let Some(k) = self
            .relay
            .signing_key
            .as_ref()
            .and_then(SigningKeyConfig::fingerprint_var)
        {
            if !out.contains(&k) {
                out.push(k);
            }
        }
        // #366: and every command sidecar's credentials
        for s in self.relay.sidecars.values().filter(|s| sidecar(s)) {
            for k in s.credential_refs() {
                if !out.contains(&k) {
                    out.push(k);
                }
            }
        }
        out
    }

    pub fn default_upstream(&self) -> &Upstream {
        &self.upstreams[0]
    }
    /// Looks up an upstream by domain name or by upstream hostname.
    pub fn upstream_named(&self, name: &str) -> Option<&Upstream> {
        let want = name.trim().trim_end_matches('.').to_ascii_lowercase();
        self.upstreams
            .iter()
            .find(|u| u.domain == want || u.host == want)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Action, Resource};

    const WITH: &str = include_str!("../tests/fixtures/config_with_relay.yml");
    const WITHOUT: &str = include_str!("../tests/fixtures/config_without_relay.yml");
    const SAMPLE: &str = include_str!("../../config/config.sample.yml");

    /// #212: the relay reads `proxy.direct_egress` so `check` can say which traffic uses the
    /// upstream. The Python gateway owns the behaviour; this only has to agree on the spelling.
    #[test]
    fn direct_egress_mirrors_the_python_side() {
        let base = "proxy:\n  enabled: true\n  upstream_proxy: proxy.corp:8080\n";

        // Absent: allow, which is what every version before this one did.
        let d = p(base).unwrap();
        assert_eq!(d.gateway.proxy.direct_egress, DirectEgress::Allow);
        assert_eq!(
            resolve_proxy(&d.gateway.proxy)
                .unwrap()
                .unwrap()
                .direct_egress,
            DirectEgress::Allow
        );

        let d = p(&format!("{base}  direct_egress: deny\n")).unwrap();
        assert_eq!(d.gateway.proxy.direct_egress, DirectEgress::Deny);
        assert_eq!(
            resolve_proxy(&d.gateway.proxy)
                .unwrap()
                .unwrap()
                .direct_egress,
            DirectEgress::Deny
        );

        // An unknown word is refused rather than read as allow: a typo must not quietly
        // reopen the direct path.
        assert!(p(&format!("{base}  direct_egress: sometimes\n")).is_err());

        // `no_proxy` is read here only so nothing trips over it; the list itself is the Web
        // UI's to serve.
        let d = p(&format!("{base}  no_proxy: ['.test']\n")).unwrap();
        assert_eq!(d.gateway.proxy.no_proxy, vec![".test".to_string()]);
    }

    fn p(text: &str) -> Result<Loaded, ConfigError> {
        parse(Path::new("test.yml"), text)
    }

    /// #329: a sidecar is checked where it is written: a relay that does not exist, a socket path
    /// that depends on the working directory, a resource with no such name or an upstream that is
    /// not a git-relay domain each stop the config from loading.
    #[test]
    fn a_sidecar_is_checked_where_it_is_written() {
        let body = |sidecar: &str| {
            format!(
                "domain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  project:\n    name: case-sidecar\n    repos:\n      - {{ name: Org/App, mode: read-write }}\n  sidecars:\n{sidecar}"
            )
        };
        let ok = p(&body(
            "    github: { socket: /run/sekimore/github.sock, resources: [pr, issue], upstreams: [github.com] }\n",
        ))
        .unwrap()
        .resolve()
        .unwrap();
        let s = &ok.relay.sidecars["github"];
        assert!(s.serves("github.com") && s.serves("GitHub.com"));
        assert!(!s.serves("ghe.example.com"));

        for (sidecar, says) in [
            (
                "    gitlab: { socket: /run/sekimore/gitlab.sock, resources: [pr] }\n",
                "is the gateway's own",
            ),
            (
                "    github: { socket: run/github.sock, resources: [pr] }\n",
                "absolute path",
            ),
            (
                "    github: { socket: /run/sekimore/github.sock, resources: [] }\n",
                "resources is empty",
            ),
            (
                "    github: { socket: /run/sekimore/github.sock, resources: [pr, s3] }\n",
                "unknown resource",
            ),
            (
                "    github: { socket: /run/sekimore/github.sock, resources: [pr], upstreams: [evil.example.com] }\n",
                "not a git-relay domain",
            ),
        ] {
            let e = p(&body(sidecar))
                .unwrap()
                .resolve()
                .unwrap_err()
                .to_string();
            assert!(e.contains(says), "{sidecar}: {e}");
        }
    }

    /// #894: `optional: true` on a command sidecar makes the credentials it alone refers to ones
    /// a person may leave without a value. One a sidecar that is not optional (or anything else)
    /// also refers to stays needed. Misspelt, it is refused on a sidecar of one's own and taken as
    /// a plugin's own setting (held to its schema when it connects), which leaves it needed; on a
    /// forge relay it is refused.
    #[test]
    fn an_optional_sidecar_s_credentials_may_go_without_a_value() {
        let body = |sidecars: &str| {
            format!(
                "allow_domains: [github.com, jira.example.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\n  jira.example.com: {{ handler: https-relay }}\nrelay:\n  project:\n    name: x\n  sidecars:\n{sidecars}"
            )
        };
        let notes = "    notes: { socket: /run/s/notes.sock, resources: [notes], credentials: { api_key: \"{notes/key}\", common: \"{shared/key}\" } }\n";
        let wiki = "    wiki: { socket: /run/s/wiki.sock, resources: [wiki], optional: true, credentials: { api_key: \"{wiki/key}\", common: \"{shared/key}\" } }\n";
        let wiki2 = "    wiki2: { socket: /run/s/wiki2.sock, resources: [wiki2], optional: true, credentials: { api_key: \"{wiki/key}\" } }\n";
        let r = p(&body(&format!("{notes}{wiki}{wiki2}")))
            .unwrap()
            .resolve()
            .unwrap();
        assert!(r.relay.sidecars["wiki"].optional && !r.relay.sidecars["notes"].optional);
        assert_eq!(
            r.var_refs(),
            vec!["notes/key", "shared/key", "wiki/key"],
            "every key is still read and listed"
        );
        assert_eq!(
            r.optional_var_refs(),
            BTreeMap::from([(
                "wiki/key".to_string(),
                vec!["wiki".to_string(), "wiki2".to_string()]
            )])
        );
        // alone, the shared key is optional too
        let r = p(&body(wiki)).unwrap().resolve().unwrap();
        assert_eq!(
            r.optional_var_refs().keys().collect::<Vec<_>>(),
            ["shared/key", "wiki/key"]
        );
        // `optional: false`, or not written: needed
        let r = p(&body(&wiki.replace("optional: true", "optional: false")))
            .unwrap()
            .resolve()
            .unwrap();
        assert!(r.optional_var_refs().is_empty());

        // misspelt on a sidecar of one's own: refused, naming the key
        let e = p(&body(&wiki.replace("optional:", "optinal:")))
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("relay.sidecars.wiki: unknown field `optinal`")
                && e.contains("credentials, optional, builtin"),
            "{e}"
        );
        // misspelt on a plugin: its own setting, so the credential stays needed
        let jira = "    jira: { plugin: jira, host: jira.example.com, deployment: datacenter, optinal: true, credentials: { token: \"{jira/token}\" } }\n";
        let r = p(&body(jira)).unwrap().resolve().unwrap();
        assert!(!r.relay.sidecars["jira"].optional);
        assert!(r.relay.sidecars["jira"].extra.contains_key("optinal"));
        assert!(r.optional_var_refs().is_empty());
        assert!(!r.relay.sidecars["jira"]
            .plugin_settings()
            .contains_key("optional"));
        // spelt right on a plugin: the gateway's, never sent to the plugin as a setting
        let r = p(&body(&jira.replace("optinal:", "optional:")))
            .unwrap()
            .resolve()
            .unwrap();
        assert!(r.relay.sidecars["jira"].optional);
        assert!(!r.relay.sidecars["jira"]
            .plugin_settings()
            .contains_key("optional"));
        assert_eq!(
            r.optional_var_refs().keys().collect::<Vec<_>>(),
            ["jira/token"]
        );
        // not a boolean
        assert!(p(&body(
            &wiki.replace("optional: true", "optional: sometimes")
        ))
        .is_err());
        // a forge relay has no credentials of its own to go without
        let e = p(&body(
            "    github: { socket: /run/s/github.sock, resources: [pr], optional: true }\n",
        ))
        .unwrap()
        .resolve()
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("relay.sidecars.github: optional is for a command sidecar"),
            "{e}"
        );
    }

    /// #902: Basic auth for a proxy in front of a built-in's site: both credentials or neither,
    /// references like the rest (so `sgw login` asks for them), on a kind that reaches a service
    /// and does not need `Authorization` for its own credential.
    #[test]
    fn basic_auth_is_a_pair_on_a_kind_that_can_send_it() {
        let body = |sidecars: &str| {
            format!(
                "allow_domains: [github.com, redmine.example.com, jira.example.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\n  redmine.example.com: {{ handler: https-relay }}\n  jira.example.com: {{ handler: https-relay }}\nrelay:\n  project:\n    name: x\n  sidecars:\n{sidecars}"
            )
        };
        let err = |sidecars: &str| {
            p(&body(sidecars))
                .and_then(|c| c.resolve())
                .unwrap_err()
                .to_string()
        };
        let redmine = "    redmine: { plugin: redmine, host: redmine.example.com, credentials: { api_key: \"{redmine/api_key}\", basic_username: \"{redmine/basic_username}\", basic_password: \"{redmine/basic_password}\" } }\n";
        let r = p(&body(redmine)).unwrap().resolve().unwrap();
        assert_eq!(
            r.var_refs(),
            vec![
                "redmine/api_key",
                "redmine/basic_password",
                "redmine/basic_username"
            ]
        );
        // one of the two
        let e = err(&redmine.replace(", basic_password: \"{redmine/basic_password}\"", ""));
        assert!(
            e.contains(
                "relay.sidecars.redmine: credentials.basic_username and basic_password go together"
            ) && e.contains("lists only basic_username"),
            "{e}"
        );
        // a value, not a reference
        let e = err(&redmine.replace("\"{redmine/basic_password}\"", "hunter2"));
        assert!(
            e.contains("credentials.basic_password must be a reference to the secret store"),
            "{e}"
        );
        // Jira and Confluence send their own credential in Authorization
        for (kind, d, cred) in [
            ("jira", "datacenter", "token"),
            ("jira", "cloud", "api_token: \"{j/t}\", email"),
            ("confluence", "datacenter", "token"),
        ] {
            let e = err(&format!(
                "    {kind}: {{ plugin: {kind}, host: jira.example.com, deployment: {d}, credentials: {{ {cred}: \"{{j/x}}\", basic_username: \"{{j/u}}\", basic_password: \"{{j/p}}\" }} }}\n"
            ));
            assert!(
                e.contains(&format!(
                    "relay.sidecars.{kind}: credentials.basic_username and basic_password cannot be set: "
                )) && e.contains("Authorization"),
                "{kind} {d}: {e}"
            );
        }
        // a kind that reaches no service
        let e = err("    echo: { builtin: echo, socket: /run/s/echo.sock, resources: [echo], credentials: { basic_username: \"{e/u}\", basic_password: \"{e/p}\" } }\n");
        assert!(e.contains("builtin echo reaches none"), "{e}");
    }

    /// #366: a command sidecar names resources of its own and takes its credentials from the
    /// secret store; its permissions are the project's alone.
    #[test]
    fn a_command_sidecar_and_its_permissions_are_checked_where_they_are_written() {
        let body = |sidecars: &str, permissions: &str, repo: &str| {
            format!(
                "domain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  project:\n    name: case-cmd\n    permissions: {permissions}\n    repos:\n      - {{ name: Org/App, mode: read-write{repo} }}\n  sidecars:\n{sidecars}"
            )
        };
        let notes = "    notes: { socket: /run/sekimore/notes.sock, resources: [notes], credentials: { api_key: \"{notes/api_key}\" } }\n";
        let ok = p(&body(notes, "[pr:create, notes:read, notes:write]", ""))
            .unwrap()
            .resolve()
            .unwrap();
        let granted = ok.project.granted_commands();
        assert_eq!(granted, vec!["notes:read", "notes:write"]);
        assert_eq!(
            ok.project.granted(),
            vec!["pr:create"],
            "a sidecar's keys are not the repos'"
        );
        assert!(ok.project.authorize_command("notes:write").is_ok());
        assert!(ok.project.authorize_command("notes:delete").is_err());
        assert_eq!(ok.var_refs(), vec!["notes/api_key"]);
        let denied = p(&body(
            notes,
            "{ allow: [notes:read], deny: [notes:read] }",
            "",
        ))
        .unwrap()
        .resolve()
        .unwrap();
        assert!(denied.project.authorize_command("notes:read").is_err());

        for (sidecars, permissions, repo, says) in [
            (
                "    notes: { socket: /run/sekimore/notes.sock, resources: [pr] }\n",
                "[]",
                "",
                "is the gateway's own",
            ),
            (
                "    notes: { socket: /run/sekimore/notes.sock, resources: [notes], credentials: { api_key: k-123 } }\n",
                "[]",
                "",
                "must be a reference to the secret store",
            ),
            (
                "    notes: { socket: /run/sekimore/notes.sock, resources: [notes], upstreams: [github.com] }\n",
                "[]",
                "",
                "upstreams is for a forge relay",
            ),
            (
                "    Notes: { socket: /run/sekimore/notes.sock, resources: [notes] }\n",
                "[]",
                "",
                "not a usable name",
            ),
            (
                "    notes: { socket: /run/sekimore/notes.sock, resources: [notes] }\n    memo: { socket: /run/sekimore/memo.sock, resources: [notes] }\n",
                "[]",
                "",
                "claimed by both",
            ),
            (
                "    pr: { socket: /run/sekimore/pr.sock, resources: [notes] }\n",
                "[]",
                "",
                "is an sgw-agent command already",
            ),
            (notes, "[notes:Read]", "", "the action must be"),
            (notes, "[]", ", permissions: [notes:read]", "project.permissions only"),
            ("", "[s3:read]", "", "unknown resource"),
        ] {
            let e = p(&body(sidecars, permissions, repo))
                .and_then(|l| l.resolve())
                .unwrap_err()
                .to_string();
            assert!(e.contains(says), "{sidecars} {permissions} {repo}: {e}");
        }
    }

    /// #158: a template that would put an unsubstituted placeholder into a branch name is
    /// refused where the person who wrote it is still looking, not at the first push.
    #[test]
    fn a_bad_branch_template_stops_the_config_from_loading() {
        let body = |branch: &str| {
            format!(
                r#"
domain_handlers:
  github.com: {{ handler: github }}
relay:
  project:
    name: case-branch
{branch}
    repos:
      - {{ name: Org/App, mode: read-write, bases: [main] }}
"#
            )
        };
        let ok = p(&body(
            "    branch: { template: \"agent/{base}-{sha}\", on_exists: update }",
        ))
        .expect("a good template parses")
        .resolve()
        .expect("and resolves");
        assert_eq!(ok.relay.project.branch.template, "agent/{base}-{sha}");
        assert_eq!(ok.relay.project.branch.on_exists, OnExists::Update);

        for bad in [
            "    branch: { template: \"x/{nope}\" }",
            "    branch: { template: \"x/{branch\" }",
            "    branch: { template: \"x/fixed\" }",
        ] {
            assert!(
                p(&body(bad)).and_then(|l| l.resolve()).is_err(),
                "should reject {bad}"
            );
        }

        // Omitting the block keeps what the relay did before it was configurable
        let none = p(&body("")).expect("no branch block").resolve().unwrap();
        assert_eq!(none.relay.project.branch, BranchConfig::default());
    }

    /// 0.2.7: a Projects v2 board is written the way its URL reads, because the node id the API
    /// wants appears nowhere a person can copy it from.
    /// #277: a board may carry its own permissions delta, project:* keys only.
    #[test]
    fn a_board_may_carry_a_permissions_delta_of_project_keys_only() {
        let body = |boards: &str| {
            format!(
                r#"
domain_handlers:
  github.com: {{ handler: github }}
relay:
  project:
    name: case-a
    permissions: [project:read]
    boards:
{boards}
    repos:
      - {{ name: Org/App, mode: read-write, bases: [main] }}
"#
            )
        };
        let ok = p(&body(
            "      - { org: acme, number: 3, permissions: [project:update_item] }\n      - { user: someone, number: 1, permissions: { deny: [project:read] } }\n      - { user: someone, number: 5 }",
        ))
        .expect("a list and allow/deny both parse")
        .resolve()
        .expect("and resolve");
        let anchor = &ok.project.repos[0];
        assert_eq!(
            ok.project
                .allowed_board_keys(anchor, "orgs/acme/projects/3"),
            vec!["project:read", "project:update_item"]
        );
        assert_eq!(
            ok.project
                .allowed_board_keys(anchor, "users/someone/projects/1"),
            Vec::<String>::new()
        );
        // no delta: the anchor's effective set, and no BoardPolicy entry
        assert_eq!(
            ok.project
                .allowed_board_keys(anchor, "users/someone/projects/5"),
            vec!["project:read"]
        );
        assert_eq!(ok.project.boards.len(), 2);
        // a key that is not project:* is a mistake found at start-up, with the board named
        let err = p(&body(
            "      - { org: acme, number: 3, permissions: [pr:merge] }",
        ))
        .expect("parses")
        .resolve()
        .expect_err("pr:merge on a board is refused");
        let text = format!("{err}");
        assert!(
            text.contains("orgs/acme/projects/3") && text.contains("pr:merge"),
            "{text}"
        );
    }

    /// #291: a board names its upstream, which has to be one of the gateway's git-relay domains.
    #[test]
    fn a_board_may_name_its_upstream_and_only_a_git_relay_domain_will_do() {
        let body = |boards: &str| {
            format!(
                r#"
domain_handlers:
  github.com: {{ handler: git-relay }}
  ghe.example.com: {{ handler: git-relay, ssh_port: 2222 }}
relay:
  project:
    name: case-b
    permissions: [project:read]
    boards:
{boards}
    repos:
      - {{ name: Org/App, mode: read-write, bases: [main] }}
"#
            )
        };
        let ok = p(&body(
            "      - { org: acme, number: 1, upstream: ghe.example.com }\n      - { org: acme, number: 3 }",
        ))
        .expect("parses")
        .resolve()
        .expect("a git-relay domain resolves");
        assert_eq!(
            ok.relay.project.boards[0].upstream.as_deref(),
            Some("ghe.example.com")
        );
        assert_eq!(
            ok.relay.project.boards[1].upstream, None,
            "the default upstream"
        );
        // a domain the gateway does not relay is a mistake found at start-up, with the board named
        let err = p(&body(
            "      - { org: acme, number: 1, upstream: gitlab.example.com }",
        ))
        .expect("parses")
        .resolve()
        .expect_err("not a git-relay domain");
        let text = format!("{err}");
        assert!(
            text.contains("orgs/acme/projects/1") && text.contains("gitlab.example.com"),
            "{text}"
        );
    }

    #[test]
    fn project_boards_are_written_as_owner_and_number() {
        let body = |boards: &str| {
            format!(
                r#"
domain_handlers:
  github.com: {{ handler: github }}
relay:
  project:
    name: case-a
    permissions: [project:read]
    boards:
{boards}
    repos:
      - {{ name: Org/App, mode: read-write, bases: [main] }}
"#
            )
        };
        let ok = p(&body(
            "      - { org: acme, number: 3 }\n      - { user: someone, number: 1 }",
        ))
        .expect("org and user forms must parse")
        .resolve()
        .expect("and resolve");
        assert_eq!(ok.relay.project.boards.len(), 2);
        assert_eq!(ok.relay.project.boards[0].label(), "orgs/acme/projects/3");
        assert_eq!(
            ok.relay.project.boards[1].label(),
            "users/someone/projects/1"
        );
        let commented = p(&body(
            "      - { org: acme, number: 3, comment: \"releases: 0.2.x / 0.3.0\" }",
        ))
        .expect("a comment must parse")
        .resolve()
        .expect("and resolve");
        assert_eq!(
            commented.relay.project.boards[0].comment.as_deref(),
            Some("releases: 0.2.x / 0.3.0")
        );

        // Both owners, or neither, is a mistake worth catching at startup rather than at use
        for bad in [
            "      - { org: acme, user: someone, number: 3 }",
            "      - { number: 3 }",
            "      - { org: acme, number: 0 }",
            "      - { org: acme, number: 3, comment: \"two\\nlines\" }",
        ] {
            assert!(
                p(&body(bad)).and_then(|l| l.resolve()).is_err(),
                "should reject {bad}"
            );
        }

        // Omitting boards is allowed by the parser; the refusal happens at request time
        let none = p(&body("      []"))
            .expect("empty list parses")
            .resolve()
            .unwrap();
        assert!(none.relay.project.boards.is_empty());
    }

    /// 0.2.6 renamed the handler to `github`. A config written for 0.1.x keeps working, and the two
    /// spellings resolve identically, so nobody has to touch a running configuration.
    #[test]
    fn the_original_git_relay_handler_name_still_works() {
        let body = |handler: &str| {
            format!(
                r#"
domain_handlers:
  github.com: {{ handler: {handler} }}
relay:
  project:
    name: case-a
    permissions: [pr:create]
    repos:
      - {{ name: Org/App, mode: read-write, bases: [main] }}
"#
            )
        };
        let old = p(&body("git-relay")).expect("git-relay must still parse");
        let new = p(&body("github")).expect("github must parse");
        assert_eq!(old.needs_relay().unwrap(), new.needs_relay().unwrap());
        let (ro, rn) = (old.resolve().unwrap(), new.resolve().unwrap());
        assert_eq!(ro.upstreams.len(), 1);
        assert_eq!(ro.upstreams[0].domain, rn.upstreams[0].domain);
        assert_eq!(ro.upstreams[0].host, rn.upstreams[0].host);
        assert_eq!(ro.https_targets.len(), rn.https_targets.len());

        // The two spellings may be mixed across domains
        let mixed = p(r#"
domain_handlers:
  github.com: { handler: git-relay }
  ghe.example.com: { handler: github, ssh_port: 2222 }
relay:
  project:
    name: case-a
    permissions: [pr:create]
    repos:
      - { name: github.com/Org/App, mode: read-write, bases: [main] }
"#)
        .expect("a mix of both names must parse");
        assert_eq!(mixed.resolve().unwrap().upstreams.len(), 2);
    }

    /// #549: a glob in `bases` loads as written and reaches `allows_base`. Like `push` and
    /// `tags`, an entry is not checked for shape when the configuration loads.
    #[test]
    fn a_bases_glob_loads_as_written() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
relay:
  project:
    name: case-a
    repos:
      - { name: Org/App, mode: read-write, bases: [main, "feat/*", "release-?"] }
"#;
        let r = p(text).unwrap().resolve().unwrap();
        let app = r.project.find_repo("Org/App").unwrap();
        assert_eq!(app.bases, vec!["main", "feat/*", "release-?"]);
        assert!(app.allows_base("feat/login") && app.allows_base("release-2"));
        assert!(!app.allows_base("feature/login") && !app.allows_base("release-10"));
    }

    #[test]
    fn per_repo_permissions_tags_delete_and_legacy_allow_tags() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
relay:
  allow_tags: true
  project:
    name: case-a
    permissions: { allow: [pr:create, ci:read], deny: [issue:label] }
    repos:
      - { name: Org/App, mode: read-write, bases: [main], tags: ["v*"] }
      - { name: Org/Lib, mode: read-only, permissions: { allow: [pr:merge], deny: [ci:read] }, delete: true }
      - { name: Org/Old, mode: read-only, permissions: [pr:read] }
"#;
        let r = p(text).unwrap().resolve().unwrap();
        assert_eq!(r.project.granted(), vec!["ci:read", "pr:create"]);
        assert_eq!(r.project.denied(), vec!["issue:label"]);
        let app = r.project.find_repo("Org/App").unwrap();
        assert_eq!(app.tags, vec!["v*"]);
        assert!(!app.delete);
        let lib = r.project.find_repo("Org/Lib").unwrap();
        // the old relay.allow_tags: true folds into the defaults as ["*"] when project.tags is empty
        assert_eq!(lib.tags, vec!["*"]);
        assert!(lib.delete);
        assert_eq!(r.project.effective_keys(lib), vec!["pr:create", "pr:merge"]);
        let old = r.project.find_repo("Org/Old").unwrap();
        assert_eq!(
            r.project.effective_keys(old),
            vec!["ci:read", "pr:create", "pr:read"]
        );
        // the default push glob is sekimore/*
        assert_eq!(old.push, vec!["sekimore/*"]);
        // permissions written as a plain list still work as before
        let text2 = "domain_handlers:\n  github.com: { handler: git-relay }\nrelay:\n  project: { name: x, permissions: [pr:create] }\n";
        assert_eq!(
            p(text2).unwrap().resolve().unwrap().project.granted(),
            vec!["pr:create"]
        );
        // a typo in a repo's permissions is a startup error
        let text3 = "domain_handlers:\n  github.com: { handler: git-relay }\nrelay:\n  project:\n    name: x\n    repos: [{ name: Org/A, mode: read-only, permissions: [pr:delete] }]\n";
        assert!(p(text3).unwrap().resolve().is_err());
    }

    #[test]
    fn existing_configs_need_no_relay() {
        assert!(!p(WITHOUT).unwrap().needs_relay().unwrap());
        assert!(!p(SAMPLE).unwrap().needs_relay().unwrap());
        assert!(!p("").unwrap().needs_relay().unwrap());
        assert!(p(WITHOUT).unwrap().resolve().is_err());
    }

    #[test]
    fn fixture_with_relay_resolves() {
        let l = p(WITH).unwrap();
        assert!(l.needs_relay().unwrap());
        assert_eq!(l.git_relay_domains(), vec!["github.com".to_string()]);
        assert_eq!(l.handlers()["telemetry.example.com"], HandlerKind::Deny);
        assert_eq!(l.handlers()["static.example.com"], HandlerKind::Splice);
        let r = l.resolve().unwrap();
        assert_eq!(r.upstream, "github.com");
        assert_eq!(r.api_base.as_str(), "https://api.github.com/");
        assert_eq!(r.graphql_base.as_str(), "https://api.github.com/graphql");
        assert_eq!(r.relay.ssh_listen.port(), 22);
        assert_eq!(r.relay.api_listen.port(), 8420);
        assert_eq!(r.relay.https, HttpsMode::Passthrough);
        assert_eq!(r.relay.https_max_upload_bytes, 1024 * 1024);
        assert_eq!(r.https_targets.len(), 1);
        assert_eq!(r.https_targets[0].max_upload, Some(1024 * 1024));
        assert_eq!(r.relay.bootstrap, BootstrapMode::Auto);
        assert_eq!(r.relay.token_ttl, Duration::from_secs(12 * 3600));
        assert_eq!(r.project.name, "case-a");
        assert_eq!(r.project.repos.len(), 2);
        assert_eq!(
            r.project.granted(),
            vec!["issue:create", "pr:create", "project:read"]
        );
        assert_eq!(r.paths.tokens, PathBuf::from("/data/relay/tokens.json"));
        assert!(r.proxy.is_none());
        // 0.2.0: a single upstream gives one entry in upstreams, matching the 0.1.x fields
        assert_eq!(r.upstreams.len(), 1);
        let u = r.default_upstream();
        assert_eq!(
            (u.domain.as_str(), u.host.as_str()),
            ("github.com", "github.com")
        );
        assert_eq!(u.listen, r.relay.ssh_listen);
        assert_eq!(u.upstream_token, r.paths.upstream_token);
        assert_eq!(u.known_hosts, r.paths.known_hosts);
        assert_eq!(u.api_base, r.api_base);
        assert!(r.project.repos.iter().all(|rp| rp.host == "github.com"));
    }

    #[test]
    fn ghes_upstream_derives_api_bases() {
        let text = "domain_handlers:\n  ghe.example.co.jp: { handler: git-relay }\nrelay:\n  project: { name: x }\n";
        let r = p(text).unwrap().resolve().unwrap();
        assert_eq!(r.upstream, "ghe.example.co.jp");
        assert_eq!(r.api_base.as_str(), "https://ghe.example.co.jp/api/v3");
        assert_eq!(
            r.graphql_base.as_str(),
            "https://ghe.example.co.jp/api/graphql"
        );
    }

    #[test]
    fn two_git_relay_domains_without_ports_is_an_error_with_explanation() {
        let text = "domain_handlers:\n  github.com: { handler: git-relay }\n  ghe.example.com: { handler: git-relay }\nrelay:\n  project: { name: x }\n";
        let err = p(text).unwrap().needs_relay().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("2 git-relay entries without ssh_port"),
            "{msg}"
        );
        assert!(msg.contains("needs its own ssh_port"), "{msg}");
        // spelling out the same port is rejected too
        let text = "domain_handlers:\n  github.com: { handler: git-relay }\n  ghe.example.com: { handler: git-relay, ssh_port: 22 }\nrelay:\n  project: { name: x }\n";
        let msg = p(text).unwrap().needs_relay().unwrap_err().to_string();
        assert!(msg.contains("both listen on ssh port 22"), "{msg}");
    }

    #[test]
    fn multiple_upstreams_are_split_by_port() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
  ghe.example.com: { handler: git-relay, ssh_port: 2222, oauth_client_id: abc123 }
relay:
  project:
    name: x
    repos:
      - { name: Org/App, mode: read-write, bases: [main] }
      - { name: ghe.example.com/Corp/Internal, mode: read-write, bases: [main] }
      - { name: Org/App, mode: read-only }   # DUP
"#;
        // the third entry duplicates Org/App on github.com, so it is a startup error
        assert!(p(text).unwrap().resolve().is_err());
        let text = text.replace("      - { name: Org/App, mode: read-only }   # DUP\n", "");
        let l = p(&text).unwrap();
        assert!(l.needs_relay().unwrap());
        let r = l.resolve().unwrap();
        // the default upstream is github.com, the one without an ssh_port; the 0.1.x fields still point at it
        assert_eq!(r.domain, "github.com");
        assert_eq!(r.upstream, "github.com");
        assert_eq!(r.api_base.as_str(), "https://api.github.com/");
        assert_eq!(r.upstreams.len(), 2);
        let gh = &r.upstreams[0];
        let ghe = &r.upstreams[1];
        assert!(gh.is_default && !ghe.is_default);
        assert_eq!(gh.listen.port(), 22);
        assert_eq!(
            gh.upstream_token,
            PathBuf::from("/data/relay/upstream_token")
        );
        assert_eq!(gh.known_hosts, PathBuf::from("/data/relay/known_hosts"));
        assert_eq!(ghe.domain, "ghe.example.com");
        assert_eq!(ghe.host, "ghe.example.com");
        assert_eq!(ghe.listen.port(), 2222);
        assert_eq!(ghe.api_base.as_str(), "https://ghe.example.com/api/v3");
        assert_eq!(ghe.oauth_client_id, "abc123");
        assert_eq!(
            ghe.upstream_token,
            PathBuf::from("/data/relay/upstreams/ghe.example.com/upstream_token")
        );
        assert_eq!(
            ghe.known_hosts,
            PathBuf::from("/data/relay/upstreams/ghe.example.com/known_hosts")
        );
        assert_eq!(
            r.upstream_named("GHE.example.com").map(|u| u.listen.port()),
            Some(2222)
        );
        // the repo's host
        let app = r.project.find_repo("Org/App").unwrap();
        assert_eq!(app.host, "github.com");
        let internal = r
            .project
            .find_repo("ghe.example.com/Corp/Internal")
            .unwrap();
        assert_eq!(internal.host, "ghe.example.com");
        assert_eq!(internal.full_name, "Corp/Internal");
        // a unique name resolves without a host; on the SSH path, where the upstream is fixed, the other upstream is invisible
        assert!(r.project.find_repo("Corp/Internal").is_ok());
        assert!(r
            .project
            .find_repo_on("github.com", "Corp/Internal")
            .is_err());
        assert!(r
            .project
            .find_repo_on("ghe.example.com", "Corp/Internal")
            .is_ok());
        assert!(r
            .project
            .find_repo_on("ghe.example.com", "Org/App")
            .is_err());
        // an unknown host is a startup error
        let bad = "domain_handlers:\n  github.com: { handler: git-relay }\nrelay:\n  project:\n    name: x\n    repos: [{ name: other.example.com/Org/A, mode: read-only }]\n";
        assert!(matches!(
            p(bad).unwrap().resolve(),
            Err(ConfigError::Invalid(_))
        ));
    }

    /// #59: `relay.signing_key` and the shape of a fingerprint it accepts.
    #[test]
    fn a_signing_key_takes_its_defaults_and_refuses_a_fingerprint_that_is_not_one() {
        let with = |body: &str| {
            format!(
                "domain_handlers:\n  github.com: {{ handler: git-relay }}\nrelay:\n  signing_key:\n{body}  project:\n    name: x\n    repos: [{{ name: Org/App, mode: read-write }}]\n"
            )
        };
        let good = "    fingerprint: \"SHA256:jKUukqk9WD+ycgT05yemhOEOxL4M5i+0l4Ibm7ZMqnw\"\n";
        let sk = p(&with(good))
            .unwrap()
            .resolve()
            .unwrap()
            .relay
            .signing_key
            .unwrap();
        assert_eq!(sk.source, SigningKeySource::Agent);
        assert_eq!(sk.namespace, "git");
        assert_eq!(sk.timeout, Duration::from_secs(15));
        assert_eq!(sk.socket, PathBuf::from("/run/sekimore/signing-agent.sock"));
        assert_eq!(sk.socket_uid(), 1000);
        assert!(sk.follows_dev_uid());
        // Omitting the section entirely is the old behaviour, not an error
        let none = "domain_handlers:\n  github.com: { handler: git-relay }\nrelay:\n  project:\n    name: x\n    repos: [{ name: Org/App, mode: read-write }]\n";
        assert!(p(none)
            .unwrap()
            .resolve()
            .unwrap()
            .relay
            .signing_key
            .is_none());

        // Every one of these is a fingerprint-shaped value that is not one. The truncated forms
        // matter most: a prefix match would accept a key the operator never chose.
        let bad = [
            (
                "    fingerprint: \"jKUukqk9WD+ycgT05yemhOEOxL4M5i+0l4Ibm7ZMqnw\"\n",
                "SHA256:",
            ),
            (
                "    fingerprint: \"SHA256:jKUukqk9WD+ycgT05yemhOEOxL4M5i\"\n",
                "43 characters",
            ),
            (
                "    fingerprint: \"SHA256:jKUukqk9WD+ycgT05yemhOEOxL4M5i+0l4Ibm7ZMqnw=\"\n",
                "43 characters",
            ),
            (
                "    fingerprint: \"MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48\"\n",
                "SHA256:",
            ),
            (
                "    fingerprint: \"SHA256:jKUukqk9WD+ycgT05yemhOEOxL4M5i+0l4Ibm7ZMqn!\"\n",
                "43 characters",
            ),
        ];
        for (line, want) in bad {
            let e = p(&with(line)).unwrap().resolve().unwrap_err().to_string();
            assert!(e.contains(want), "{line}: {e}");
        }
        // `store` parses (so adding it later is not a parse break) and is refused with the reason
        let e = p(&with(&format!("    source: store\n{good}")))
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(e.contains("not implemented yet"), "{e}");
        // and the rest of the validation
        for (line, want) in [
            ("    namespace: \"\"\n", "printable ASCII"),
            ("    namespace: \"git commit\"\n", "printable ASCII"),
            ("    socket: run/signing.sock\n", "absolute path"),
            ("    timeout: 0s\n", "greater than zero"),
        ] {
            let e = p(&with(&format!("{good}{line}")))
                .unwrap()
                .resolve()
                .unwrap_err()
                .to_string();
            assert!(e.contains(want), "{line}: {e}");
        }
        // A typo under signing_key is an error, like everywhere else under relay:
        assert!(p(&with(&format!("{good}    fingerprints: x\n")))
            .unwrap_err()
            .to_string()
            .contains("fingerprints"));
        // needs-relay has to refuse the same configuration `serve` would, or the gateway comes up
        // and only the relay's log knows
        assert!(p(&with(&format!("    source: store\n{good}")))
            .unwrap()
            .needs_relay()
            .is_err());
    }

    /// #859: the fingerprint may be one `{name}`, a per-person value; it is then a reference
    /// like any other, and nothing that only contains a `{name}` is accepted.
    #[test]
    fn a_signing_key_fingerprint_may_be_one_per_person_value() {
        let with = |fp: &str| {
            format!(
                "domain_handlers:\n  github.com: {{ handler: git-relay }}\nrelay:\n  signing_key:\n    fingerprint: \"{fp}\"\n  project:\n    name: x\n    repos: [{{ name: Org/App, mode: read-write }}]\n"
            )
        };
        for (fp, key) in [
            ("{signing_key}", "signing_key"),
            (" {people/alice.signing} ", "people/alice.signing"),
        ] {
            let r = p(&with(fp)).unwrap().resolve().unwrap();
            let sk = r.relay.signing_key.as_ref().unwrap();
            assert_eq!(sk.fingerprint_var().as_deref(), Some(key), "{fp}");
            assert_eq!(r.var_refs(), vec![key.to_string()], "{fp}");
        }
        // a literal stays a literal and refers to nothing
        let r = p(&with("SHA256:jKUukqk9WD+ycgT05yemhOEOxL4M5i+0l4Ibm7ZMqnw"))
            .unwrap()
            .resolve()
            .unwrap();
        assert!(r.relay.signing_key.unwrap().fingerprint_var().is_none());
        for bad in [
            "SHA256:{signing_key}",
            "{signing_key}{other}",
            "{signing_key} SHA256:jKUukqk9WD+ycgT05yemhOEOxL4M5i+0l4Ibm7ZMqnw",
            "{bad key}",
            "{../signing_key}",
            "{}",
            "{signing_key",
        ] {
            let e = p(&with(bad)).unwrap().resolve().unwrap_err().to_string();
            assert!(e.contains("one {name} and nothing else"), "{bad}: {e}");
        }
    }

    /// #59: `signing` defaults to optional and folds project → upstream → repo, like `delete`.
    #[test]
    fn signing_is_optional_by_default_and_folds_through_every_layer() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
  ghe.example.com: { handler: git-relay, ssh_port: 2222 }
relay:
  project:
    name: x
    repos:
      - { name: Org/App, mode: read-write }
      - { name: Org/Strict, mode: read-write, signing: required }
    upstreams:
      ghe.example.com:
        signing: required
        repos:
          - { name: Corp/Internal, mode: read-write }
          - { name: Corp/Loose, mode: read-write, signing: off }
"#;
        let pr = p(text).unwrap().resolve().unwrap().project;
        // Nothing said, so nothing changes for a project that already exists
        assert_eq!(
            pr.find_repo("Org/App").unwrap().signing,
            SigningMode::Optional
        );
        assert_eq!(
            pr.find_repo("Org/Strict").unwrap().signing,
            SigningMode::Required
        );
        // the upstream layer is the default for its repos
        assert_eq!(
            pr.find_repo_on("ghe.example.com", "Corp/Internal")
                .unwrap()
                .signing,
            SigningMode::Required
        );
        // and the repo wins over it
        assert_eq!(
            pr.find_repo_on("ghe.example.com", "Corp/Loose")
                .unwrap()
                .signing,
            SigningMode::Off
        );
        // the project default moves everything that said nothing
        let all = text.replace("    name: x\n", "    name: x\n    signing: required\n");
        let pr = p(&all).unwrap().resolve().unwrap().project;
        assert_eq!(
            pr.find_repo("Org/App").unwrap().signing,
            SigningMode::Required
        );
        assert_eq!(
            pr.find_repo_on("ghe.example.com", "Corp/Loose")
                .unwrap()
                .signing,
            SigningMode::Off
        );
        // a value that is not one of the three is a startup error, not a silent `optional`
        let bad = text.replace("signing: required", "signing: yes");
        assert!(p(&bad).is_err(), "`signing: yes` must not parse");
    }

    /// #89: signed tags are required unless a layer says otherwise, project → upstream → repo.
    #[test]
    fn signed_tags_is_on_by_default_and_folds_like_delete() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
  ghe.example.com: { handler: git-relay, ssh_port: 2222 }
relay:
  project:
    name: case-s
    permissions: [pr:read]
    tags: ["v*"]
    upstreams:
      ghe.example.com:
        signed_tags: false
        repos:
          - { name: Corp/Loose, mode: read-write }
          - { name: Corp/Strict, mode: read-write, signed_tags: true }
    repos:
      - { name: Org/App, mode: read-write }
      - { name: Org/Legacy, mode: read-write, signed_tags: false }
"#;
        let pr = p(text).unwrap().resolve().unwrap().project;
        assert!(pr.find_repo("Org/App").unwrap().signed_tags, "the default");
        assert!(
            !pr.find_repo("Org/Legacy").unwrap().signed_tags,
            "repo override"
        );
        assert!(
            !pr.find_repo("ghe.example.com/Corp/Loose")
                .unwrap()
                .signed_tags,
            "upstream layer default"
        );
        assert!(
            pr.find_repo("ghe.example.com/Corp/Strict")
                .unwrap()
                .signed_tags,
            "repo wins over its upstream layer"
        );
        // and the project default can be turned off for everyone
        let off = text.replace(
            "    tags: [\"v*\"]\n",
            "    tags: [\"v*\"]\n    signed_tags: false\n",
        );
        let pr = p(&off).unwrap().resolve().unwrap().project;
        assert!(!pr.find_repo("Org/App").unwrap().signed_tags);
        assert!(
            pr.find_repo("ghe.example.com/Corp/Strict")
                .unwrap()
                .signed_tags
        );
    }

    /// #553: `merge_any_head` is off by default, folds through the layers like `force_push`, and
    /// takes a bool and nothing else.
    #[test]
    fn merge_any_head_is_off_by_default_and_folds_like_force_push() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
  ghe.example.com: { handler: git-relay, ssh_port: 2222 }
relay:
  project:
    name: case-m
    permissions: [pr:merge]
    upstreams:
      ghe.example.com:
        merge_any_head: true
        repos:
          - { name: Corp/Loose, mode: read-write }
          - { name: Corp/Strict, mode: read-write, merge_any_head: false }
    repos:
      - { name: Org/App, mode: read-write }
      - { name: Org/Bots, mode: read-write, merge_any_head: true }
"#;
        let pr = p(text).unwrap().resolve().unwrap().project;
        assert!(
            !pr.find_repo("Org/App").unwrap().merge_any_head,
            "the default"
        );
        assert!(
            pr.find_repo("Org/Bots").unwrap().merge_any_head,
            "repo override"
        );
        assert!(
            pr.find_repo("ghe.example.com/Corp/Loose")
                .unwrap()
                .merge_any_head,
            "upstream layer default"
        );
        assert!(
            !pr.find_repo("ghe.example.com/Corp/Strict")
                .unwrap()
                .merge_any_head,
            "repo wins over its upstream layer"
        );
        let on = text.replace(
            "    permissions: [pr:merge]\n",
            "    permissions: [pr:merge]\n    merge_any_head: true\n",
        );
        let pr = p(&on).unwrap().resolve().unwrap().project;
        assert!(pr.find_repo("Org/App").unwrap().merge_any_head);
        let typo = text.replace("merge_any_head: true }", "merge_any_head: yes please }");
        assert!(p(&typo).is_err(), "not a bool");
    }

    /// #289: `force_push` is off by default and folds through the layers the way `delete` does.
    #[test]
    fn force_push_is_off_by_default_and_folds_like_delete() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
  ghe.example.com: { handler: git-relay, ssh_port: 2222 }
relay:
  project:
    name: case-f
    permissions: [pr:read]
    upstreams:
      ghe.example.com:
        force_push: true
        repos:
          - { name: Corp/Loose, mode: read-write }
          - { name: Corp/Strict, mode: read-write, force_push: false }
    repos:
      - { name: Org/App, mode: read-write }
      - { name: Org/Rewrite, mode: read-write, force_push: true }
"#;
        let pr = p(text).unwrap().resolve().unwrap().project;
        assert!(!pr.find_repo("Org/App").unwrap().force_push, "the default");
        assert!(
            pr.find_repo("Org/Rewrite").unwrap().force_push,
            "repo override"
        );
        assert!(
            pr.find_repo("ghe.example.com/Corp/Loose")
                .unwrap()
                .force_push,
            "upstream layer default"
        );
        assert!(
            !pr.find_repo("ghe.example.com/Corp/Strict")
                .unwrap()
                .force_push,
            "repo wins over its upstream layer"
        );
        let on = text.replace(
            "    permissions: [pr:read]\n",
            "    permissions: [pr:read]\n    force_push: true\n",
        );
        let pr = p(&on).unwrap().resolve().unwrap().project;
        assert!(pr.find_repo("Org/App").unwrap().force_push);
        assert!(
            !pr.find_repo("ghe.example.com/Corp/Strict")
                .unwrap()
                .force_push
        );
    }

    #[test]
    fn upstream_layer_sets_defaults_and_permission_diffs_per_upstream() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
  ghe.example.com: { handler: git-relay, ssh_port: 2222 }
relay:
  project:
    name: case-m
    permissions: [pr:read, ci:read]
    upstreams:
      github.com:
        permissions: { allow: [pr:create, pr:merge] }
        tags: ["v*"]
        repos:
          - { name: Org/App, mode: read-write, bases: [main] }
          - { name: Org/Tool, mode: read-write, bases: [main], tags: [], permissions: { deny: [pr:merge] } }
      ghe.example.com:
        permissions: { allow: [pr:create], deny: [pr:merge] }
        delete: true
        repos:
          - { name: Corp/Internal, mode: read-write, bases: [main] }
    repos:
      - { name: ghe.example.com/Corp/Legacy, mode: read-only }
"#;
        let r = p(text).unwrap().resolve().unwrap();
        let pr = &r.project;
        assert_eq!(pr.granted(), vec!["ci:read", "pr:read"]);
        let app = pr.find_repo("github.com/Org/App").unwrap();
        assert_eq!(
            pr.effective_keys(app),
            vec!["ci:read", "pr:create", "pr:merge", "pr:read"]
        );
        assert_eq!(app.tags, vec!["v*"]);
        assert!(!app.delete);
        // a repo's deny beats the upstream layer's allow, and the repo's tags override
        let tool = pr.find_repo("Org/Tool").unwrap();
        assert_eq!(
            pr.effective_keys(tool),
            vec!["ci:read", "pr:create", "pr:read"]
        );
        assert!(tool.tags.is_empty());
        // on the GHES side: merging is not allowed and delete comes from the upstream layer's default
        let internal = pr.find_repo("ghe.example.com/Corp/Internal").unwrap();
        assert_eq!(internal.host, "ghe.example.com");
        assert_eq!(
            pr.effective_keys(internal),
            vec!["ci:read", "pr:create", "pr:read"]
        );
        assert!(internal.delete && internal.tags.is_empty());
        // the host-prefixed form under project.repos also picks up the upstream layer's defaults
        let legacy = pr.find_repo("Corp/Legacy").unwrap();
        assert_eq!(legacy.host, "ghe.example.com");
        assert!(legacy.delete);
        assert_eq!(
            pr.effective_keys(legacy),
            vec!["ci:read", "pr:create", "pr:read"]
        );
        // authorize answers differently per upstream
        assert!(pr.authorize("Org/App", Resource::Pr, Action::Merge).is_ok());
        assert!(pr
            .authorize("ghe.example.com/Corp/Internal", Resource::Pr, Action::Merge)
            .is_err());
        // an unknown upstream key, or a repo name pointing at another upstream, is a startup error
        let bad = text.replace(
            "      ghe.example.com:\n        permissions",
            "      other.example.com:\n        permissions",
        );
        assert!(p(&bad).unwrap().resolve().is_err());
        let bad2 = text.replace(
            "          - { name: Corp/Internal, mode: read-write, bases: [main] }",
            "          - { name: github.com/Corp/Internal, mode: read-write, bases: [main] }",
        );
        assert!(p(&bad2).unwrap().resolve().is_err());
    }

    #[test]
    fn ssh_options_and_api_base_per_handler() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay }
  ghe.example.com:
    handler: git-relay
    ssh_port: 2222
    upstream: host.docker.internal
    upstream_ssh_port: 2200
    api_base: https://ghe.example.com/api/v3
    graphql_base: https://ghe.example.com/api/graphql
    ssh_options: ["ProxyJump=bastion.example.com", " HostKeyAlias=ghe.example.com "]
relay:
  ssh_options: [ConnectionAttempts=2]
  project: { name: x }
"#;
        let r = p(text).unwrap().resolve().unwrap();
        let gh = &r.upstreams[0];
        let ghe = &r.upstreams[1];
        // relay.ssh_options applies to every upstream and a handler's only to its own, in that order
        assert_eq!(gh.ssh_options, vec!["ConnectionAttempts=2"]);
        assert_eq!(
            ghe.ssh_options,
            vec![
                "ConnectionAttempts=2",
                "ProxyJump=bastion.example.com",
                "HostKeyAlias=ghe.example.com"
            ]
        );
        // the handler's api_base wins and is not derived from upstream
        assert_eq!(ghe.host, "host.docker.internal");
        assert_eq!(ghe.upstream_ssh_port, 2200);
        assert_eq!(ghe.api_base.as_str(), "https://ghe.example.com/api/v3");
        assert_eq!(
            ghe.graphql_base.as_str(),
            "https://ghe.example.com/api/graphql"
        );
        assert_eq!(gh.api_base.as_str(), "https://api.github.com/");
        // overriding an enforced option, or a malformed one, is a startup error
        for bad in [
            "StrictHostKeyChecking=no",
            "batchmode=no",
            "UserKnownHostsFile=/tmp/x",
            "ProxyJump",
            "=x",
            "Proxy Jump=x",
        ] {
            let t = format!(
                "domain_handlers:\n  github.com: {{ handler: git-relay, ssh_options: [\"{bad}\"] }}\nrelay:\n  project: {{ name: x }}\n"
            );
            let err = p(&t).unwrap().resolve().unwrap_err().to_string();
            assert!(err.contains("ssh_options"), "{bad}: {err}");
        }
        assert!(validate_ssh_option("ProxyCommand=nc -X connect -x proxy:3128 %h %p").is_ok());
    }

    /// #334: a `{name}` may stand for a value, never for the option's name or the whole option,
    /// and the references are what `var_refs` reports.
    #[test]
    fn ssh_options_may_refer_to_per_person_values_in_their_value_only() {
        let with = |opt: &str| {
            format!(
                "domain_handlers:\n  github.com: {{ handler: github }}\n  ghe.example.com: {{ handler: github, ssh_port: 2222, ssh_options: [\"{opt}\"] }}\nrelay:\n  project: {{ name: x }}\n"
            )
        };
        let r = p(&with("ProxyJump={ghe.example.com/bastion}"))
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(r.var_refs(), vec!["ghe.example.com/bastion"]);
        let r = p(&with("ProxyJump={user}@bastion.example.com:2222"))
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(r.var_refs(), vec!["user"]);
        for bad in [
            "{opt}",
            "{key}=bastion",
            "Proxy{x}=bastion",
            "ProxyJump={bad key}",
            "ProxyJump={unclosed",
            "ProxyJump=}",
            "StrictHostKeyChecking={x}",
        ] {
            let e = p(&with(bad)).unwrap().resolve().unwrap_err().to_string();
            assert!(e.contains("ssh_options"), "{bad}: {e}");
        }
    }

    #[test]
    fn https_relay_targets_and_upload_caps() {
        let text = r#"
domain_handlers:
  github.com: { handler: git-relay, max_upload_bytes: 262144 }
  ghcr.io: { handler: https-relay, max_upload_bytes: -1 }
  registry-1.docker.io: { handler: https-relay }
  telemetry.example.com: { handler: deny }
relay:
  https_max_upload_bytes: 4194304
  project: { name: x }
"#;
        let l = p(text).unwrap();
        assert!(l.needs_relay().unwrap());
        assert_eq!(
            l.https_relay_domains(),
            vec!["ghcr.io".to_string(), "registry-1.docker.io".to_string()]
        );
        let r = l.resolve().unwrap();
        // github.com is the only SSH upstream, but there are three 443 destinations
        assert_eq!(r.upstreams.len(), 1);
        let caps: Vec<(&str, Option<u64>, HandlerKind)> = r
            .https_targets
            .iter()
            .map(|t| (t.domain.as_str(), t.max_upload, t.kind))
            .collect();
        assert_eq!(
            caps,
            vec![
                ("github.com", Some(262144), HandlerKind::Github),
                ("ghcr.io", None, HandlerKind::HttpsRelay),
                (
                    "registry-1.docker.io",
                    Some(4194304),
                    HandlerKind::HttpsRelay
                ),
            ]
        );
        assert_eq!(r.default_upstream().max_upload, Some(262144));
        // 0 is a configuration error; -1 is what means unlimited
        let bad = text.replace("max_upload_bytes: -1", "max_upload_bytes: 0");
        let err = p(&bad).unwrap().resolve().unwrap_err().to_string();
        assert!(err.contains("max_upload_bytes 0"), "{err}");
        let bad = text.replace(
            "https_max_upload_bytes: 4194304",
            "https_max_upload_bytes: -5",
        );
        assert!(p(&bad).unwrap().resolve().is_err());
        // ssh_port cannot be written on an https-relay
        let bad = text.replace(
            "{ handler: https-relay }",
            "{ handler: https-relay, ssh_port: 2222 }",
        );
        assert!(p(&bad).unwrap().resolve().is_err());
        // https-relay on its own, with no git-relay, is invalid
        let only = "domain_handlers:\n  ghcr.io: { handler: https-relay }\nrelay:\n  project: { name: x }\n";
        assert!(p(only).unwrap().needs_relay().is_err());
    }

    #[test]
    fn default_upstream_can_be_chosen_explicitly() {
        // when every entry has an ssh_port, default: true picks the default upstream, and relay.upstream applies only to it
        let text = "domain_handlers:\n  a.example.com: { handler: git-relay, ssh_port: 2201 }\n  b.example.com: { handler: git-relay, ssh_port: 2202, default: true, upstream: b-internal.example.com }\nrelay:\n  ssh_listen: 0.0.0.0:22\n  project: { name: x }\n";
        let r = p(text).unwrap().resolve().unwrap();
        assert_eq!(r.domain, "b.example.com");
        assert_eq!(r.upstream, "b-internal.example.com");
        assert_eq!(r.default_upstream().listen.port(), 2202);
        assert_eq!(r.upstreams[1].domain, "a.example.com");
        // two defaults are not allowed
        let text = "domain_handlers:\n  a.example.com: { handler: git-relay, default: true }\n  b.example.com: { handler: git-relay, ssh_port: 2202, default: true }\nrelay:\n  project: { name: x }\n";
        assert!(p(text).unwrap().resolve().is_err());
    }

    #[test]
    fn split_repo_host_only_when_first_segment_is_a_hostname() {
        assert_eq!(split_repo_host("Org/Repo"), (None, "Org/Repo"));
        assert_eq!(split_repo_host("/Org/Repo"), (None, "Org/Repo"));
        assert_eq!(
            split_repo_host("ghe.example.com/Org/Repo"),
            (Some("ghe.example.com"), "Org/Repo")
        );
        // three parts without a `.` in the first are not a host, so this falls through to the Org/Repo check and fails there
        assert_eq!(split_repo_host("a/b/c"), (None, "a/b/c"));
    }

    #[test]
    fn git_relay_without_relay_section_is_an_error() {
        let text = "domain_handlers:\n  github.com: { handler: git-relay }\n";
        assert!(matches!(
            p(text).unwrap().needs_relay(),
            Err(ConfigError::NoRelaySection)
        ));
    }

    #[test]
    fn domain_keys_are_normalized_and_wildcards_rejected() {
        let l = p("domain_handlers:\n  GitHub.COM.: { handler: git-relay }\nrelay:\n  project: { name: x }\n").unwrap();
        assert_eq!(l.git_relay_domains(), vec!["github.com".to_string()]);
        assert!(matches!(
            p("domain_handlers:\n  .github.com: { handler: git-relay }\n"),
            Err(ConfigError::InvalidDomainKey { .. })
        ));
        assert!(matches!(
            p("domain_handlers:\n  '': { handler: deny }\n"),
            Err(ConfigError::InvalidDomainKey { .. })
        ));
    }

    #[test]
    fn unknown_handler_kind_is_ignored_but_relay_typo_is_rejected() {
        let l = p("domain_handlers:\n  x.example.com: { handler: future-kind }\n").unwrap();
        assert_eq!(l.handlers()["x.example.com"], HandlerKind::Other);
        assert!(!l.needs_relay().unwrap());

        let typo = "domain_handlers:\n  github.com: { handler: git-relay }\nrelay:\n  tokn_ttl: 1h\n  project: { name: x }\n";
        let err = p(typo).unwrap_err();
        assert!(err.to_string().contains("tokn_ttl"), "{err}");
    }

    #[test]
    fn python_owned_keys_are_ignored() {
        let text = "allow_domains: [a.example.com]\nsomething_new: {a: 1}\nproxy: {enabled: true, port: 3128, cache_size_mb: 10}\n";
        assert!(!p(text).unwrap().needs_relay().unwrap());
    }

    #[test]
    fn invalid_permission_or_mode_is_rejected() {
        let bad_perm = "domain_handlers:\n  github.com: { handler: git-relay }\nrelay:\n  project:\n    name: x\n    permissions: [pr:delete]\n";
        assert!(matches!(
            p(bad_perm).unwrap().resolve(),
            Err(ConfigError::Invalid(_))
        ));
        let bad_mode = "domain_handlers:\n  github.com: { handler: git-relay }\nrelay:\n  project:\n    name: x\n    repos: [{ name: A/b, mode: rw }]\n";
        assert!(matches!(
            p(bad_mode).unwrap().resolve(),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn proxy_placeholder_is_ignored_unless_enabled() {
        // real config.yml files keep an upstream_proxy placeholder around with enabled: false
        let text = "domain_handlers:\n  github.com: { handler: git-relay }\nproxy:\n  enabled: false\n  upstream_proxy: proxy.example.com:3129\nrelay:\n  project: { name: x }\n";
        assert!(p(text).unwrap().resolve().unwrap().proxy.is_none());
        let text = "domain_handlers:\n  github.com: { handler: git-relay }\nproxy:\n  upstream_proxy: proxy.example.com:3129\nrelay:\n  project: { name: x }\n";
        assert!(p(text).unwrap().resolve().unwrap().proxy.is_none());
    }

    #[test]
    fn proxy_is_resolved_from_python_section() {
        let text = "domain_handlers:\n  github.com: { handler: git-relay }\nproxy:\n  enabled: true\n  upstream_proxy: proxy.corp:3128\n  upstream_proxy_username: u\nrelay:\n  project: { name: x }\n";
        let r = p(text).unwrap().resolve().unwrap();
        let px = r.proxy.unwrap();
        assert_eq!(px.url, "http://proxy.corp:3128");
        assert_eq!(px.username.as_deref(), Some("u"));
        // A plain `http://` proxy has no TLS to get wrong, so the relay speaks to it itself.
        assert_eq!(px.via_squid, None);
        assert_eq!(px.connect_url(), "http://proxy.corp:3128");
        assert_eq!(px.credential(), Some(("u".into(), String::new())));
    }

    /// #205: the relay's rustls has no RSA key exchange, so a TLS upstream that offers only that
    /// is unreachable from the relay and reachable from Squid, in the same container. When both
    /// flags hold, the CONNECT goes to Squid instead.
    #[test]
    fn a_tls_upstream_proxy_is_reached_through_the_local_squid() {
        let cfg = |extra: &str| {
            format!("domain_handlers:\n  github.com: {{ handler: git-relay }}\nproxy:\n  enabled: true\n  upstream_proxy: gw.example.net:3129\n  upstream_proxy_tls: true\n{extra}relay:\n  project: {{ name: x }}\n")
        };

        let px = p(&cfg("")).unwrap().resolve().unwrap().proxy.unwrap();
        assert_eq!(px.via_squid, Some(3128), "proxy.port's default");
        // The configured URL survives for the operator to read; the dialled one is Squid.
        assert_eq!(px.url, "https://gw.example.net:3129");
        assert_eq!(px.connect_url(), "http://127.0.0.1:3128");

        // proxy.port is Python's key, and a deployment may have moved Squid.
        let px = p(&cfg("  port: 3129\n"))
            .unwrap()
            .resolve()
            .unwrap()
            .proxy
            .unwrap();
        assert_eq!(px.via_squid, Some(3129));
        assert_eq!(px.connect_url(), "http://127.0.0.1:3129");

        // Squid off: `resolve_proxy` has no proxy to return at all, so there is no route to pick
        // and nothing ever dials the local port.
        let off = cfg("").replace("enabled: true", "enabled: false");
        assert!(p(&off).unwrap().resolve().unwrap().proxy.is_none());
    }

    /// #205: the credential belongs to the *upstream* proxy. Squid presents it there itself
    /// (`cache_peer ... login=`); putting it on the loopback hop would leak it to a peer that
    /// never asked for it.
    #[test]
    fn the_via_squid_route_presents_no_credential() {
        let text = "domain_handlers:\n  github.com: { handler: git-relay }\nproxy:\n  enabled: true\n  upstream_proxy: gw.example.net:3129\n  upstream_proxy_tls: true\n  upstream_proxy_username: u\n  upstream_proxy_password: pw\nrelay:\n  project: { name: x }\n";
        let px = p(text).unwrap().resolve().unwrap().proxy.unwrap();
        assert_eq!(px.via_squid, Some(3128));
        // config.yml's is read — `check` reports where it came from — and not presented.
        assert_eq!(px.username.as_deref(), Some("u"));
        assert_eq!(px.credential(), None);
        // The same once the secret store is unlocked and the refresher has filled the cell.
        px.stored
            .set(Some(("store-user".into(), "store-pass".into())));
        assert_eq!(px.credential(), None);
        // `credential_source()` still reports it: `check` says which credential Squid will use.
        assert_eq!(
            px.credential_source(),
            "the secret store (sgw proxy-credential)"
        );
    }
}

#[cfg(test)]
mod domain_handler_strictness {
    use super::*;

    fn parse(yaml: &str) -> Result<GatewayConfig, String> {
        serde_yaml_ng::from_str::<GatewayConfig>(yaml).map_err(|e| e.to_string())
    }

    const BASE: &str = "domain_handlers:\n  github.com:\n    handler: github\n";

    /// A typo here loosens rather than breaks. `max_uploads_bytes` parses as "no cap set",
    /// falls back to relay.https_max_upload_bytes, and `check` prints unlimited with no
    /// complaint — the cap is gone and nothing says so.
    #[test]
    fn a_misspelled_key_is_an_error_not_a_default() {
        let err = parse(&format!(
            "{BASE}  ghcr.io:\n    handler: https-relay\n    max_uploads_bytes: 1024\n"
        ))
        .unwrap_err();
        assert!(err.contains("max_uploads_bytes"), "{err}");
        assert!(err.contains("unknown field"), "{err}");
        // and it names the key that was meant, since that is the whole difficulty
        assert!(err.contains("max_upload_bytes"), "{err}");
    }

    #[test]
    fn the_keys_that_exist_still_parse() {
        let cfg = parse(&format!(
            "{BASE}  ghe.example.com:\n    handler: github\n    ssh_port: 2222\n    \
             upstream: ghe.example.com\n    max_upload_bytes: -1\n    \
             ssh_options: [ProxyJump=bastion]\n    api_base: https://ghe.example.com/api/v3\n"
        ))
        .expect("every documented key");
        assert_eq!(cfg.domain_handlers.len(), 2);
    }

    #[test]
    fn the_top_level_stays_lenient() {
        // Python owns keys the relay has never heard of; those must keep working.
        parse(&format!("{BASE}something_python_added: 1\n")).expect("top level");
    }

    // ---- #158: branch naming ----

    fn tmpl(t: &str) -> Result<(), String> {
        BranchConfig {
            template: t.to_string(),
            on_exists: OnExists::Reject,
        }
        .validate()
    }

    #[test]
    fn the_default_template_is_what_the_relay_did_before() {
        let b = BranchConfig::default();
        assert_eq!(b.template, "sekimore/{branch}-{sha}");
        assert_eq!(b.on_exists, OnExists::Reject);
        assert!(b.validate().is_ok());
    }

    #[test]
    fn a_template_may_use_the_placeholders_the_relay_substitutes() {
        for t in [
            "sekimore/{branch}-{sha}",
            "agent/{base}-{sha}",
            "{branch}",
            "ai/{base}/{branch}-{sha}",
        ] {
            assert!(tmpl(t).is_ok(), "{t}");
        }
    }

    /// A typo would otherwise reach a branch name literally, and only at the first push.
    #[test]
    fn a_misspelt_placeholder_is_refused_when_the_file_loads() {
        let e = tmpl("sekimore/{brnach}-{sha}").unwrap_err();
        assert!(e.contains("{brnach}"), "{e}");
        assert!(e.contains("{branch}"), "{e}");
    }

    #[test]
    fn an_unbalanced_brace_is_refused() {
        assert!(tmpl("sekimore/{branch-{sha}").is_err());
        assert!(tmpl("sekimore/branch}").is_err());
    }

    /// Without one, every push would name the same branch.
    #[test]
    fn a_template_with_no_placeholder_is_refused() {
        let e = tmpl("sekimore/work").unwrap_err();
        assert!(e.contains("no placeholder"), "{e}");
    }
}

/// #412: the service-neutral shape. The two spellings are compared where a request is decided,
/// not where the file is parsed.
#[cfg(test)]
mod service_shape_tests {
    use super::*;
    use crate::policy::{all_permission_keys, parse_permission, Action, GitVerb, Resource};

    fn resolved(text: &str) -> Result<Resolved, ConfigError> {
        parse(Path::new("test.yml"), text)?.resolve()
    }

    const HANDLERS: &str = "domain_handlers:\n  github.com: { handler: github }\n  ghe.example.com: { handler: github, ssh_port: 2222 }\n";

    /// The old spelling: project defaults, an upstream layer, repos[] with deltas, a board.
    const OLD: &str = r#"
relay:
  project:
    name: case-m
    permissions: [pr:read, ci:read, project:read]
    boards:
      - { org: acme, number: 3, permissions: [project:update_item] }
    upstreams:
      github.com:
        permissions: { allow: [pr:create, pr:merge] }
        tags: ["v*"]
        repos:
          - { name: Org/App, mode: read-write, bases: [main] }
          - { name: Org/Tool, mode: read-write, bases: [main], tags: [], permissions: { deny: [pr:merge] } }
      ghe.example.com:
        permissions: { allow: [pr:create], deny: [pr:merge] }
        delete: true
        repos:
          - { name: Corp/Internal, mode: read-write, bases: [main] }
    repos:
      - { name: ghe.example.com/Corp/Legacy, mode: read-only }
"#;

    /// The same project in the new spelling. Each target lists its whole set. The project's
    /// `security:read` and the ghe layer's `issue:create` must not reach a target; the layer's
    /// deny must (`internal` allows pr:merge and is refused it all the same).
    const NEW: &str = r#"
relay:
  project:
    name: case-m
    boards:
      - { org: acme, number: 3, permissions: [project:update_item] }
    upstreams:
      ghe.example.com:
        permissions: { allow: [pr:create, issue:create], deny: [pr:merge] }
        delete: true
    permissions:
      allow: [security:read]
      github:
        legacy:
          repo: ghe.example.com/Corp/Legacy
          mode: read-only
          allow: [ci:read, pr:create, pr:read, project:read]
        app:
          repo: Org/App
          mode: read-write
          bases: [main]
          tags: ["v*"]
          allow: [ci:read, pr:create, pr:merge, pr:read, project:read]
        tool:
          repo: github.com/Org/Tool
          mode: read-write
          bases: [main]
          tags: []
          allow: [ci:read, pr:create, pr:read, project:read]
        internal:
          repo: ghe.example.com/Corp/Internal
          mode: read-write
          bases: [main]
          allow: [ci:read, pr:create, pr:merge, pr:read, project:read]
"#;

    /// Every decision the project makes, as text: each API key on each repository (and on
    /// two outside it), git both ways, a pull request's base, the board, and the settings the
    /// git path reads.
    fn decisions(r: &Resolved) -> Vec<String> {
        let pr = &r.project;
        let names = [
            "Org/App",
            "github.com/Org/Tool",
            "ghe.example.com/Corp/Internal",
            "Corp/Legacy",
            "Org/Out",
            "ghe.example.com/Org/App",
        ];
        let mut out = Vec::new();
        for name in names {
            for key in all_permission_keys() {
                let (res, act) = parse_permission(&key).unwrap();
                let got = pr
                    .authorize(name, res, act)
                    .map(|_| ())
                    .map_err(|d| d.kind());
                out.push(format!("{name} {key} {got:?}"));
            }
            for verb in [GitVerb::UploadPack, GitVerb::ReceivePack] {
                let got = pr
                    .authorize_git(verb, name)
                    .map(|_| ())
                    .map_err(|d| d.kind());
                out.push(format!("{name} git {} {got:?}", verb.as_str()));
            }
            for base in ["main", "dev"] {
                let got = pr
                    .authorize_pr(name, base)
                    .map(|_| ())
                    .map_err(|d| d.kind());
                out.push(format!("{name} pr base {base} {got:?}"));
            }
            if let Ok(rp) = pr.find_repo(name) {
                out.push(format!(
                    "{name} allowed={:?} board={:?} tags={:?} delete={} push={:?}",
                    pr.allowed_keys(rp),
                    pr.allowed_board_keys(rp, "orgs/acme/projects/3"),
                    rp.tags,
                    rp.delete,
                    rp.push
                ));
            }
        }
        let anchor = pr.anchor_name("").unwrap().to_string();
        out.push(format!("anchor {anchor}"));
        out
    }

    #[test]
    fn both_spellings_decide_the_same() {
        let old = resolved(&format!("{HANDLERS}{OLD}")).unwrap();
        let new = resolved(&format!("{HANDLERS}{NEW}")).unwrap();
        let (a, b) = (decisions(&old), decisions(&new));
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x, y);
        }
        // and the pair is not trivially equal: something is allowed, something refused
        assert!(a.iter().any(|d| d.ends_with("Ok(())")));
        assert!(a.iter().any(|d| d.contains("Err(\"repo_read_only\")")));
        assert!(a.iter().any(|d| d.contains("Err(\"not_permitted\")")));
        assert!(a.iter().any(|d| d.contains("Err(\"base_not_allowed\")")));
        assert!(a.iter().any(|d| d.contains("Err(\"repo_not_in_project\")")));
    }

    /// 0.3.1 ignored a key beside allow / deny. A config that started on it starts on this one
    /// and decides the same: a key that is not a service is ignored (and warned about), whatever
    /// it holds, written twice, or not a string.
    #[test]
    fn a_031_config_with_a_stray_key_loads_and_decides_the_same() {
        let rules =
            "    permissions: { allow: [pr:read, ci:read, project:read], deny: [issue:read] }\n";
        let stray = concat!(
            "    permissions:\n",
            "      allow: [pr:read, ci:read, project:read]\n",
            "      note: hi\n",
            "      deny: [issue:read]\n",
            "      jira: { a: { allow: [read] } }\n",
            "      note: again\n",
            "      3: x\n",
            "      Github: [pr:merge]\n",
            "      github:\n",
        );
        let at = "    permissions: [pr:read, ci:read, project:read]\n";
        assert!(OLD.contains(at));
        let old = resolved(&format!("{HANDLERS}{}", OLD.replace(at, rules))).unwrap();
        let new = resolved(&format!("{HANDLERS}{}", OLD.replace(at, stray))).unwrap();
        assert_eq!(decisions(&old), decisions(&new));
        assert!(new.project.targets.is_empty());
        assert_eq!(
            ignored_permission_keys(&new.relay),
            ["Github", "jira", "note", "3"]
        );
        assert!(ignored_permission_keys(&old.relay).is_empty());
    }

    /// The two can be mixed in one file: repos[] keeps its delta, a target gets only its own.
    #[test]
    fn a_target_gets_only_these_beside_repos_that_inherit() {
        let text = format!(
            "{HANDLERS}{}",
            r#"
relay:
  project:
    name: mixed
    repos:
      - { name: Org/App, mode: read-write }
    permissions:
      allow: [pr:read, issue:read, ci:read, release:read, security:read, pr:create]
      deny: [issue:read]
      github:
        upstream-lib:
          repo: Third/Lib
          mode: read-only
          allow: [pr:read, issue:read]
"#
        );
        let r = resolved(&text).unwrap();
        let pr = &r.project;
        // the repos[] entry inherits the project's allow, less its deny
        let app = pr.find_repo("Org/App").unwrap();
        assert_eq!(
            pr.allowed_keys(app),
            vec![
                "ci:read",
                "pr:create",
                "pr:read",
                "release:read",
                "security:read"
            ]
        );
        // the target: its own list, and the project's deny still wins over it (#497's case)
        let lib = pr.find_repo("Third/Lib").unwrap();
        assert_eq!(lib.target.as_deref(), Some("upstream-lib"));
        assert_eq!(pr.allowed_keys(lib), vec!["pr:read"]);
        for (res, act) in [
            (Resource::Ci, Action::Read),
            (Resource::Release, Action::Read),
            (Resource::Security, Action::Read),
            (Resource::Issue, Action::Read),
        ] {
            assert_eq!(
                pr.authorize("Third/Lib", res, act).unwrap_err().kind(),
                "not_permitted",
                "{res:?}:{act:?}"
            );
        }
        assert!(pr
            .authorize("Third/Lib", Resource::Pr, Action::Read)
            .is_ok());
        // the project's defaults read as before
        assert_eq!(
            pr.granted(),
            vec![
                "ci:read",
                "pr:create",
                "pr:read",
                "release:read",
                "security:read"
            ]
        );
    }

    /// #849: a project-wide deny of a third-party sidecar's key reaches every target of that
    /// sidecar: `wiki:write` takes the target's `wiki:write`, and `ticket:read` the target's word
    /// `read` (a word is denied by any resource the sidecar serves). Another sidecar's targets,
    /// and the target's other permissions, are untouched.
    #[test]
    fn a_project_wide_deny_reaches_every_target_of_a_third_party_sidecar() {
        let text = |deny: &str| {
            format!(
                r#"{HANDLERS}
relay:
  sidecars:
    redmine:
      socket: /run/sekimore-sidecars/redmine.sock
      resources: [ticket, wiki]
    confluence:
      socket: /run/sekimore-sidecars/confluence.sock
      resources: [page]
  project:
    name: docs
    permissions:
      allow: [pr:read]
      deny: [{deny}]
      redmine:
        tracker: {{ project: ops-tracker, allow: [read, comment, wiki:write] }}
        archive: {{ project: old-tracker, allow: [read] }}
      confluence:
        handbook: {{ space: HB, allow: [read, comment] }}
"#
            )
        };
        let r = resolved(&text("ticket:read, wiki:write")).unwrap();
        let p = &r.project;
        let target = |service: &str, name: &str| {
            p.targets
                .iter()
                .find(|t| t.service == service && t.name == name)
                .unwrap()
                .clone()
        };
        let (tracker, archive, handbook) = (
            target("redmine", "tracker"),
            target("redmine", "archive"),
            target("confluence", "handbook"),
        );
        for (t, permission, granted) in [
            (&tracker, "read", false),
            (&tracker, "wiki:write", false),
            (&tracker, "comment", true),
            (&archive, "read", false),
            (&handbook, "read", true),
            (&handbook, "comment", true),
        ] {
            let at = format!("{}.{} {permission}", t.service, t.name);
            assert_eq!(p.target_grants(t, permission), granted, "{at}");
            assert_eq!(
                p.authorize_target_command(&t.service, &t.name, permission)
                    .is_ok(),
                granted,
                "{at}"
            );
        }
        assert!(p.targets_allowing("redmine", "read").is_empty());
        assert_eq!(p.targets_allowing("confluence", "read"), ["handbook"]);
        let e = p
            .authorize_target_command("redmine", "tracker", "read")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("by the project-wide deny ticket:read (relay.project.permissions.deny)"),
            "{e}"
        );
        // either resource of the sidecar denies its word
        let r = resolved(&text("wiki:read")).unwrap();
        assert!(r.project.targets_allowing("redmine", "read").is_empty());
        assert_eq!(
            r.project.targets_allowing("confluence", "read"),
            ["handbook"]
        );
        // another sidecar's key does not reach it
        let r = resolved(&text("page:read")).unwrap();
        assert_eq!(
            r.project.targets_allowing("redmine", "read"),
            ["tracker", "archive"]
        );
        assert!(r.project.targets_allowing("confluence", "read").is_empty());
    }

    /// #851: a project-wide key of a sidecar with a kind is checked against what the kind can be
    /// asked for, in deny and in allow: a misspelt `jira:raed` would otherwise deny nothing. A
    /// kind's target permissions and a no-target command's action are valid; a sidecar of one's
    /// own (no kind) declares its own words and is not checked.
    #[test]
    fn a_project_wide_key_of_a_kinded_sidecar_names_a_real_action() {
        let text = |sidecars: &str, allow: &str, deny: &str| {
            format!(
                "{HANDLERS}  jira.example.com: {{ handler: https-relay }}\nrelay:\n  sidecars:\n{sidecars}  project:\n    name: docs\n    permissions:\n      allow: [pr:read{allow}]\n      deny: [{deny}]\n"
            )
        };
        let jira = "    jira: { builtin: jira, host: jira.example.com, deployment: cloud, credentials: { api_token: \"{jira/token}\", email: \"{jira/email}\" }, socket: /run/sekimore-sidecars/jira.sock, resources: [jira] }\n";
        let confluence = "    confluence: { builtin: confluence, host: jira.example.com, deployment: cloud, credentials: { api_token: \"{c/token}\", email: \"{c/email}\" }, socket: /run/sekimore-sidecars/confluence.sock, resources: [confluence] }\n";
        let redmine = "    redmine: { builtin: redmine, host: jira.example.com, credentials: { api_key: \"{r/key}\" }, socket: /run/sekimore-sidecars/redmine.sock, resources: [redmine] }\n";
        // the actions the kinds really have: an attachment, a status change
        resolved(&text(jira, "", "jira:attachment")).unwrap();
        resolved(&text(confluence, "", "confluence:attachment")).unwrap();
        resolved(&text(redmine, "", "redmine:status")).unwrap();
        // a transition is a setting of a target, not an action
        let e = resolved(&text(redmine, "", "redmine:transition"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("\"redmine:transition\" is not a permission of redmine (the redmine kind); its actions are ")
                && e.contains("status"),
            "{e}"
        );
        let plugin = "    echo-old: { plugin: echo }\n";
        let own = "    notes: { socket: /run/sekimore-sidecars/notes.sock, resources: [notes] }\n";
        // a misspelt or unknown action is refused, with the valid names, in either list
        for (sidecars, key, kind) in [
            (jira, "jira:raed", "jira"),
            (jira, "jira:attachments", "jira"),
            (plugin, "echo-old:raed", "echo"),
        ] {
            for list in ["deny", "allow"] {
                let y = if list == "allow" {
                    text(sidecars, &format!(", {key}"), "")
                } else {
                    text(sidecars, "", key)
                };
                let e = resolved(&y).unwrap_err().to_string();
                assert!(
                    e.contains(&format!(
                        "relay.project.permissions.{list}: \"{key}\" is not a permission of"
                    )) && e.contains(&format!("(the {kind} kind); its actions are ")),
                    "{list} {key}: {e}"
                );
            }
        }
        let e = resolved(&text(jira, "", "jira:raed"))
            .unwrap_err()
            .to_string();
        let (_, actions) = e.split_once("its actions are ").expect(&e);
        assert!(actions.split(", ").any(|a| a == "read"), "{e}");
        assert!(!actions.contains("raed"), "{e}");
        // the real ones load: a target permission, and a command that needs no target
        resolved(&text(jira, "", "jira:read, jira:comment")).unwrap();
        resolved(&text(plugin, "", "echo-old:read, echo-old:ping")).unwrap();
        // a sidecar of one's own has no kind to check against
        resolved(&text(own, "", "notes:anything")).unwrap();
    }

    /// #595 / #596: a sidecar's targets are written in the same shape: a Redmine project, a
    /// Confluence space narrowed by page tree and label. They grant nothing through the
    /// project-wide keys.
    #[test]
    fn redmine_and_confluence_targets_load_and_grant_nothing_project_wide() {
        let text = format!(
            "{HANDLERS}{}",
            r#"
relay:
  sidecars:
    redmine:
      socket: /run/sekimore-sidecars/redmine.sock
      resources: [ticket, wiki]
    confluence:
      socket: /run/sekimore-sidecars/confluence.sock
      resources: [page]
  project:
    name: docs
    permissions:
      allow: [pr:read]
      redmine:
        tracker:
          project: ops-tracker
          allow: [read, comment, status, wiki:write]
          status: { transitions: ["New>In Progress", "In Progress>Resolved"] }
        archive:
          project: old-tracker
          allow: [read]
      confluence:
        handbook:
          space: HB
          allow: [read, comment, update]
          deny: [update]
          read: { exclude: { trees: [123456], labels: [secret] } }
          write: { trees: [777], own_pages_only: true }
"#
        );
        let r = resolved(&text).unwrap();
        let pr = &r.project;
        assert!(pr.granted_commands().is_empty());
        assert!(pr.authorize_command("read").is_err());
        assert!(pr.target_allows("redmine", "tracker", "status"));
        assert!(pr.target_allows("redmine", "tracker", "wiki:write"));
        assert!(!pr.target_allows("redmine", "archive", "comment"));
        assert!(!pr.target_allows("redmine", "nowhere", "read"));
        assert!(pr.target_allows("confluence", "handbook", "comment"));
        // a deny wins inside the target
        assert!(!pr.target_allows("confluence", "handbook", "update"));
        let targets = sidecar_targets(&r.relay).unwrap();
        let (_, _, hb) = targets.iter().find(|(_, n, _)| n == "handbook").unwrap();
        let keys: Vec<&String> = hb.scope.keys().collect();
        assert_eq!(keys, ["read", "space", "write"]);
    }

    #[test]
    fn mistakes_in_the_new_shape_stop_the_config_from_loading() {
        let base = |permissions: &str, repos: &str| {
            format!(
                "{HANDLERS}relay:\n  sidecars:\n    redmine: {{ socket: /run/s/redmine.sock, resources: [ticket] }}\n  project:\n    name: x\n{repos}    permissions:\n{permissions}"
            )
        };
        let none = "";
        for (permissions, repos, says) in [
            // a service's targets that are not a map, or a service written twice
            (
                "      github: [Org/App]\n",
                none,
                "permissions.github",
            ),
            (
                "      redmine: { t: { allow: [read] } }\n      redmine: { u: { allow: [read] } }\n",
                none,
                "duplicate",
            ),
            // a logical name that is not a lower-case word
            (
                "      github:\n        App: { repo: Org/App, mode: read-only }\n",
                none,
                "logical name",
            ),
            // a key GitHub targets do not have, and mode left out
            (
                "      github:\n        app: { repo: Org/App, mode: read-only, permissions: [pr:read] }\n",
                none,
                "unknown field",
            ),
            (
                "      github:\n        app: { repo: Org/App }\n",
                none,
                "mode",
            ),
            // a typo in a GitHub permission, and the dotted spelling
            (
                "      github:\n        app: { repo: Org/App, mode: read-only, allow: [pr:delete] }\n",
                none,
                "github.app: unknown action",
            ),
            (
                "      github:\n        app: { repo: Org/App, mode: read-only, allow: [pr.read] }\n",
                none,
                "pr.read",
            ),
            // a sidecar's permission on a GitHub target
            (
                "      github:\n        app: { repo: Org/App, mode: read-only, allow: [issue:read, ticket:read] }\n",
                none,
                "is a sidecar's permission",
            ),
            // one repository, two names; or a target and a repos[] entry
            (
                "      github:\n        a: { repo: Org/App, mode: read-only }\n        b: { repo: org/app, mode: read-only }\n",
                none,
                "is also",
            ),
            (
                "      github:\n        a: { repo: Org/App, mode: read-only }\n",
                "    repos: [{ name: Org/App, mode: read-only }]\n",
                "relay.project.permissions.github.a",
            ),
            // a sidecar permission naming a resource it does not have, or not a word
            (
                "      redmine:\n        t: { allow: [wiki:read] }\n",
                none,
                "not a permission of redmine",
            ),
            (
                "      redmine:\n        t: { allow: [\"wiki write\"] }\n",
                none,
                "not a permission of redmine",
            ),
            // a logical name twice, or allow twice: not the last one silently
            (
                "      github:\n        a: { repo: Org/App, mode: read-only }\n        a: { repo: Org/Lib, mode: read-only }\n",
                none,
                "duplicate",
            ),
            (
                "      allow: [pr:read]\n      allow: [pr:merge]\n",
                none,
                "duplicate",
            ),
            // an upstream that is not a git-relay domain
            (
                "      github:\n        a: { repo: other.example.com/Org/App, mode: read-only }\n",
                none,
                "not a git-relay domain",
            ),
        ] {
            let text = base(permissions, repos);
            let e = match parse(Path::new("t.yml"), &text).and_then(|l| l.resolve()) {
                Ok(_) => panic!("should be refused: {permissions}"),
                Err(e) => e.to_string(),
            };
            assert!(e.contains(says), "{permissions}: {e}");
        }
    }
}

/// #730: the cap on what the gateway reads from the GitHub API is its own setting.
#[cfg(test)]
mod upstream_body_tests {
    use super::*;

    fn with_limits(limits: &str) -> Result<Resolved, ConfigError> {
        let text = format!(
            "domain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  project:\n    name: p\n    permissions: [pr:read]\n    repos:\n      - {{ name: Org/App, mode: read-only }}\n{limits}"
        );
        parse(Path::new("test.yml"), &text)?.resolve()
    }

    #[test]
    fn it_defaults_to_the_clients_cap_and_is_apart_from_the_api_body() {
        let r = with_limits("").unwrap();
        assert_eq!(
            r.relay.limits.upstream_body_max_bytes,
            crate::github::RESPONSE_CAP
        );
        assert_eq!(r.relay.limits.upstream_body_max_bytes, 8 << 20);
        let r = with_limits("  limits:\n    upstream_body_max_bytes: 65536\n").unwrap();
        assert_eq!(r.relay.limits.upstream_body_max_bytes, 65536);
        assert_eq!(r.relay.limits.api_body_max_bytes, 1 << 20);
    }

    #[test]
    fn one_below_the_floor_is_refused() {
        let e = with_limits("  limits:\n    upstream_body_max_bytes: 65535\n")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("relay.limits.upstream_body_max_bytes: 65535"),
            "{e}"
        );
    }

    /// #743: `plugin:` gives each instance a socket on its own volume and the resource named
    /// after it, so two instances of one kind load side by side, each with targets of its own;
    /// `builtin:` keeps the kind's resource, and two of those still clash.
    #[test]
    fn two_plugin_instances_of_one_kind_load_side_by_side() {
        let body = |sidecars: &str, targets: &str| {
            format!(
                "domain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  project:\n    name: case-plugins\n    repos:\n      - {{ name: Org/App, mode: read-write }}\n    permissions:\n      allow: [pr:create]\n{targets}  sidecars:\n{sidecars}"
            )
        };
        let p = |text: &str| parse(Path::new("test.yml"), text);
        let two = "    echo: { plugin: echo }\n    echo-old: { plugin: echo }\n";
        let targets = "      echo:\n        a: { space: a, allow: [read] }\n      echo-old:\n        b: { space: b, allow: [read, write] }\n";
        let r = p(&body(two, targets)).unwrap().resolve().unwrap();
        let s = &r.relay.sidecars;
        assert_eq!(
            s["echo"].socket,
            PathBuf::from("/run/sekimore-plugins/echo/plugin.sock")
        );
        assert_eq!(s["echo"].resources, ["echo"]);
        assert_eq!(
            s["echo-old"].socket,
            PathBuf::from("/run/sekimore-plugins/echo-old/plugin.sock")
        );
        assert_eq!(s["echo-old"].resources, ["echo-old"]);
        assert_eq!(s["echo-old"].kind_name(), Some("echo"));
        let names: Vec<(&str, &str)> = r
            .project
            .targets
            .iter()
            .map(|t| (t.service.as_str(), t.name.as_str()))
            .collect();
        assert_eq!(names, [("echo", "a"), ("echo-old", "b")]);
        // the project-wide keys name each instance's resource
        let r =
            p(&body(two, "").replace("allow: [pr:create]", "allow: [pr:create, echo-old:ping]"))
                .unwrap()
                .resolve()
                .unwrap();
        assert_eq!(r.project.granted_commands(), vec!["echo-old:ping"]);
        // written out, the same
        p(&body(
            "    echo: { plugin: echo, socket: /run/sekimore-plugins/echo/plugin.sock, resources: [echo] }\n    echo-old: { plugin: echo, resources: [echo-old] }\n",
            "",
        ))
        .unwrap()
        .resolve()
        .unwrap();
        // builtin: as before, beside a plugin of its kind
        p(&body(
            "    echo: { builtin: echo, socket: /run/x/e.sock, resources: [echo] }\n    echo-old: { plugin: echo }\n",
            "",
        ))
        .unwrap()
        .resolve()
        .unwrap();
        for (sidecars, says) in [
            (
                "    echo: { builtin: echo, socket: /run/x/e.sock, resources: [echo] }\n    echo-old: { builtin: echo, socket: /run/x/o.sock, resources: [echo] }\n",
                "resource \"echo\" is claimed by both echo and echo-old",
            ),
            (
                "    echo-old: { plugin: echo, resources: [echo] }\n",
                "write resources: [echo-old], or leave resources out",
            ),
            (
                "    echo: { plugin: echo, builtin: echo }\n",
                "builtin and plugin name the same thing",
            ),
            (
                "    echo: { builtin: echo, resources: [echo] }\n",
                "socket is missing",
            ),
            ("    notes: { resources: [notes] }\n", "socket is missing"),
            (
                "    notes: { plugin: notes }\n",
                "plugin \"notes\" is not a built-in sidecar of this gateway",
            ),
            ("    github: { plugin: echo }\n", "builtin, plugin, host"),
            // one socket is one sidecar: another there would answer as it, with its credentials
            (
                "    echo: { plugin: echo }\n    echo-old: { plugin: echo, socket: /run/sekimore-plugins/echo/plugin.sock }\n",
                "echo and echo-old have one socket (/run/sekimore-plugins/echo/plugin.sock)",
            ),
            (
                "    echo: { builtin: echo, socket: /run/x/s.sock, resources: [echo] }\n    notes: { socket: /run/x/s.sock, resources: [notes] }\n",
                "echo and notes have one socket",
            ),
            (
                "    echo: { builtin: echo, socket: /run/x/s.sock, resources: [echo] }\n    notes: { socket: /run/x/./y/../s.sock, resources: [notes] }\n",
                "echo and notes have one socket",
            ),
            // a plugin's socket is on its own volume
            (
                "    echo-old: { plugin: echo, socket: /run/sekimore-sidecars/echo-old.sock }\n",
                "relay.sidecars.echo-old: socket /run/sekimore-sidecars/echo-old.sock is not on the plugin's own volume; leave socket out (it is /run/sekimore-plugins/echo-old/plugin.sock)",
            ),
            (
                "    echo-old: { plugin: echo, socket: /run/sekimore-plugins/echo/plugin.sock }\n",
                "is not on the plugin's own volume",
            ),
            (
                "    echo-old: { plugin: echo, socket: /run/sekimore-plugins/echo-old/../echo/plugin.sock }\n",
                "is not on the plugin's own volume",
            ),
        ] {
            let e = p(&body(sidecars, ""))
                .unwrap()
                .resolve()
                .unwrap_err()
                .to_string();
            assert!(e.contains(says), "{sidecars}: {e}");
        }
    }
}
