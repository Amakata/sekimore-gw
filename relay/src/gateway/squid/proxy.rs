//! `src/proxy_manager.py` `ProxyManager`: `squid.conf` from the template, and Squid started,
//! reconfigured and stopped through the [`Runner`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::pyformat::{self, repr};
use super::store::credential_problem;
use super::{decode_utf8, py_oserror_at, universal_newlines, Journal, Raised};
use crate::gateway::runner::{RunError, Runner};
use crate::settings::{py, PyInt, Secret};

/// `STORE_HOLD_PAGE`: the name Squid's `X-Squid-Error` header carries, which `check` and
/// `sgw verify` read (#275).
pub const STORE_HOLD_PAGE: &str = "ERR_SEKIMORE_STORE_LOCKED";
/// `STORE_HOLD_HTML`
pub const STORE_HOLD_HTML: &str =
    "<html><head><title>sekimore-gw: the secret store is locked</title></head>\n\
<body><h1>sekimore-gw: the secret store is locked</h1>\n\
<p>The upstream proxy's credential is sealed in the gateway's secret store, and nobody \
has unlocked it since the gateway started. Nothing is forwarded until then, so that no \
program asks you for the proxy password: that password belongs in the store, not in \
an editor or an agent.</p>\n\
<p>Ask a human to run, on the host: <code>sgw unlock</code></p>\n\
</body></html>\n";

/// Where the template is read, the configuration written, and the hold's page put.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquidPaths {
    pub template: PathBuf,
    /// `constants.SQUID_TEMPLATE_FALLBACK` (#558): read when nothing is at `template`
    pub template_fallback: Option<PathBuf>,
    pub output: PathBuf,
    pub error_templates: PathBuf,
}

/// Where the project template's compose mounts `config/squid` (#558): a directory, not the file
/// at the default `template`.
pub const TEMPLATE_FALLBACK: &str = "/etc/squid/templates/squid.conf.template";

impl SquidPaths {
    /// `constants.SQUID_TEMPLATE_PATH`, `SQUID_CONFIG_PATH`, `SQUID_ERROR_TEMPLATE_DIR`: the
    /// environment variables, or the image's paths. A template named by the environment is the
    /// one place; the default has the project template's mount as its fallback.
    pub fn from_env() -> SquidPaths {
        SquidPaths::from_lookup(&|k| std::env::var_os(k))
    }

    /// [`SquidPaths::from_env`] with `lookup` standing in for the environment. A value that is
    /// not UTF-8 reads as unset for the path (as `std::env::var` does) but still removes the
    /// fallback.
    pub fn from_lookup(lookup: &dyn Fn(&str) -> Option<OsString>) -> SquidPaths {
        let env = |k: &str, d: &str| {
            PathBuf::from(
                lookup(k)
                    .and_then(|v| v.into_string().ok())
                    .unwrap_or_else(|| d.into()),
            )
        };
        SquidPaths {
            template: env("SEKIMORE_SQUID_TEMPLATE", "/etc/squid/squid.conf.template"),
            template_fallback: lookup("SEKIMORE_SQUID_TEMPLATE")
                .is_none()
                .then(|| PathBuf::from(TEMPLATE_FALLBACK)),
            output: env("SEKIMORE_SQUID_CONFIG", "/etc/squid/squid.conf"),
            error_templates: env(
                "SEKIMORE_SQUID_ERROR_TEMPLATES",
                "/usr/share/squid/errors/templates",
            ),
        }
    }
}

/// `ProxyManager`'s constructor arguments, apart from the credential and the hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquidSettings {
    pub paths: SquidPaths,
    /// `port`: the orchestrator never passes `proxy.port`, so this is 3128 (difference ledger
    /// candidate: `proxy.port` does not reach `http_port`)
    pub port: PyInt,
    pub cache_enabled: bool,
    pub cache_size_mb: PyInt,
    pub upstream_proxy: Option<String>,
    pub upstream_proxy_tls: bool,
    pub upstream_dns: String,
    /// #178: refused whatever a name resolves to
    pub denied_destinations: Vec<String>,
    /// the exceptions to them
    pub allowed_destinations: Vec<String>,
}

/// `ProxyManager`.
pub struct Squid {
    pub settings: SquidSettings,
    pub username: Option<Secret>,
    pub password: Option<Secret>,
    /// #275: refuse every request with a 503 naming `sgw unlock`
    pub hold_for_store: bool,
    runner: Box<dyn Runner>,
    journal: Journal,
}

impl std::fmt::Debug for Squid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Squid")
            .field("settings", &self.settings)
            .field("username", &self.username)
            .field("password", &self.password)
            .field("hold_for_store", &self.hold_for_store)
            .finish_non_exhaustive()
    }
}

/// #533: what `login=` may carry as it is; everything else is `%XX` of its UTF-8 bytes.
fn login_as_is(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~')
}

/// `squid_login_escape`: `value` written so that `cache_peer … login=` reads it back unchanged.
pub fn squid_login_escape(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if login_as_is(c) {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// `_LOGIN_IN_TEXT.sub("login=***", text)`: `login=` and the non-whitespace after it.
fn mask_login(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("login=") {
        let after = rest.get(i + 6..).unwrap_or_default();
        let run = after
            .char_indices()
            .find(|(_, c)| py::is_space(*c))
            .map(|(j, _)| j)
            .unwrap_or(after.len());
        if run == 0 {
            // `\S+` needs one character: no match here, the search goes on after `l`
            out.push_str(rest.get(..i + 1).unwrap_or_default());
            rest = rest.get(i + 1..).unwrap_or_default();
            continue;
        }
        out.push_str(rest.get(..i).unwrap_or_default());
        out.push_str("login=***");
        rest = after.get(run..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

fn truthy(s: &Option<Secret>) -> Option<&str> {
    s.as_ref().map(Secret::expose).filter(|s| !s.is_empty())
}

impl Squid {
    pub fn new(
        settings: SquidSettings,
        username: Option<Secret>,
        password: Option<Secret>,
        hold_for_store: bool,
        runner: Box<dyn Runner>,
        journal: Journal,
    ) -> Squid {
        Squid {
            settings,
            username,
            password,
            hold_for_store,
            runner,
            journal,
        }
    }

    fn upstream(&self) -> Option<&str> {
        self.settings
            .upstream_proxy
            .as_deref()
            .filter(|u| !u.is_empty())
    }

    /// `generate_config`: true when the file was written.
    pub fn generate_config(
        &mut self,
        allowed_domains: &[String],
        relayed_domains: &[String],
    ) -> bool {
        match self.try_generate(allowed_domains, relayed_domains) {
            Ok(written) => written,
            Err(e) => {
                let e = self.redacted(&e);
                self.journal
                    .error(&format!("Failed to generate Squid config: {e}"));
                false
            }
        }
    }

    /// The body of `generate_config`'s `try`: Ok(false) where it returns False, Err(str(e))
    /// where an exception reaches its `except Exception`.
    fn try_generate(&mut self, allowed: &[String], relayed: &[String]) -> Result<bool, String> {
        let paths = &self.settings.paths;
        let Some(template_path) = std::iter::once(Some(&paths.template))
            .chain(std::iter::once(paths.template_fallback.as_ref()))
            .flatten()
            .find(|p| p.exists())
            .cloned()
        else {
            let message = self.template_missing();
            self.journal.error(&message);
            return Ok(false);
        };
        let bytes = std::fs::read(&template_path).map_err(|e| py_oserror_at(&e, &template_path))?;
        let template = decode_utf8(bytes)?;

        let domain_acls = self.domain_acls(allowed);
        let (relayed_acls, relayed_rule) = relayed_denial(relayed);
        let cache_config = self.cache_config();
        let upstream_config = self.upstream_proxy_config();

        let template = self.ensure_relay_placeholders(template);
        let template = self.ensure_relay_localhost_placeholders(template);
        let template = self.ensure_destination_placeholders(template);
        let template = ensure_store_hold_placeholder(template);

        let (denied_acls, denied_rule) = self.denied_destinations();
        let (localhost_acl, localhost_rule) = self.relay_localhost_allow();

        let hold_rule = self.store_hold();
        if !hold_rule.is_empty() && !self.write_store_hold_page()? {
            return Ok(false);
        }

        let port = self.settings.port.to_string();
        let config = pyformat::format(
            &template,
            &[
                ("STORE_HOLD_RULE", &hold_rule),
                ("PROXY_PORT", &port),
                ("ALLOWED_DOMAINS_ACL", &domain_acls),
                ("RELAYED_DOMAINS_ACL", &relayed_acls),
                ("RELAYED_DOMAINS_RULE", relayed_rule),
                ("RELAY_LOCALHOST_ACL", localhost_acl),
                ("RELAY_LOCALHOST_RULE", localhost_rule),
                ("DENIED_DESTINATIONS_ACL", &denied_acls),
                ("DENIED_DESTINATIONS_RULE", &denied_rule),
                ("CACHE_CONFIG", &cache_config),
                ("UPSTREAM_PROXY_CONFIG", &upstream_config),
                ("DNS_NAMESERVERS", &self.settings.upstream_dns),
            ],
        )
        .map_err(|e| e.message)?;

        if !localhost_rule.is_empty() && !relay_localhost_allow_is_placed(&config) {
            self.journal.error(
                "Squid config would not let the relay out (the localhost allow is missing \
                 or misplaced); refusing to write it",
            );
            return Ok(false);
        }
        if !relayed.is_empty() && !config.contains("http_access deny relayed_domains") {
            self.journal
                .error("Squid config would not refuse the relayed domains; refusing to write it");
            return Ok(false);
        }
        if !self.settings.denied_destinations.is_empty()
            && !config.contains("http_access deny denied_destinations")
        {
            self.journal.error(
                "Squid config would not refuse the denied destinations; refusing to write it",
            );
            return Ok(false);
        }
        // #557: a template that allows the exceptions outright (copied from a config generated
        // before the fix) would serve any name at those addresses.
        if allows_allowed_destinations(&config) {
            self.journal.error(&format!(
                "Squid template allows allowed_destinations outright, which serves any name \
                 at those addresses; remove the line 'http_access allow allowed_destinations' \
                 from {}. Refusing to write the config",
                template_path.display()
            ));
            return Ok(false);
        }

        let output = self.settings.paths.output.clone();
        if let Some(parent) = output.parent() {
            mkdir_parents(parent)?;
        }
        // `open(path, "w")`: created with the process's umask, or truncated keeping its mode
        std::fs::write(&output, config.as_bytes()).map_err(|e| py_oserror_at(&e, &output))?;
        self.journal.info(
            "Squid config generated",
            &[
                ("output_path", output.display().to_string()),
                ("domains_count", allowed.len().to_string()),
            ],
        );
        Ok(true)
    }

    /// `_ensure_relay_placeholders`: a template from before the relayed-domain rule gets it.
    fn ensure_relay_placeholders(&self, template: String) -> String {
        if template.contains("{RELAYED_DOMAINS_RULE}") {
            return template;
        }
        let allow_rule = "http_access allow allowed_domains";
        if !template.contains(allow_rule) {
            self.journal.error(
                "Squid template has neither the relayed-domain placeholders nor the expected \
                 allow rule; cannot place the deny rule",
            );
            return template;
        }
        self.journal.info(
            "Squid template predates the relayed-domain rule; inserting it",
            &[],
        );
        template
            .replacen(
                allow_rule,
                &format!("{{RELAYED_DOMAINS_RULE}}\n\n{allow_rule}"),
                1,
            )
            .replacen(
                "{ALLOWED_DOMAINS_ACL}",
                "{ALLOWED_DOMAINS_ACL}\n{RELAYED_DOMAINS_ACL}",
                1,
            )
    }

    /// `_template_missing` (#558): where the template was looked for, and the fix.
    fn template_missing(&self) -> String {
        let paths = &self.settings.paths;
        match &paths.template_fallback {
            None => format!("Template not found: {}", paths.template.display()),
            Some(f) => format!(
                "Template not found: {} (nor {}). Squid is not running the generated \
                 configuration; mount the project's config/squid/squid.conf.template at one of \
                 those paths",
                paths.template.display(),
                f.display()
            ),
        }
    }

    /// `_ensure_destination_placeholders` (#178).
    fn ensure_destination_placeholders(&self, template: String) -> String {
        if template.contains("{DENIED_DESTINATIONS_RULE}") {
            return template;
        }
        let allow_rule = "http_access allow allowed_domains";
        if !template.contains(allow_rule) {
            self.journal.error(
                "Squid template has neither the destination placeholders nor the expected \
                 allow rule; cannot place the deny rule",
            );
            return template;
        }
        self.journal.info(
            "Squid template predates the denied-destination rule; inserting it",
            &[],
        );
        let block = "{DENIED_DESTINATIONS_ACL}\n{DENIED_DESTINATIONS_RULE}\n\n";
        let relay_acl = "{RELAY_LOCALHOST_ACL}";
        if template.contains(relay_acl) {
            return template.replacen(relay_acl, &format!("{block}{relay_acl}"), 1);
        }
        template.replacen(allow_rule, &format!("{block}{allow_rule}"), 1)
    }

    /// `_ensure_relay_localhost_placeholders` (#205).
    fn ensure_relay_localhost_placeholders(&self, template: String) -> String {
        if template.contains("{RELAY_LOCALHOST_RULE}") {
            return template;
        }
        let relayed_rule = "{RELAYED_DOMAINS_RULE}";
        if !template.contains(relayed_rule) {
            self.journal.error(
                "Squid template has neither the localhost placeholders nor the relayed-domain \
                 rule; cannot place the relay's allow",
            );
            return template;
        }
        self.journal.info(
            "Squid template predates the relay's localhost allow; inserting it",
            &[],
        );
        template.replacen(
            relayed_rule,
            &format!("{{RELAY_LOCALHOST_ACL}}\n{{RELAY_LOCALHOST_RULE}}\n\n{relayed_rule}"),
            1,
        )
    }

    /// `_generate_domain_acls`: names a wildcard covers are left out (Squid refuses both).
    fn domain_acls(&self, domains: &[String]) -> String {
        let normalized: Vec<(&str, &str)> = domains
            .iter()
            .map(|d| {
                let n = if d.starts_with("*.") {
                    d.get(1..).unwrap_or_default()
                } else {
                    d.as_str()
                };
                (d.as_str(), n)
            })
            .collect();
        let covered: Vec<&str> = normalized
            .iter()
            .filter(|(_, n)| n.starts_with('.'))
            .map(|(_, n)| n.trim_start_matches('.'))
            .collect();
        let mut lines = Vec::new();
        let mut seen: Vec<&str> = Vec::new();
        for (original, name) in normalized {
            if seen.contains(&name) {
                continue;
            }
            if !name.starts_with('.') {
                let mut parent = name;
                let mut is_covered = false;
                while !parent.is_empty() {
                    if covered.contains(&parent) {
                        self.journal.info(
                            "Squid ACL: domain omitted, a wildcard already covers it",
                            &[
                                ("domain", original.to_string()),
                                ("covered_by", format!(".{parent}")),
                            ],
                        );
                        is_covered = true;
                        break;
                    }
                    parent = parent.split_once('.').map(|(_, r)| r).unwrap_or("");
                }
                if !is_covered {
                    seen.push(name);
                    lines.push(format!("acl allowed_domains dstdomain {name}"));
                }
                continue;
            }
            seen.push(name);
            lines.push(format!("acl allowed_domains dstdomain {name}"));
        }
        lines.join("\n")
    }

    /// `_generate_relay_localhost_allow` (#205): only with an upstream proxy.
    fn relay_localhost_allow(&self) -> (&'static str, &'static str) {
        if self.upstream().is_none() {
            return ("", "");
        }
        (
            "acl relay_localhost src 127.0.0.1/32",
            "# The relay's own requests (#205). It reaches the upstream proxy through Squid\n\
             # when that proxy speaks TLS, because Squid's OpenSSL has key exchanges rustls\n\
             # has not. Above the deny below: the relayed domains are what the relay asks for.\n\
             # Nothing in dev can match this -- INPUT is DROP except on lan_if, and 127.0.0.1\n\
             # is not routable from there -- and the relay asks only for hosts its own policy\n\
             # already allowed\n\
             http_access allow relay_localhost",
        )
    }

    /// `_generate_denied_destinations` (#178).
    fn denied_destinations(&self) -> (String, String) {
        if self.settings.denied_destinations.is_empty() {
            return (String::new(), String::new());
        }
        let mut denied = self.settings.denied_destinations.clone();
        denied.sort();
        let mut acl = denied
            .iter()
            .map(|c| format!("acl denied_destinations dst {c}"))
            .collect::<Vec<_>>()
            .join("\n");
        // #557: the exceptions negate the deny, lifting it and nothing else. They used to be an
        // `allow` placed first, which served any name at those addresses. No exceptions, no ACL:
        // an ACL with no values is a Squid error.
        let mut deny = String::from("http_access deny denied_destinations");
        let mut allowed = self.settings.allowed_destinations.clone();
        allowed.sort();
        if !allowed.is_empty() {
            acl.push('\n');
            acl.push_str(
                &allowed
                    .iter()
                    .map(|c| format!("acl allowed_destinations dst {c}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
            deny.push_str(" !allowed_destinations");
        }
        let rule = format!(
            "# An allowed name is not an allowed destination: refuse IMDS, loopback and the\n\
             # private ranges whatever an allowlisted domain resolves to (#178)\n{deny}"
        );
        (acl, rule)
    }

    /// `_generate_cache_config`.
    fn cache_config(&self) -> String {
        if !self.settings.cache_enabled {
            return "cache deny all".into();
        }
        format!(
            "cache_dir ufs /var/spool/squid {} 16 256\nmaximum_object_size 100 MB\ncache_mem 256 MB",
            self.settings.cache_size_mb
        )
    }

    /// `_login_problem` (#533): why the credential cannot go into `login=`, when there is one.
    fn login_problem(&self) -> Option<String> {
        let (u, p) = (truthy(&self.username)?, truthy(&self.password)?);
        credential_problem(u, p)
    }

    /// `_generate_store_hold` (#275): the first `http_access` rule while the store holds the
    /// credential, or while the credential cannot be written (#533).
    fn store_hold(&self) -> String {
        if !((self.hold_for_store || self.login_problem().is_some()) && self.upstream().is_some()) {
            return String::new();
        }
        format!(
            "# #275: the upstream proxy's credential is in the locked secret store\n\
             acl sekimore_store_locked src all\n\
             deny_info 503:{STORE_HOLD_PAGE} sekimore_store_locked\n\
             http_access deny sekimore_store_locked"
        )
    }

    /// `_write_store_hold_page`: Ok(false) when it could not be written (logged); Err for a page
    /// that is there and not UTF-8 (Python's `UnicodeDecodeError`, not an `OSError`).
    fn write_store_hold_page(&self) -> Result<bool, String> {
        let path = self.settings.paths.error_templates.join(STORE_HOLD_PAGE);
        let attempt = (|| -> Result<Result<(), String>, String> {
            if path.exists() {
                let bytes = match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(e) => return Ok(Err(py_oserror_at(&e, &path))),
                };
                if decode_utf8(bytes)? == STORE_HOLD_HTML {
                    return Ok(Ok(()));
                }
            }
            if let Some(parent) = path.parent() {
                if let Err(e) = mkdir_parents(parent) {
                    return Ok(Err(e));
                }
            }
            Ok(std::fs::write(&path, STORE_HOLD_HTML).map_err(|e| py_oserror_at(&e, &path)))
        })()?;
        match attempt {
            Ok(()) => Ok(true),
            Err(e) => {
                self.journal.error(&format!(
                    "could not write Squid's error page {}: {e}",
                    path.display()
                ));
                Ok(false)
            }
        }
    }

    /// `_generate_upstream_proxy_config`.
    fn upstream_proxy_config(&self) -> String {
        let Some(upstream) = self.upstream() else {
            return "# No upstream proxy configured".into();
        };
        let parts: Vec<&str> = upstream.split(':').collect();
        let [host, port] = parts.as_slice() else {
            self.journal
                .error(&format!("Invalid upstream proxy format: {upstream}"));
            return "# Invalid upstream proxy configuration".into();
        };
        let tls = self.settings.upstream_proxy_tls;
        let mut options = String::new();
        if tls {
            options.push_str(" tls");
        }
        if let Some(problem) = self.login_problem() {
            self.journal.error(&format!(
                "the upstream proxy credential is not written into Squid's config: {problem}"
            ));
        } else if let (Some(user), Some(password)) =
            (truthy(&self.username), truthy(&self.password))
        {
            options.push_str(&format!(
                " login={}:{}",
                squid_login_escape(user),
                squid_login_escape(password)
            ));
            self.journal.info(
                "Upstream proxy configured with Basic authentication",
                &[
                    ("host", host.to_string()),
                    ("port", port.to_string()),
                    ("username", user.to_string()),
                    ("tls", py_bool(tls)),
                ],
            );
        } else {
            self.journal.info(
                "Upstream proxy configured without authentication",
                &[
                    ("host", host.to_string()),
                    ("port", port.to_string()),
                    ("tls", py_bool(tls)),
                ],
            );
        }
        format!(
            "# Upstream proxy configuration\n\
             cache_peer {host} parent {port} 0 no-query default{options}\n\
             never_direct allow all\n\
             negative_dns_ttl 5 seconds"
        )
    }

    /// `_redacted` (#533): `login=` values and the password, raw and escaped, taken out of text
    /// Squid wrote (it quotes the line it fails on) before it is logged.
    pub fn redacted(&self, text: &str) -> String {
        let mut text = mask_login(text);
        if let Some(password) = truthy(&self.password) {
            let escaped = squid_login_escape(password);
            let mut forms = vec![password.to_string()];
            if escaped != password {
                forms.push(escaped);
            }
            forms.sort_by_key(|f| std::cmp::Reverse(f.chars().count()));
            for form in forms {
                text = text.replace(&form, "***");
            }
        }
        text
    }

    /// Squid's stderr as `text=True` read it, masked.
    fn stderr(&self, stderr: &str) -> String {
        self.redacted(&universal_newlines(stderr))
    }

    /// `reload_config`: `squid -k reconfigure`. An error Python did not catch is `Err`.
    pub fn reload_config(&mut self) -> Result<bool, Raised> {
        match self.run(&["squid", "-k", "reconfigure"])? {
            Some(out) if out.status == 0 => {
                self.journal.info("Squid config reloaded", &[]);
                Ok(true)
            }
            Some(out) => {
                let e = self.stderr(&out.stderr);
                self.journal.error(&format!("Failed to reload Squid: {e}"));
                Ok(false)
            }
            None => {
                self.journal.error("squid command not found");
                Ok(false)
            }
        }
    }

    /// `start`: `squid -z`, then `squid -N` left running.
    pub fn start(&mut self) -> Result<bool, Raised> {
        self.journal
            .info("Initializing Squid cache directories", &[]);
        match self.run(&["squid", "-z"])? {
            None => {
                self.journal.error("squid command not found");
                return Ok(false);
            }
            Some(out) if out.status != 0 => {
                let e = self.stderr(&out.stderr);
                self.journal
                    .error(&format!("Squid cache initialization failed: {e}"));
            }
            Some(_) => {}
        }
        let argv = argv(&["squid", "-N"]);
        match self.runner.spawn(&argv) {
            Ok(()) => {}
            Err(RunError::NotFound) => {
                self.journal.error("squid command not found");
                return Ok(false);
            }
            Err(e) => return Err(raised(&e)),
        }
        self.journal.info("Squid proxy started", &[]);
        Ok(true)
    }

    /// `stop`: `squid -k shutdown`. A missing `squid` is not caught there, so it is `Err`.
    pub fn stop(&mut self) -> Result<bool, Raised> {
        match self.run(&["squid", "-k", "shutdown"])? {
            Some(out) if out.status == 0 => {
                self.journal.info("Squid proxy stopped", &[]);
                Ok(true)
            }
            Some(out) => {
                let e = self.stderr(&out.stderr);
                self.journal.error(&format!("Failed to stop Squid: {e}"));
                Ok(false)
            }
            None => Err(raised(&RunError::NotFound)),
        }
    }

    /// One command to its end: None when the binary is missing, Err for another failure to run.
    fn run(&mut self, args: &[&str]) -> Result<Option<crate::gateway::runner::Output>, Raised> {
        match self.runner.run(&argv(args), None) {
            Ok(out) => Ok(Some(out)),
            Err(RunError::NotFound) => Ok(None),
            Err(e) => Err(raised(&e)),
        }
    }
}

fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

/// The `OSError` `subprocess` raises for `squid`: `[Errno 13] Permission denied: 'squid'`.
fn raised(e: &RunError) -> Raised {
    let text = match e {
        RunError::NotFound => "[Errno 2] No such file or directory".to_string(),
        RunError::Timeout => "timed out".to_string(),
        RunError::Spawn(s) => match s.rfind(" (os error ") {
            Some(i) => {
                let n = s
                    .get(i + 11..)
                    .and_then(|r| r.strip_suffix(')'))
                    .unwrap_or_default();
                format!("[Errno {n}] {}", s.get(..i).unwrap_or_default())
            }
            None => s.clone(),
        },
    };
    Raised(format!("{text}: {}", repr("squid")))
}

fn py_bool(b: bool) -> String {
    if b { "True" } else { "False" }.into()
}

/// `_generate_relayed_denial`: both empty when nothing is relayed.
fn relayed_denial(relayed: &[String]) -> (String, &'static str) {
    if relayed.is_empty() {
        return (String::new(), "");
    }
    let mut sorted = relayed.to_vec();
    sorted.sort();
    let acl = sorted
        .iter()
        .map(|d| format!("acl relayed_domains dstdomain {d}"))
        .collect::<Vec<_>>()
        .join("\n");
    (
        acl,
        "# Domains the relay owns. Squid must not serve them: it resolves through Docker's\n\
         # DNS and never sees the DNS filter, so serving one here would reach the real\n\
         # upstream with none of the project's policy applied\n\
         http_access deny relayed_domains",
    )
}

/// `_allows_allowed_destinations` (#557): a line beginning `http_access allow allowed_destinations`.
fn allows_allowed_destinations(config: &str) -> bool {
    config.lines().any(|line| {
        line.split_whitespace()
            .take(3)
            .eq(["http_access", "allow", "allowed_destinations"])
    })
}

/// `_relay_localhost_allow_is_placed` (#205): the allow above the denies it must outrank and
/// below #178's.
fn relay_localhost_allow_is_placed(config: &str) -> bool {
    let Some(allow) = config.find("http_access allow relay_localhost") else {
        return false;
    };
    for deny in ["http_access deny relayed_domains", "http_access deny all"] {
        if config.find(deny).is_some_and(|at| at < allow) {
            return false;
        }
    }
    // no destination deny at all passes, as `find`'s -1 did
    config
        .find("http_access deny denied_destinations")
        .is_none_or(|at| at < allow)
}

/// `_ensure_store_hold_placeholder` (#275): above the port checks, or the allowlist's allow.
fn ensure_store_hold_placeholder(template: String) -> String {
    if template.contains("{STORE_HOLD_RULE}") {
        return template;
    }
    for anchor in [
        "http_access deny !Safe_ports",
        "http_access allow allowed_domains",
    ] {
        if template.contains(anchor) {
            return template.replacen(anchor, &format!("{{STORE_HOLD_RULE}}\n\n{anchor}"), 1);
        }
    }
    template
}

/// `Path.mkdir(parents=True, exist_ok=True)`, with the error Python raises (the path whose
/// `mkdir` failed in it).
fn mkdir_parents(path: &Path) -> Result<(), String> {
    // a relative file's parent: Python's `Path(".")`, which exists
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match std::fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match path.parent() {
                Some(parent) if parent != path && !parent.as_os_str().is_empty() => {
                    mkdir_parents(parent)?
                }
                _ => return Err(py_oserror_at(&e, path)),
            }
            match std::fs::create_dir(path) {
                Ok(()) => Ok(()),
                Err(_) if path.is_dir() => Ok(()),
                Err(e) => Err(py_oserror_at(&e, path)),
            }
        }
        Err(_) if path.is_dir() => Ok(()),
        Err(e) => Err(py_oserror_at(&e, path)),
    }
}

#[cfg(test)]
mod tests;
