//! `tests/unit/test_proxy_manager.py`, case by case (the PR's table maps the names). The
//! byte-for-byte agreement with Python is the harness's (`relay/tests/equivalence/squid.rs`);
//! these hold the properties each pytest case names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::gateway::runner::testing::{failed, Recording};
use crate::gateway::runner::Output;

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

const DEFAULT_TEMPLATE: &str = "config/squid/squid.conf.template";
const PROJECT_TEMPLATE: &str =
    "relay/templates/devcontainer/.devcontainer/config/squid/squid.conf.template";

struct Fixture {
    dir: tempfile::TempDir,
    journal: Journal,
    runner: Recording,
}

impl Fixture {
    fn new() -> Fixture {
        Fixture {
            dir: tempfile::tempdir().unwrap(),
            journal: Journal::recording(),
            runner: Recording::new(|_| Ok(Output::default())),
        }
    }

    fn template(&self, text: &str) -> PathBuf {
        let p = self.dir.path().join("squid.conf.template");
        std::fs::write(&p, text).unwrap();
        p
    }

    fn out(&self) -> PathBuf {
        self.dir.path().join("squid.conf")
    }

    fn written(&self) -> String {
        std::fs::read_to_string(self.out()).unwrap_or_default()
    }

    fn settings(&self, template: PathBuf) -> SquidSettings {
        SquidSettings {
            paths: SquidPaths {
                template,
                template_fallback: None,
                output: self.out(),
                error_templates: self.dir.path().join("errors"),
            },
            port: 3128,
            cache_enabled: false,
            cache_size_mb: 10000,
            upstream_proxy: None,
            upstream_proxy_tls: false,
            upstream_dns: "127.0.0.11".into(),
            denied_destinations: Vec::new(),
            allowed_destinations: Vec::new(),
        }
    }

    fn squid(&self, settings: SquidSettings) -> Squid {
        Squid::new(
            settings,
            None,
            None,
            false,
            Box::new(self.runner.clone()),
            self.journal.clone(),
        )
    }

    fn messages(&self) -> Vec<String> {
        self.journal.take().into_iter().map(|e| e.message).collect()
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn secret(v: &str) -> Option<Secret> {
    Some(Secret::new(v.into()))
}

/// Every `acl allowed_domains` name, in order.
fn acls(squid: &Squid, domains: &[&str]) -> Vec<String> {
    squid
        .domain_acls(&s(domains))
        .lines()
        .map(|l| {
            l.trim_start_matches("acl allowed_domains dstdomain ")
                .to_string()
        })
        .filter(|l| !l.is_empty())
        .collect()
}

// it_initializes_with_default_paths / it_initializes_with_custom_paths
#[test]
fn the_paths_come_from_the_environment_or_the_images_defaults() {
    // the process's own environment is not changed here; the defaults are what the image uses
    if std::env::var_os("SEKIMORE_SQUID_CONFIG").is_none()
        && std::env::var_os("SEKIMORE_SQUID_TEMPLATE").is_none()
    {
        let p = SquidPaths::from_env();
        assert_eq!(p.template, PathBuf::from("/etc/squid/squid.conf.template"));
        // #558: where the project template's compose mounts config/squid
        assert_eq!(
            p.template_fallback,
            Some(PathBuf::from("/etc/squid/templates/squid.conf.template"))
        );
        assert_eq!(p.output, PathBuf::from("/etc/squid/squid.conf"));
    } else if std::env::var_os("SEKIMORE_SQUID_TEMPLATE").is_some() {
        // a template named by the environment is the one place
        assert_eq!(SquidPaths::from_env().template_fallback, None);
    }
}

/// A template named by the environment is the one place: no fallback, so with nothing there
/// nothing is written even when a file sits at the fallback path. Unset, the default has the
/// project template's mount as its fallback.
/// (was test_proxy_manager.py: describe_the_template_is_found_where_the_project_template_mounts_it::a_path_named_by_the_environment_is_the_only_place)
#[test]
fn a_path_named_by_the_environment_is_the_only_place() {
    let f = Fixture::new();
    let named = f.dir.path().join("named.template");
    let p = SquidPaths::from_lookup(&|k| {
        (k == "SEKIMORE_SQUID_TEMPLATE").then(|| named.clone().into_os_string())
    });
    assert_eq!(p.template, named);
    assert_eq!(p.template_fallback, None);

    let unset = SquidPaths::from_lookup(&|_| None);
    assert_eq!(
        unset.template,
        PathBuf::from("/etc/squid/squid.conf.template")
    );
    assert_eq!(
        unset.template_fallback,
        Some(PathBuf::from(TEMPLATE_FALLBACK))
    );
    assert_eq!(
        TEMPLATE_FALLBACK,
        "/etc/squid/templates/squid.conf.template"
    );
    assert_eq!(unset.output, PathBuf::from("/etc/squid/squid.conf"));

    // a file where the fallback would be is not read when the environment named the template
    let body = "{ALLOWED_DOMAINS_ACL}\n{CACHE_CONFIG}\n{UPSTREAM_PROXY_CONFIG}\n{DNS_NAMESERVERS}";
    let fallback = f.dir.path().join("templates").join("squid.conf.template");
    std::fs::create_dir(fallback.parent().unwrap()).unwrap();
    std::fs::write(&fallback, format!("# fallback\n{body}")).unwrap();
    let mut st = f.settings(named.clone());
    st.paths.template_fallback = p.template_fallback;
    let mut q = f.squid(st);
    assert!(!q.generate_config(&s(&["example.com"]), &[]));
    assert!(!f.out().exists());
    assert_eq!(
        f.messages(),
        [format!("Template not found: {}", named.display())]
    );
}

// it_generates_domain_acls, it_generates_wildcard_domain_acls,
// describe_redundant_allowlist_entries_are_dropped
#[test]
fn wildcards_cover_their_names_and_repeats_go() {
    let f = Fixture::new();
    let q = f.squid(f.settings(repo(DEFAULT_TEMPLATE)));
    assert_eq!(
        acls(&q, &["example.com", "test.org", "*.subdomain.com"]),
        ["example.com", "test.org", ".subdomain.com"]
    );
    assert_eq!(
        acls(&q, &["deb.debian.org", ".debian.org"]),
        [".debian.org"]
    );
    assert_eq!(
        acls(&q, &[".debian.org", "deb.debian.org"]),
        [".debian.org"]
    );
    assert_eq!(acls(&q, &["debian.org", ".debian.org"]), [".debian.org"]);
    assert_eq!(
        acls(
            &q,
            &[
                "production.cloudflare.docker.com",
                "download.docker.com",
                ".docker.com"
            ]
        ),
        [".docker.com"]
    );
    assert_eq!(
        acls(&q, &["a.b.example.com", ".example.com"]),
        [".example.com"]
    );
    assert_eq!(
        acls(&q, &["github.com", "api.github.com"]),
        ["github.com", "api.github.com"]
    );
    assert_eq!(acls(&q, &["dup.com", "dup.com"]), ["dup.com"]);
    assert_eq!(acls(&q, &["*.x.com", ".x.com"]), [".x.com"]);
    // each omission is logged with what covers it
    let events = f.journal.take();
    let omitted: Vec<_> = events
        .iter()
        .filter(|e| e.message == "Squid ACL: domain omitted, a wildcard already covers it")
        .collect();
    assert_eq!(
        omitted[0].fields,
        [
            ("domain".into(), "deb.debian.org".into()),
            ("covered_by".into(), ".debian.org".into())
        ]
    );
}

/// The same rule as `Rules::squid_allow`, which the DNS part and the config reading use.
#[test]
fn the_acls_agree_with_rules_squid_allow() {
    let f = Fixture::new();
    let q = f.squid(f.settings(repo(DEFAULT_TEMPLATE)));
    let text = "allow_domains: [github.com, .debian.org, deb.debian.org, '*.x.com', pypi.org, pypi.org, a.x.com]\ndomain_handlers:\n  github.com: {handler: github}\n";
    let settings = crate::settings::parse(text, &|_| None).unwrap();
    let rules = crate::settings::rules::Rules::build(&settings, None);
    let allow = settings.proxy_allow_domains();
    let mine: Vec<String> = acls(&q, &allow.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(mine, rules.squid_allow());
}

// it_generates_cache_config_when_enabled / _when_disabled / _with_custom_size
#[test]
fn the_cache_block() {
    let f = Fixture::new();
    let mut st = f.settings(repo(DEFAULT_TEMPLATE));
    assert_eq!(f.squid(st.clone()).cache_config(), "cache deny all");
    st.cache_enabled = true;
    st.cache_size_mb = 5000;
    assert_eq!(
        f.squid(st).cache_config(),
        "cache_dir ufs /var/spool/squid 5000 16 256\nmaximum_object_size 100 MB\ncache_mem 256 MB"
    );
}

// it_generates_upstream_proxy_config_when_set / _with_tls / _with_tls_and_auth / _without_tls /
// _when_not_set, it_supports_upstream_proxy_authentication
#[test]
fn the_upstream_block_in_every_variant() {
    let f = Fixture::new();
    let mut st = f.settings(repo(DEFAULT_TEMPLATE));
    assert_eq!(
        f.squid(st.clone()).upstream_proxy_config(),
        "# No upstream proxy configured"
    );
    st.upstream_proxy = Some("proxy.example.com:8080".into());
    let plain = f.squid(st.clone()).upstream_proxy_config();
    assert_eq!(
        plain,
        "# Upstream proxy configuration\ncache_peer proxy.example.com parent 8080 0 no-query default\nnever_direct allow all\nnegative_dns_ttl 5 seconds"
    );
    st.upstream_proxy_tls = true;
    let mut q = f.squid(st.clone());
    assert!(q.upstream_proxy_config().contains("default tls\n"));
    q.username = secret("alice");
    q.password = secret("not-a-real-pw");
    assert!(q
        .upstream_proxy_config()
        .contains("cache_peer proxy.example.com parent 8080 0 no-query default tls login=alice:not-a-real-pw\n"));
    // a username without a password is no login at all
    q.password = None;
    assert!(!q.upstream_proxy_config().contains("login="));
    let events = f.journal.take();
    let auth = events
        .iter()
        .find(|e| e.message == "Upstream proxy configured with Basic authentication")
        .unwrap();
    assert_eq!(
        auth.fields,
        [
            ("host".into(), "proxy.example.com".into()),
            ("port".into(), "8080".into()),
            ("username".into(), "alice".into()),
            ("tls".into(), "True".into())
        ]
    );
    // the malformed: logged, and a comment in its place
    st.upstream_proxy = Some("[::1]:8080".into());
    assert_eq!(
        f.squid(st).upstream_proxy_config(),
        "# Invalid upstream proxy configuration"
    );
    assert_eq!(f.messages(), ["Invalid upstream proxy format: [::1]:8080"]);
}

// it_doubles_a_percent_in_the_login_credential (now %25), it_leaves_a_credential_without_a_percent_alone
#[test]
fn the_login_is_escaped_so_squid_reads_it_back() {
    assert_eq!(squid_login_escape("abc-._~XYZ019"), "abc-._~XYZ019");
    assert_eq!(squid_login_escape("p%w"), "p%25w");
    assert_eq!(
        squid_login_escape("DOMAIN\\a b\n#${x}\u{e9}*:"),
        "DOMAIN%5Ca%20b%0A%23%24%7Bx%7D%C3%A9%2A%3A"
    );
}

/// test_a_password_with_a_space_a_newline_or_a_backslash_is_escaped_not_refused: one token
/// that decodes back to the password, byte for byte.
#[test]
fn an_escaped_login_decodes_back_to_itself() {
    let pw = "not real p w\n#\\${service_name}\u{e9}%41\\";
    let escaped = squid_login_escape(pw);
    assert!(!escaped
        .chars()
        .any(|c| c.is_whitespace() || c == '\\' || c == '$'));
    let mut bytes = Vec::new();
    let mut it = escaped.bytes();
    while let Some(b) = it.next() {
        if b == b'%' {
            let hex = [it.next().unwrap(), it.next().unwrap()];
            bytes.push(u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap());
        } else {
            bytes.push(b);
        }
    }
    assert_eq!(String::from_utf8(bytes).unwrap(), pw);
}

#[test]
fn a_nul_is_never_written_and_holds_instead() {
    let f = Fixture::new();
    let mut st = f.settings(repo(DEFAULT_TEMPLATE));
    st.upstream_proxy = Some("proxy.example.com:8080".into());
    let mut q = f.squid(st);
    q.username = secret("alice");
    q.password = secret("x\0y");
    assert!(q.generate_config(&s(&["pypi.org"]), &[]));
    let conf = f.written();
    assert!(!conf.contains("login="));
    assert!(conf.contains("http_access deny sekimore_store_locked"));
    assert!(f.messages().contains(
        &"the upstream proxy credential is not written into Squid's config: the password contains a NUL character, which Squid's login= cannot carry".to_string()
    ));
}

// it_handles_missing_template, it_handles_missing_template_file
#[test]
fn a_missing_template_writes_nothing() {
    let f = Fixture::new();
    let missing = f.dir.path().join("none.template");
    let mut q = f.squid(f.settings(missing.clone()));
    assert!(!q.generate_config(&s(&["pypi.org"]), &[]));
    assert!(!f.out().exists());
    assert_eq!(
        f.messages(),
        [format!("Template not found: {}", missing.display())]
    );
}

// describe_the_template_is_found_where_the_project_template_mounts_it (#558)
#[test]
fn the_template_is_found_where_the_project_template_mounts_it() {
    let body = "{ALLOWED_DOMAINS_ACL}\n{CACHE_CONFIG}\n{UPSTREAM_PROXY_CONFIG}\n{DNS_NAMESERVERS}";
    let f = Fixture::new();
    let primary = f.dir.path().join("squid.conf.template");
    let fallback = f.dir.path().join("templates").join("squid.conf.template");
    std::fs::create_dir(fallback.parent().unwrap()).unwrap();
    let mut st = f.settings(primary.clone());
    st.paths.template_fallback = Some(fallback.clone());

    // neither: loud, both paths named, nothing written
    let mut q = f.squid(st.clone());
    assert!(!q.generate_config(&s(&["example.com"]), &[]));
    assert!(!f.out().exists());
    let said = f.messages().join("\n");
    assert!(said.contains(&primary.display().to_string()));
    assert!(said.contains(&fallback.display().to_string()));
    assert!(said.contains("not running the generated configuration"));

    // the directory mount is read when the file is not there
    std::fs::write(&fallback, format!("# fallback\n{body}")).unwrap();
    let mut q = f.squid(st.clone());
    assert!(q.generate_config(&s(&["example.com"]), &[]));
    assert!(f.written().starts_with("# fallback\n"));

    // the file wins when both are there
    std::fs::write(&primary, format!("# primary\n{body}")).unwrap();
    let mut q = f.squid(st.clone());
    assert!(q.generate_config(&s(&["example.com"]), &[]));
    assert!(f.written().starts_with("# primary\n"));
}

#[test]
fn a_template_python_cannot_format_is_refused_with_its_error() {
    let f = Fixture::new();
    let mut q = f.squid(f.settings(
        f.template("{ALLOWED_DOMAINS_ACL}\n{NOPE}\nhttp_access allow allowed_domains\n"),
    ));
    assert!(!q.generate_config(&s(&["pypi.org"]), &[]));
    assert!(f
        .messages()
        .contains(&"Failed to generate Squid config: 'NOPE'".to_string()));
    let mut q = f.squid(f.settings(f.template("ab\u{fffd}")));
    std::fs::write(f.dir.path().join("squid.conf.template"), b"ab\xff").unwrap();
    assert!(!q.generate_config(&[], &[]));
    assert!(f.messages().contains(
        &"Failed to generate Squid config: 'utf-8' codec can't decode byte 0xff in position 2: invalid start byte".to_string()
    ));
}

// it_generates_config_successfully
#[test]
fn the_config_is_written_with_the_lists() {
    let f = Fixture::new();
    let mut q = f.squid(f.settings(f.template(
        "{ALLOWED_DOMAINS_ACL}\n{CACHE_CONFIG}\n{UPSTREAM_PROXY_CONFIG}\n{DNS_NAMESERVERS}",
    )));
    assert!(q.generate_config(&s(&["example.com", "test.org"]), &[]));
    assert_eq!(
        f.written(),
        "acl allowed_domains dstdomain example.com\nacl allowed_domains dstdomain test.org\ncache deny all\n# No upstream proxy configured\n127.0.0.11"
    );
    let events = f.journal.take();
    let last = events.last().unwrap();
    assert_eq!(last.message, "Squid config generated");
    assert_eq!(last.fields[1], ("domains_count".into(), "2".into()));
}

#[test]
fn crlf_templates_are_read_as_python_reads_text() {
    let f = Fixture::new();
    let mut q = f.squid(f.settings(
        f.template("a\r\nb\rc {DNS_NAMESERVERS}\r\nhttp_access allow allowed_domains\r\n"),
    ));
    assert!(q.generate_config(&[], &[]));
    assert!(f.written().starts_with("a\nb\nc 127.0.0.11\n"));
}

// describe_relayed_domains_are_denied_before_the_allowlist
#[test]
fn relayed_domains_are_denied_before_the_allowlist() {
    let f = Fixture::new();
    let mut q = f.squid(f.settings(repo(DEFAULT_TEMPLATE)));
    assert!(q.generate_config(
        &s(&["pypi.org", ".github.com"]),
        &s(&["github.com", "a.example.com"])
    ));
    let c = f.written();
    assert!(
        c.find("http_access deny relayed_domains").unwrap()
            < c.find("http_access allow allowed_domains").unwrap()
    );
    // the wildcard keeps serving api. and codeload.; only the exact name is refused
    assert!(c.contains("acl allowed_domains dstdomain .github.com"));
    assert!(c.contains(
        "acl relayed_domains dstdomain a.example.com\nacl relayed_domains dstdomain github.com"
    ));
    assert!(!c.contains("dstdomain api.github.com"));
    // nothing relayed leaves the file as it was: no rule at all
    assert!(q.generate_config(&s(&["pypi.org"]), &[]));
    assert!(!f.written().contains("relayed_domains dstdomain"));
    assert!(!f.written().contains("http_access deny relayed_domains"));
}

const OLD_TEMPLATE: &str = "# Squid Proxy Configuration\nacl CONNECT method CONNECT\n\n# Allowed domains (dynamically generated)\n{ALLOWED_DOMAINS_ACL}\n\nhttp_access deny manager\n\n# Allow whitelisted domains\nhttp_access allow allowed_domains\n\n# Deny all other access\nhttp_access deny all\n\n{CACHE_CONFIG}\n{UPSTREAM_PROXY_CONFIG}\ndns_nameservers {DNS_NAMESERVERS}\n";

// describe_an_outdated_template_still_gets_the_deny_rule
#[test]
fn an_outdated_template_still_gets_the_deny_rule() {
    let f = Fixture::new();
    let mut q = f.squid(f.settings(f.template(OLD_TEMPLATE)));
    assert!(q.generate_config(&s(&["pypi.org", ".github.com"]), &s(&["github.com"])));
    let c = f.written();
    assert!(
        c.find("acl relayed_domains").unwrap()
            < c.find("http_access deny relayed_domains").unwrap()
    );
    assert!(
        c.find("http_access deny relayed_domains").unwrap()
            < c.find("http_access allow allowed_domains").unwrap()
    );

    let mut q = f.squid(f.settings(repo(DEFAULT_TEMPLATE)));
    assert!(q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    assert_eq!(
        f.written()
            .matches("http_access deny relayed_domains")
            .count(),
        1
    );

    let mut q = f.squid(f.settings(f.template(OLD_TEMPLATE)));
    assert!(q.generate_config(&s(&["pypi.org"]), &[]));
    assert!(!f.written().contains("relayed_domains"));

    std::fs::remove_file(f.out()).unwrap();
    let mut q = f.squid(f.settings(f.template(
        "{ALLOWED_DOMAINS_ACL}\n{CACHE_CONFIG}\n{UPSTREAM_PROXY_CONFIG}\n{DNS_NAMESERVERS}",
    )));
    assert!(!q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    assert!(
        !f.out().exists(),
        "a config that would serve the relay is never written"
    );
}

const ANCIENT: &str = "{ALLOWED_DOMAINS_ACL}\n\nhttp_access allow allowed_domains\nhttp_access deny all\n\nhttp_port {PROXY_PORT}\n{CACHE_CONFIG}\n{UPSTREAM_PROXY_CONFIG}\ndns_nameservers {DNS_NAMESERVERS}\n";

// describe_the_relay_reaches_the_upstream_proxy_through_squid
#[test]
fn the_relay_reaches_the_upstream_proxy_through_squid() {
    let f = Fixture::new();
    let mut st = f.settings(repo(DEFAULT_TEMPLATE));
    st.upstream_proxy = Some("gw.example.net:3129".into());
    st.upstream_proxy_tls = true;
    st.denied_destinations = s(&["169.254.169.254/32"]);
    let mut q = f.squid(st.clone());
    assert!(q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    let c = f.written();
    let at = |n: &str| c.find(n).unwrap();
    assert!(at("http_access deny denied_destinations") < at("http_access allow relay_localhost"));
    assert!(at("http_access allow relay_localhost") < at("http_access deny relayed_domains"));
    assert!(c.contains("\nhttp_port 3128\n"));
    assert!(c.contains(
        "cache_peer gw.example.net parent 3129 0 no-query default tls\nnever_direct allow all\n"
    ));

    // nothing relayed still gets the allow; no upstream means none
    let mut q = f.squid(st.clone());
    assert!(q.generate_config(&s(&["pypi.org"]), &[]));
    assert!(f.written().contains("http_access allow relay_localhost"));
    let mut plain = st.clone();
    plain.upstream_proxy = None;
    let mut q = f.squid(plain);
    assert!(q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    assert!(!f.written().contains("relay_localhost"));

    // the project's own template: the backfills land, with the short negative TTL
    let mut proj = st.clone();
    proj.paths.template = repo(PROJECT_TEMPLATE);
    proj.denied_destinations.clear();
    let mut q = f.squid(proj);
    assert!(q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    assert_eq!(
        f.written().matches("\nnegative_dns_ttl 5 seconds").count(),
        1
    );

    // both backfills on an ancient template, in the right order
    let mut anc = st.clone();
    anc.paths.template = f.template(ANCIENT);
    let mut q = f.squid(anc);
    assert!(q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    let c = f.written();
    let at = |n: &str| c.find(n).unwrap();
    assert!(at("http_access deny denied_destinations") < at("http_access allow relay_localhost"));
    assert!(at("http_access allow relay_localhost") < at("http_access deny relayed_domains"));
    assert!(at("acl relay_localhost") < at("http_access allow relay_localhost"));
}

#[test]
fn a_misplaced_relay_allow_is_refused() {
    let tail = "http_access allow allowed_domains\nhttp_access deny all\n\nhttp_port {PROXY_PORT}\n{CACHE_CONFIG}\n{UPSTREAM_PROXY_CONFIG}\ndns_nameservers {DNS_NAMESERVERS}\n";
    for (body, denied) in [
        ("{ALLOWED_DOMAINS_ACL}\n{RELAYED_DOMAINS_ACL}\n\n{RELAYED_DOMAINS_RULE}\n\n{RELAY_LOCALHOST_ACL}\n{RELAY_LOCALHOST_RULE}\n\n{DENIED_DESTINATIONS_ACL}\n{DENIED_DESTINATIONS_RULE}\n\n", false),
        ("{ALLOWED_DOMAINS_ACL}\n{RELAYED_DOMAINS_ACL}\n\n{RELAY_LOCALHOST_ACL}\n{RELAY_LOCALHOST_RULE}\n\n{DENIED_DESTINATIONS_ACL}\n{DENIED_DESTINATIONS_RULE}\n\n{RELAYED_DOMAINS_RULE}\n\n", true),
    ] {
        let f = Fixture::new();
        let mut st = f.settings(f.template(&format!("{body}{tail}")));
        st.upstream_proxy = Some("gw.example.net:3129".into());
        if denied {
            st.denied_destinations = s(&["169.254.169.254/32"]);
        }
        let mut q = f.squid(st);
        assert!(!q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
        assert!(!f.out().exists());
    }
}

// describe_an_allowed_destination_lifts_the_address_deny_and_nothing_else (#557)
#[test]
fn an_allowed_destination_lifts_the_address_deny_and_nothing_else() {
    let f = Fixture::new();
    let mut st = f.settings(repo(DEFAULT_TEMPLATE));
    st.denied_destinations = s(&["10.0.0.0/8", "169.254.169.254/32", "172.16.0.0/12"]);
    let access = |c: &str| -> Vec<String> {
        c.lines()
            .filter(|l| l.starts_with("http_access"))
            .map(String::from)
            .collect()
    };

    // no exceptions: a plain deny, and no ACL with no values (a Squid error)
    let mut q = f.squid(st.clone());
    assert!(q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    let c = f.written();
    assert!(!c.contains("allowed_destinations"));
    assert!(c.contains("http_access deny denied_destinations\n"));

    // the gateway's network alone negates the deny; nothing allows it outright
    st.allowed_destinations = s(&["172.20.0.0/16"]);
    let mut q = f.squid(st.clone());
    assert!(q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    let c = f.written();
    assert!(c.contains("acl allowed_destinations dst 172.20.0.0/16"));
    let lines = access(&c);
    assert!(lines.contains(&"http_access deny denied_destinations !allowed_destinations".into()));
    assert!(!lines
        .iter()
        .any(|l| l.contains("allow allowed_destinations")));

    // with resolve_allow_cidrs: the domain rules still decide for those addresses
    st.allowed_destinations = s(&["172.20.0.0/16", "10.232.77.0/24"]);
    let mut q = f.squid(st.clone());
    assert!(q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    let c = f.written();
    assert!(c.contains(
        "acl allowed_destinations dst 10.232.77.0/24\nacl allowed_destinations dst 172.20.0.0/16"
    ));
    let lines = access(&c);
    let deny = lines
        .iter()
        .position(|l| l == "http_access deny denied_destinations !allowed_destinations")
        .unwrap();
    assert_eq!(
        lines[deny + 1..],
        s(&[
            "http_access deny relayed_domains",
            "http_access allow allowed_domains",
            "http_access deny all",
        ])
    );

    // a template that allows them outright (the old line) is refused, and nothing is written
    let g = Fixture::new();
    let text = std::fs::read_to_string(repo(DEFAULT_TEMPLATE))
        .unwrap()
        .replace(
            "{DENIED_DESTINATIONS_RULE}",
            "http_access allow allowed_destinations\n{DENIED_DESTINATIONS_RULE}",
        );
    let mut old = st.clone();
    old.paths = g.settings(g.template(&text)).paths;
    let mut q = g.squid(old);
    assert!(!q.generate_config(&s(&["pypi.org"]), &s(&["github.com"])));
    assert!(!g.out().exists());
    assert!(g
        .messages()
        .iter()
        .any(|m| m.contains("remove the line 'http_access allow allowed_destinations'")));
}

// describe_the_store_hold
#[test]
fn the_hold_is_the_first_rule_with_its_own_page() {
    let f = Fixture::new();
    let mut st = f.settings(repo(DEFAULT_TEMPLATE));
    st.upstream_proxy = Some("gw.example.net:3129".into());
    st.upstream_proxy_tls = true;
    let mut q = f.squid(st.clone());
    q.hold_for_store = true;
    assert!(q.generate_config(&s(&["pypi.org", ".github.com"]), &s(&["github.com"])));
    let c = f.written();
    let deny = c.find("http_access deny sekimore_store_locked").unwrap();
    for later in [
        "http_access deny !Safe_ports",
        "http_access allow localhost manager",
        "http_access allow relay_localhost",
        "http_access allow allowed_domains",
    ] {
        assert!(deny < c.find(later).unwrap(), "{later}");
    }
    assert!(c.contains("deny_info 503:ERR_SEKIMORE_STORE_LOCKED sekimore_store_locked"));
    let page = st.paths.error_templates.join(STORE_HOLD_PAGE);
    assert_eq!(std::fs::read_to_string(&page).unwrap(), STORE_HOLD_HTML);
    assert!(c.contains("cache_peer gw.example.net parent 3129"));

    // without the hold: no rule, no page
    let g = Fixture::new();
    let mut st2 = g.settings(repo(DEFAULT_TEMPLATE));
    st2.upstream_proxy = Some("gw.example.net:3129".into());
    let mut q = g.squid(st2.clone());
    assert!(q.generate_config(&s(&["pypi.org"]), &[]));
    assert!(!g.written().contains("sekimore_store_locked"));
    assert!(!g.written().contains("{STORE_HOLD_RULE}"));
    assert!(!st2.paths.error_templates.join(STORE_HOLD_PAGE).exists());

    // no upstream: nothing to hold for
    st2.upstream_proxy = None;
    let mut q = g.squid(st2);
    q.hold_for_store = true;
    assert!(q.generate_config(&s(&["pypi.org"]), &[]));
    assert!(!g.written().contains("sekimore_store_locked"));
}

#[test]
fn an_outdated_template_gets_the_hold_above_the_port_checks() {
    let f = Fixture::new();
    let old = "acl SSL_ports port 443\nacl Safe_ports port 443\nacl CONNECT method CONNECT\n{ALLOWED_DOMAINS_ACL}\nhttp_access deny !Safe_ports\nhttp_access allow allowed_domains\nhttp_access deny all\nhttp_port {PROXY_PORT}\n{CACHE_CONFIG}\n{UPSTREAM_PROXY_CONFIG}\ndns_nameservers {DNS_NAMESERVERS}\n";
    let mut st = f.settings(f.template(old));
    st.upstream_proxy = Some("gw.example.net:3129".into());
    let mut q = f.squid(st);
    q.hold_for_store = true;
    assert!(q.generate_config(&s(&["pypi.org"]), &[]));
    let c = f.written();
    assert!(
        c.find("http_access deny sekimore_store_locked").unwrap()
            < c.find("http_access deny !Safe_ports").unwrap()
    );
}

#[test]
fn a_hold_page_that_cannot_be_written_refuses_the_config() {
    let f = Fixture::new();
    let mut st = f.settings(repo(DEFAULT_TEMPLATE));
    st.upstream_proxy = Some("gw.example.net:3129".into());
    std::fs::write(&st.paths.error_templates, "not a directory").unwrap();
    let mut q = f.squid(st.clone());
    q.hold_for_store = true;
    assert!(!q.generate_config(&s(&["pypi.org"]), &[]));
    assert!(!f.out().exists());
    let page = st.paths.error_templates.join(STORE_HOLD_PAGE);
    assert_eq!(
        f.messages().last().unwrap(),
        &format!(
            "could not write Squid's error page {}: [Errno 17] File exists: '{}'",
            page.display(),
            st.paths.error_templates.display()
        )
    );
}

// it_reloads_config_successfully, it_handles_reload_config_failure
#[test]
fn reconfigure_through_the_runner() {
    let f = Fixture::new();
    let mut q = f.squid(f.settings(repo(DEFAULT_TEMPLATE)));
    assert_eq!(q.reload_config(), Ok(true));
    assert_eq!(f.runner.lines(), ["squid -k reconfigure"]);
    assert_eq!(f.messages(), ["Squid config reloaded"]);

    let r = Recording::new(|_| Ok(failed("squid: ERROR: No running copy\r\n")));
    let mut q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        None,
        None,
        false,
        Box::new(r),
        f.journal.clone(),
    );
    assert_eq!(q.reload_config(), Ok(false));
    assert_eq!(
        f.messages(),
        ["Failed to reload Squid: squid: ERROR: No running copy\n"]
    );

    let r = Recording::new(|_| Err(RunError::NotFound));
    let mut q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        None,
        None,
        false,
        Box::new(r),
        f.journal.clone(),
    );
    assert_eq!(q.reload_config(), Ok(false));
    assert_eq!(f.messages(), ["squid command not found"]);

    let r = Recording::new(|_| Err(RunError::Spawn("Permission denied (os error 13)".into())));
    let mut q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        None,
        None,
        false,
        Box::new(r),
        f.journal.clone(),
    );
    assert_eq!(
        q.reload_config(),
        Err(Raised("[Errno 13] Permission denied: 'squid'".into()))
    );
}

// it_starts_squid_process, it_starts_squid_successfully, it_handles_start_failure
#[test]
fn start_initialises_the_cache_then_runs_squid() {
    let f = Fixture::new();
    let mut q = f.squid(f.settings(repo(DEFAULT_TEMPLATE)));
    assert_eq!(q.start(), Ok(true));
    assert_eq!(f.runner.lines(), ["squid -z", "squid -N"]);
    assert_eq!(
        f.messages(),
        [
            "Initializing Squid cache directories",
            "Squid proxy started"
        ]
    );

    // a failed -z is logged and Squid is started anyway
    let r = Recording::new(|a| {
        if a[1] == "-z" {
            Ok(failed("no cache dir"))
        } else {
            Ok(Output::default())
        }
    });
    let mut q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        None,
        None,
        false,
        Box::new(r.clone()),
        f.journal.clone(),
    );
    assert_eq!(q.start(), Ok(true));
    assert_eq!(r.lines(), ["squid -z", "squid -N"]);
    assert!(f
        .messages()
        .contains(&"Squid cache initialization failed: no cache dir".into()));

    let r = Recording::new(|_| Err(RunError::NotFound));
    let mut q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        None,
        None,
        false,
        Box::new(r.clone()),
        f.journal.clone(),
    );
    assert_eq!(q.start(), Ok(false));
    assert_eq!(r.lines(), ["squid -z"]);
}

// it_stops_squid_successfully, it_handles_stop_failure
#[test]
fn stop_shuts_squid_down() {
    let f = Fixture::new();
    let mut q = f.squid(f.settings(repo(DEFAULT_TEMPLATE)));
    assert_eq!(q.stop(), Ok(true));
    assert_eq!(f.runner.lines(), ["squid -k shutdown"]);
    let r = Recording::new(|_| Ok(failed("x")));
    let mut q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        None,
        None,
        false,
        Box::new(r),
        f.journal.clone(),
    );
    assert_eq!(q.stop(), Ok(false));
    // FileNotFoundError is not caught in stop()
    let r = Recording::new(|_| Err(RunError::NotFound));
    let mut q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        None,
        None,
        false,
        Box::new(r),
        f.journal.clone(),
    );
    assert_eq!(
        q.stop(),
        Err(Raised(
            "[Errno 2] No such file or directory: 'squid'".into()
        ))
    );
}

/// #533: what Squid prints is masked before it is logged: the `login=` value, and the password
/// raw and escaped wherever it appears.
#[test]
fn squids_output_is_masked_before_it_is_logged() {
    let pw = "hun ter2%";
    let r = Recording::new(move |_| {
        Ok(failed(&format!(
            "FATAL: Bungled squid.conf line 3: cache_peer p parent 1 0 login=alice:{} default\nIgnoring unknown cache_peer option 'hun'\nraw {pw} end\n",
            squid_login_escape(pw)
        )))
    });
    let f = Fixture::new();
    let mut q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        secret("alice"),
        secret(pw),
        false,
        Box::new(r),
        f.journal.clone(),
    );
    for op in [Squid::reload_config, Squid::stop] {
        let _ = op(&mut q);
    }
    let _ = q.start();
    for m in f.messages() {
        assert!(
            !m.contains(pw) && !m.contains(&squid_login_escape(pw)),
            "{m}"
        );
        assert!(!m.contains("ter2"), "{m}");
    }
    assert_eq!(
        mask_login("a login=x b login= c login=y"),
        "a login=*** b login= c login=***"
    );
    assert_eq!(mask_login("login=a\u{1c}b"), "login=***\u{1c}b");
}

#[test]
fn debug_never_shows_the_password() {
    let f = Fixture::new();
    let q = Squid::new(
        f.settings(repo(DEFAULT_TEMPLATE)),
        secret("alice"),
        secret("hunter2"),
        false,
        Box::new(f.runner.clone()),
        f.journal.clone(),
    );
    assert!(!format!("{q:?}").contains("hunter2"));
}

#[test]
fn the_written_file_has_the_mode_pythons_open_gives() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let mut q = f.squid(f.settings(repo(DEFAULT_TEMPLATE)));
    assert!(q.generate_config(&[], &[]));
    // 0666 under the process's umask, as open(…, "w"); a file there keeps its mode
    let mode = std::fs::metadata(f.out()).unwrap().permissions().mode() & 0o777;
    let umask = umask();
    assert_eq!(mode, 0o666 & !umask);
    std::fs::set_permissions(f.out(), std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(q.generate_config(&[], &[]));
    assert_eq!(
        std::fs::metadata(f.out()).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

/// The umask, read from a file created the way Python's `open` creates one.
fn umask() -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("probe");
    std::fs::write(&p, "").unwrap();
    0o666 & !(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777)
}
