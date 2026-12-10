//! The equivalence harness: the Rust gateway against the Python gateway, through ends that do
//! not depend on either language (0.3.0 plan, "挙動が変わっていないことの確かめ方").
//!
//! It compares the two readings of `config.yml` (Issue #498), the two Web UIs (Issue #493), and the
//! periphery (Issue #505): the log followers, `maint`, and the reload window's state file; and the
//! firewall, the static addresses and the host-side rules (Issue #511); and the DNS server
//! (Issue #523); and Squid's management (Issue #531); and the orchestrator that drives them
//! (Issue #547).
//! The Python gateway's answers are recorded (`relay/tests/fixtures/oracle/`); the Python itself
//! is gone (0.3.0-alpha.8). `harness.rs` says where each record was made.

mod config;
mod dns;
mod firewall;
mod gateway;
mod harness;
mod orchestrator;
mod squid;
mod webui;

use serde_json::{json, Value};

use sekimore_relay::policy;
use sekimore_relay::settings;
use sekimore_relay::settings::rules::Rules;

use config::ConfigReading;
use harness::{compare, corpus, diff, recorded, report, Case, Comparison};

#[test]
fn the_config_is_read_as_python_reads_it() {
    harness::run(&ConfigReading);
}

#[test]
fn the_followers_record_what_python_recorded() {
    harness::run_cases(&gateway::Followers, &gateway::followers_cases());
}

#[test]
fn maint_answers_as_python_did() {
    harness::run_cases(&gateway::Maint, &gateway::maint_cases());
}

#[test]
fn the_orchestrator_reads_the_window_maint_writes() {
    harness::run_cases(&gateway::ReloadState, &gateway::reload_state_cases());
}

#[test]
fn the_firewall_issues_the_commands_python_issues() {
    harness::run_cases(&firewall::FirewallCmp, &firewall::cases());
}

/// S1 (default deny before anything is admitted) and the NFLOG rule staying last, on every Rust
/// answer, whatever Python says.
#[test]
fn the_firewall_keeps_its_properties() {
    let cmp = firewall::FirewallCmp;
    let mut problems = Vec::new();
    for case in firewall::cases() {
        let answer = cmp.rust(&case, &cmp.request(&case));
        problems.extend(firewall::check_properties(&case.id, &answer));
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// #524 departs from the `firewall/ranges` record, and only in its range over 1,024 addresses:
/// the Rust reader refuses the config, and without that entry the case is the record with that
/// entry's adds and members taken out (Python cut it short after its 1,025th address).
#[test]
fn the_ranges_case_departs_only_in_its_oversized_range() {
    const OVERSIZED: &str = "10.0.0.0-10.0.255.255";
    let in_it = |s: &str| s.contains(" 10.0.");
    let cmp = firewall::FirewallCmp;
    let case = firewall::cases()
        .into_iter()
        .find(|c| c.id == "firewall/ranges")
        .unwrap();
    assert!(case.ledger.as_deref().unwrap().starts_with("#524"));
    let request = cmp.request(&case);

    // the whole case: refused, naming the entry
    let refused = cmp.rust(&case, &request);
    let why = refused["refused"].as_str().unwrap();
    assert!(
        why.contains(&format!(
            "IP range too large: {OVERSIZED} covers 65536 addresses"
        )),
        "{why}"
    );

    // without the entry: the record, less what Python did with it
    let path = harness::repo_root().join(request["config"].as_str().unwrap());
    let text = std::fs::read_to_string(&path).unwrap();
    let line = format!("  - {OVERSIZED}\n");
    assert_eq!(text.matches(&line).count(), 1);
    let tmp = tempfile::tempdir().unwrap();
    let without = tmp.path().join("ranges.yml");
    std::fs::write(&without, text.replace(&line, "")).unwrap();
    let mut narrowed = request.clone();
    narrowed["config"] = json!(without.to_str().unwrap());
    let rust = cmp.rust(&case, &narrowed);

    let mut expected = recorded("firewall")["firewall/ranges"].clone();
    let mut dropped = 0;
    for step in expected["steps"].as_array_mut().unwrap() {
        let commands = step["commands"].as_array_mut().unwrap();
        let before = commands.len();
        commands.retain(|c| {
            let line: Vec<&str> = c
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap())
                .collect();
            !in_it(&line.join(" "))
        });
        dropped += before - commands.len();
    }
    assert_eq!(dropped, 1025, "Python's adds for the range");
    // a set is one line, its members separated by spaces
    for line in expected["state"].as_array_mut().unwrap() {
        let members: Vec<&str> = line
            .as_str()
            .unwrap()
            .split(' ')
            .filter(|m| !m.starts_with("10.0."))
            .collect();
        *line = json!(members.join(" "));
    }
    let differences = diff(&rust, &expected);
    assert!(differences.is_empty(), "{differences:#?}");
}

#[test]
fn the_firewalls_fake_answers_as_the_real_tools_do() {
    firewall::fake_self_check();
}

#[test]
fn the_dns_server_answers_as_python_does() {
    harness::run_cases(&dns::DnsCmp, &dns::cases());
}

/// S2 and S4 on every Rust answer, whatever Python says.
#[test]
fn the_dns_server_keeps_its_properties() {
    let cmp = dns::DnsCmp;
    let mut problems = Vec::new();
    for case in dns::cases() {
        let request = cmp.request(&case);
        let answer = cmp.rust(&case, &request);
        problems.extend(dns::check_properties(&request, &answer));
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn squid_is_managed_as_python_manages_it() {
    harness::run_cases(&squid::SquidCmp, &squid::cases());
}

/// The password only in `squid.conf`, no relayed domain allowed, and nothing sent upstream
/// without a configured credential (`login=` or the hold), on every Rust answer.
#[test]
fn squid_keeps_its_properties() {
    let cmp = squid::SquidCmp;
    let mut problems = Vec::new();
    for case in squid::cases() {
        let request = cmp.request(&case);
        let answer = cmp.rust(&case, &request);
        problems.extend(squid::check_properties(&request, &answer));
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The property check fails an answer that logs a password, allows a relayed name, or writes a
/// peer with neither the login nor the hold.
#[test]
fn the_squid_properties_catch_what_they_guard() {
    let case = json!({"id": "squid/x", "secrets": ["not a real pw"], "credential": true});
    let conf = |text: &str| json!({"op": "initialize", "conf": {"text": text}});
    let answer = json!({"env_leaks": ["N"], "steps": [
        {"op": "start", "events": [["error", "Failed to reload Squid: login=alice:not%20a%20real%20pw", {}]]},
        conf("acl allowed_domains dstdomain github.com\nacl relayed_domains dstdomain github.com\nhttp_access allow allowed_domains\nhttp_access deny relayed_domains\n"),
        conf("x\ncache_peer p parent 1 0 no-query default\n"),
    ]});
    let problems = squid::check_properties(&case, &answer);
    assert_eq!(problems.len(), 5, "{problems:#?}");
}

#[test]
fn the_orchestrator_drives_its_parts_as_python_does() {
    harness::run_cases(&orchestrator::OrchestratorCmp, &orchestrator::cases());
}

/// S1 on every Rust answer: DNS starts only after the default deny was asked for and given, and
/// never when a step the isolation rests on failed; nothing is admitted after the cleanup.
#[test]
fn the_orchestrator_keeps_its_properties() {
    let cmp = orchestrator::OrchestratorCmp;
    let mut problems = Vec::new();
    for case in orchestrator::cases() {
        let request = cmp.request(&case);
        let answer = cmp.rust(&case, &request);
        problems.extend(orchestrator::check_properties(&request, &answer));
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn the_web_ui_answers_as_python_did() {
    harness::run_cases(&webui::WebUi::new(), &webui::cases());
}

/// #497 departs from the Web UI's record, and only there: on a read-only repository the writes
/// are not listed under `permissions`, since the relay refuses them. Every case marked so is the
/// record with exactly those keys taken out, and some case loses one.
#[test]
fn read_only_repositories_list_no_writes() {
    fn drop_writes(v: &mut Value, dropped: &mut usize) {
        match v {
            Value::Object(m) => {
                let read_only = m.get("mode").and_then(Value::as_str) == Some("read-only");
                if let (true, Some(Value::Array(perms))) = (read_only, m.get_mut("permissions")) {
                    let before = perms.len();
                    perms.retain(|k| {
                        let k = k.as_str().unwrap();
                        policy::parse_permission(k).map_or(true, |(_, a)| a.as_str() == "read")
                    });
                    *dropped += before - perms.len();
                }
                m.values_mut().for_each(|x| drop_writes(x, dropped));
            }
            Value::Array(a) => a.iter_mut().for_each(|x| drop_writes(x, dropped)),
            _ => {}
        }
    }
    let cmp = webui::WebUi::new();
    let record = recorded("webui");
    let mut dropped = 0;
    let marked: Vec<Case> = webui::cases()
        .into_iter()
        .filter(|c| c.ledger.as_deref().is_some_and(|l| l.starts_with("#497")))
        .collect();
    assert_eq!(marked.len(), 6);
    for case in &marked {
        let rust = cmp.normalize(cmp.rust(case, &cmp.request(case)));
        let mut expected = record[&case.id].clone();
        drop_writes(&mut expected, &mut dropped);
        let differences = diff(&rust, &expected);
        assert!(differences.is_empty(), "{}: {differences:#?}", case.id);
    }
    assert!(dropped > 0);
}

/// #741 departs from the Web UI's record in the dictionary alone: `/api/i18n` has the Approvals
/// tab's strings (`tab.approvals`, `approvals.*`), in each language. Every case marked so is the
/// record with exactly those keys taken out, and every one of them loses some. #827 adds the
/// "Load older" / "Show more" buttons (`btn.load_older`, `btn.load_more`) and drops "latest 100"
/// from the history titles (`relay.access_title`, `relay.block_title`, taken out of the record
/// too).
#[test]
fn the_approvals_tab_adds_only_its_strings() {
    const CHANGED_827: [&str; 2] = ["relay.access_title", "relay.block_title"];
    fn drop_strings(v: &mut Value, dropped: &mut usize) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Object(strings)) = m.get_mut("strings") {
                    let before = strings.len();
                    // #793: the tab's Configuration section too (`configapproval.*`)
                    strings.retain(|k, _| {
                        k != "tab.approvals"
                            && !k.starts_with("approvals.")
                            && !k.starts_with("configapproval.")
                            && k != "btn.load_older"
                            && k != "btn.load_more"
                            && !CHANGED_827.contains(&k.as_str())
                    });
                    *dropped += before - strings.len();
                }
                m.values_mut().for_each(|x| drop_strings(x, dropped));
            }
            Value::Array(a) => a.iter_mut().for_each(|x| drop_strings(x, dropped)),
            _ => {}
        }
    }
    fn drop_changed(v: &mut Value) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Object(strings)) = m.get_mut("strings") {
                    strings.retain(|k, _| !CHANGED_827.contains(&k.as_str()));
                }
                m.values_mut().for_each(drop_changed);
            }
            Value::Array(a) => a.iter_mut().for_each(drop_changed),
            _ => {}
        }
    }
    let cmp = webui::WebUi::new();
    let record = recorded("webui");
    let marked: Vec<Case> = webui::cases()
        .into_iter()
        .filter(|c| c.ledger.as_deref().is_some_and(|l| l.starts_with("#741")))
        .collect();
    assert_eq!(marked.len(), 10);
    for case in &marked {
        let mut rust = cmp.normalize(cmp.rust(case, &cmp.request(case)));
        let mut dropped = 0;
        drop_strings(&mut rust, &mut dropped);
        assert!(dropped > 0, "{}", case.id);
        let mut expected = record[&case.id].clone();
        drop_changed(&mut expected);
        let differences = diff(&rust, &expected);
        assert!(differences.is_empty(), "{}: {differences:#?}", case.id);
    }
}

/// #587, #607 and the escaping of the page's data depart from the Web UI's record on the
/// dashboard page, and only in its bytes: the page styles the action `UNKNOWN` (#587), writes out
/// a log field's control characters (#607), and escapes every value from data where it enters
/// the markup, with its controls bound in its script. The page changed too much for "the record
/// less these pieces" to say anything, so this holds the rest of each answer to the record and
/// the page to the one the 0.2 line serves: its tests pin the same hash
/// (`tests/unit/test_web_ui.py`, `DASHBOARD_SHA256`), but for #652: the page lists
/// `issue:milestone` and `pr:milestone`, which the 0.2 line does not have, and for #741: the
/// Approvals tab (#793: with its Configuration section), which it does not have either, and for
/// #827: the "Load older" / "Show more" controls of its lists. The response headers the page gained
/// (`Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`) are not in the record,
/// which holds no such header; `webui::tests` checks them.
#[test]
fn the_dashboard_departs_only_by_its_page() {
    use sha2::{Digest, Sha256};
    const RECORDED: &str = "2594164411186680f070e391b62d7aad0d3a4ccee5f4c3d0aef2ac21081e68a3";
    const DASHBOARD_SHA256: &str =
        "d17271165739a4f8b6fef98b956aaa8d69288e278345a8fd2bb3cfc58a87b04e";
    let now = hex::encode(Sha256::digest(include_str!(
        "../../src/webui/dashboard.html"
    )));
    assert_eq!(
        now, DASHBOARD_SHA256,
        "the page is not the one the 0.2 line serves"
    );

    let cmp = webui::WebUi::new();
    let record = recorded("webui");
    let marked: Vec<Case> = webui::cases()
        .into_iter()
        .filter(|c| c.ledger.as_deref().is_some_and(|l| l.starts_with("#587")))
        .collect();
    assert_eq!(marked.len(), 1);
    let case = &marked[0];
    let rust = cmp.normalize(cmp.rust(case, &cmp.request(case)));
    let mut expected = record[&case.id].clone();
    let mut pages = 0;
    for r in expected["responses"].as_array_mut().unwrap() {
        assert_eq!(r["body"]["sha256"], json!(RECORDED));
        r["body"]["sha256"] = json!(now);
        pages += 1;
    }
    assert!(pages > 0);
    let differences = diff(&rust, &expected);
    assert!(differences.is_empty(), "{differences:#?}");
}

/// A reader that gets one case wrong, the way a port would: it lets a relayed name into the
/// ipset.
struct Divergent;

const DIVERGENT_CASE: &str = "relay/tests/fixtures/config_with_relay.yml";

impl Comparison for Divergent {
    fn kind(&self) -> &'static str {
        "config"
    }
    fn request(&self, case: &Case) -> Value {
        ConfigReading.request(case)
    }
    fn rust(&self, case: &Case, request: &Value) -> Value {
        let mut answer = ConfigReading.rust(case, request);
        if case.id == DIVERGENT_CASE {
            answer["accepted"]["rules"]["decide"]["github.com"][1] = json!("resolve+admit");
        }
        answer
    }
}

#[test]
fn the_harness_catches_a_divergent_reading() {
    let cases = corpus();
    let rust: Vec<Value> = cases
        .iter()
        .map(|c| Divergent.rust(c, &Divergent.request(c)))
        .collect();
    let outcomes = compare(&cases, &rust, &recorded("config"), "the record");
    let failed: Vec<_> = outcomes.iter().filter(|o| o.failed()).collect();
    assert_eq!(
        failed.len(),
        1,
        "{}",
        report("divergent", &outcomes).unwrap_or_default()
    );
    assert_eq!(failed[0].id, DIVERGENT_CASE);
    assert_eq!(
        failed[0].differences,
        ["/accepted/rules/decide/github.com/1: \"resolve+admit\" != \"resolve\""]
    );
}

#[test]
fn diff_names_every_difference() {
    let a = json!({"x": 1, "l": [1, 2], "o": {"k": "v"}, "only": true});
    let b = json!({"x": 2, "l": [1, 2, 3], "o": {"k": "v"}});
    assert_eq!(
        diff(&a, &b),
        [
            "/l: [1,2] != [1,2,3]",
            "/only: true != (absent)",
            "/x: 1 != 2"
        ]
    );
    assert!(diff(&a, &a).is_empty());
}

#[test]
fn a_ledger_case_that_stops_differing_fails() {
    let case = Case {
        id: "x".into(),
        path: "x".into(),
        env: Default::default(),
        ledger: Some("a known difference".into()),
    };
    let record = [("x".to_string(), json!({"a": 1}))].into_iter().collect();
    let same = compare(
        std::slice::from_ref(&case),
        &[json!({"a": 1})],
        &record,
        "r",
    );
    assert!(same[0].failed());
    let differs = compare(
        std::slice::from_ref(&case),
        &[json!({"a": 2})],
        &record,
        "r",
    );
    assert!(!differs[0].failed());
}

/// Rust against Rust: wherever the relay's own reading resolves, its 443 targets are exactly the
/// names the gateway's reading (the one held to Python's) says the relay answers for.
#[test]
fn rules_carry_the_relays_https_targets() {
    let mut checked = 0;
    for case in corpus() {
        let Ok(text) = std::fs::read_to_string(&case.path) else {
            continue;
        };
        let env = |n: &str| case.env.get(n).cloned();
        let Ok(s) = settings::parse(&text, &env) else {
            continue;
        };
        let Ok(loaded) = sekimore_relay::config::parse(&case.path, &text) else {
            continue;
        };
        let Ok(resolved) = loaded.resolve() else {
            continue;
        };
        let rules = Rules::build(&s, Some(&resolved));
        let mut targets: Vec<&str> = rules
            .https_targets()
            .iter()
            .map(|t| t.domain.as_str())
            .collect();
        let mut relayed = s.relay_domains();
        targets.sort();
        relayed.sort();
        assert_eq!(targets, relayed, "{}", case.id);
        checked += 1;
    }
    assert!(
        checked >= 3,
        "only {checked} cases resolved on the relay side"
    );
}

/// The Web UI's record can only be made at the commit that still had the Python UI; that commit is
/// named where someone will look for it.
#[test]
fn the_web_ui_record_names_where_it_was_made() {
    let contributing =
        std::fs::read_to_string(harness::repo_root().join("CONTRIBUTING.md")).unwrap();
    assert!(contributing.contains(&format!(
        "git worktree add ../webui-oracle {}",
        webui::RECORDED_AT
    )));
    let why = harness::Comparison::frozen(&webui::WebUi::new());
    assert!(why.contains(webui::RECORDED_AT), "{why}");
}

/// The periphery's records, too, can only be made at the commit that still had the Python code.
#[test]
fn the_periphery_records_name_where_they_were_made() {
    let contributing =
        std::fs::read_to_string(harness::repo_root().join("CONTRIBUTING.md")).unwrap();
    assert!(contributing.contains(&format!(
        "git worktree add ../periphery-oracle {}",
        gateway::RECORDED_AT
    )));
    for c in [
        harness::Comparison::frozen(&gateway::Followers),
        harness::Comparison::frozen(&gateway::Maint),
    ] {
        assert!(c.contains(gateway::RECORDED_AT));
    }
}

/// The core's records — the config reading, DNS, the firewall, Squid's management, the
/// orchestrator and what it made of the reload window's file — were made at the last commit with
/// the Python core; that commit is named where someone will look for it, and asking for a record
/// here fails rather than writing one from nothing.
#[test]
fn the_core_records_name_where_they_were_made() {
    let contributing =
        std::fs::read_to_string(harness::repo_root().join("CONTRIBUTING.md")).unwrap();
    assert!(contributing.contains(&format!(
        "git worktree add ../core-oracle {}",
        harness::CORE_RECORDED_AT
    )));
    let core: [&dyn harness::Comparison; 6] = [
        &ConfigReading,
        &dns::DnsCmp,
        &firewall::FirewallCmp,
        &squid::SquidCmp,
        &orchestrator::OrchestratorCmp,
        &gateway::ReloadState,
    ];
    for c in core {
        assert!(
            c.frozen().contains(harness::CORE_RECORDED_AT),
            "{}",
            c.kind()
        );
    }
}
