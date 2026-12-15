mod common;

use common::*;
use sekimore_relay::api::types::{ApiRequest, ApiResponse, CommentPage};
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::policy::{Mode, Project, RepoPolicy, SigningMode};

fn req(repo: &str) -> ApiRequest {
    ApiRequest {
        repo: repo.to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn requires_token() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let (code, resp) = post(f.addr, "/pr/create", None, &req("LibOrg/awesome-lib")).await;
    assert_eq!(code, 401);
    assert!(!resp.ok);
    let (code, _) = post(
        f.addr,
        "/pr/create",
        Some("skm_bogus"),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 401);
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing must reach upstream"
    );
}

#[tokio::test]
async fn denies_out_of_project_repo() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let mut r = req("Attacker/evil");
    r.head = "x".into();
    r.base = "main".into();
    r.title = "t".into();
    let (code, resp) = post(f.addr, "/pr/create", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap().contains("not in project"));
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn denies_read_only_repo_and_disallowed_base() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let mut r = req("VendorOrg/reference-impl");
    r.head = "x".into();
    r.base = "main".into();
    r.title = "t".into();
    let (code, resp) = post(f.addr, "/pr/create", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap().contains("read-only"));

    let mut r = req("LibOrg/awesome-lib");
    r.head = "x".into();
    r.base = "production".into();
    r.title = "t".into();
    let (_, resp) = post(f.addr, "/pr/create", Some(&f.token), &r).await;
    assert!(resp.error.unwrap().contains("not allowed"));
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn default_deny_never_reaches_upstream() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let cases: Vec<(&str, ApiRequest, &str)> = vec![
        (
            "/pr/comment",
            ApiRequest {
                number: 1,
                body: "hi".into(),
                ..req("LibOrg/awesome-lib")
            },
            "pr:comment",
        ),
        (
            "/issue/create",
            ApiRequest {
                title: "t".into(),
                ..req("LibOrg/awesome-lib")
            },
            "issue:create",
        ),
        (
            "/project/add-item",
            ApiRequest {
                project_id: "P".into(),
                content_id: "C".into(),
                ..req("LibOrg/awesome-lib")
            },
            "project:add_item",
        ),
        (
            "/pr/merge",
            ApiRequest {
                number: 1,
                ..req("LibOrg/awesome-lib")
            },
            "pr:merge",
        ),
    ];
    for (path, r, want) in cases {
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path}");
        assert!(!resp.ok);
        assert!(
            resp.error.as_deref().unwrap_or("").contains(want),
            "{path}: {:?}",
            resp.error
        );
    }
    assert!(
        recorded(&f.recorder).is_empty(),
        "policy denials must not reach upstream"
    );
}

#[tokio::test]
async fn rejects_other_project_token() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let (other, _) = f
        .ctx
        .tokens
        .issue("case-b", std::time::Duration::from_secs(60))
        .unwrap();
    let mut r = req("LibOrg/awesome-lib");
    r.head = "x".into();
    r.base = "main".into();
    r.title = "t".into();
    let (code, resp) = post(f.addr, "/pr/create", Some(&other), &r).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap().contains("another project"));
}

#[tokio::test]
async fn whoami_lists_permissions_and_repos() {
    let f = start_api(
        project_case_a(&["pr:create", "issue:comment"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &ApiRequest::default()).await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap();
    assert!(
        msg.contains("pr:create") && msg.contains("issue:comment"),
        "{msg}"
    );
    assert!(msg.contains("LibOrg/awesome-lib (read-write)"), "{msg}");
    assert!(
        msg.contains("VendorOrg/reference-impl (read-only)"),
        "{msg}"
    );
    // #352: a rule at its default says nothing
    for absent in [
        "  tags ",
        "  merge ",
        "  delete ",
        "  force ",
        "  signing ",
        "is updated",
    ] {
        assert!(!msg.contains(absent), "{absent:?} at its default: {msg}");
    }
}

#[tokio::test]
async fn whoami_shows_the_push_and_merge_rules_a_repository_has_beyond_the_defaults() {
    // #352: unshown, an agent learnt these from a refusal, or never tried what it was allowed to
    // do — pushing a release tag, `pr merge --delete-branch`
    let mut p = project_case_a(&["pr:merge"]);
    p.branch.on_exists = sekimore_relay::config::OnExists::Update;
    let lib = p
        .repos
        .iter_mut()
        .find(|r| r.full_name == "LibOrg/awesome-lib")
        .unwrap();
    lib.tags = vec!["v*".into()];
    lib.delete_merged_branch = true;
    lib.merge_any_head = true;
    lib.delete = true;
    lib.force_push = true;
    lib.signing = SigningMode::Required;
    let mut loose = RepoPolicy::new("LibOrg/loose", Mode::ReadWrite);
    loose.signed_tags = false;
    loose.tags = vec!["rc-*".into()];
    loose.signing = SigningMode::Optional;
    p.repos.push(loose);
    let f = start_api(p, BootstrapMode::Auto, true).await;
    let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &ApiRequest::default()).await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap();
    let block = |name: &str| -> Vec<String> {
        msg.lines()
            .skip_while(|l| !l.trim_start().starts_with(name))
            .skip(1)
            .take_while(|l| l.starts_with("  ") && !l.contains(" (read-"))
            .map(|l| l.trim().to_string())
            .collect()
    };
    let lib = block("LibOrg/awesome-lib");
    for want in [
        "tags   v* (annotated and signed)",
        "merge  --delete-branch allowed",
        "merge  pull requests from any head, forks included (merge_any_head)",
        "delete branches and tags may be deleted, and an existing tag moved",
        "force  a push may rewrite a branch's history",
    ] {
        assert!(lib.iter().any(|l| l == want), "{want:?} in {lib:?}\n{msg}");
    }
    assert!(!lib.iter().any(|l| l.starts_with("signing")), "{msg}");
    assert!(
        lib.iter()
            .any(|l| l.ends_with("PR against <base> (an existing branch is updated)")),
        "{msg}"
    );
    let loose = block("LibOrg/loose");
    assert!(loose.iter().any(|l| l == "tags   rc-*"), "{msg}");
    assert!(loose.iter().any(|l| l == "signing optional"), "{msg}");
    assert!(!loose.iter().any(|l| l.starts_with("merge")), "{msg}");
}

#[tokio::test]
async fn whoami_shows_what_a_repository_adds_and_takes_away() {
    // #143: the relay decides per repository (project grants, plus the repo's allow, minus its
    // deny). A whoami that printed only the project line told an agent it could not merge in a
    // repository that granted pr:merge, and would tell it it could comment where the repository
    // denies it.
    let mut p = project_case_a(&["pr:create", "issue:comment"]);
    let lib = p
        .repos
        .iter_mut()
        .find(|r| r.full_name == "LibOrg/awesome-lib")
        .unwrap();
    lib.allow = vec!["pr:merge".into()];
    lib.deny = vec!["issue:comment".into()];
    let f = start_api(p, BootstrapMode::Auto, true).await;
    let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &ApiRequest::default()).await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap();
    assert!(
        msg.contains("LibOrg/awesome-lib (read-write) +pr:merge -issue:comment"),
        "{msg}"
    );
    // a repository with no delta of its own is its mode alone
    assert!(
        msg.lines()
            .any(|l| l.trim() == "VendorOrg/reference-impl (read-only)"),
        "{msg}"
    );
    // the project line is labelled as the part every repository starts from
    assert!(msg.contains("permissions (every repo;"), "{msg}");
}

/// #497: each repository line of whoami, read as its header says (the project's line, plus the
/// line's `+`, minus its `-`; a read-only repository from the project's reads alone), is exactly
/// what `authorize` allows there — a read-only repository lists no write, even one its own
/// `allow` names.
#[tokio::test]
async fn whoami_shows_for_each_repository_what_authorize_allows() {
    let mut p = project_case_a(&["pr:create", "pr:read", "issue:comment", "issue:read"]);
    let mut tool = RepoPolicy::new("LibOrg/tool", Mode::ReadWrite);
    tool.allow = vec!["pr:merge".into(), "ci:read".into()];
    tool.deny = vec!["issue:comment".into()];
    p.repos.push(tool);
    let mut docs = RepoPolicy::new("VendorOrg/docs", Mode::ReadOnly);
    docs.allow = vec!["pr:merge".into(), "release:read".into()];
    docs.deny = vec!["pr:read".into()];
    p.repos.push(docs);
    let expected = p.clone();
    let f = start_api(p, BootstrapMode::Auto, true).await;
    let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &ApiRequest::default()).await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap();
    let project: Vec<String> = msg
        .lines()
        .find_map(|l| l.strip_prefix("permissions (every repo; "))
        .and_then(|l| l.split_once("): "))
        .map(|(_, keys)| keys.split(' ').map(String::from).collect())
        .unwrap();
    for r in &expected.repos {
        let line = msg
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with(&format!("{} (", r.full_name)))
            .unwrap_or_else(|| panic!("{} not in {msg}", r.full_name));
        let mut shown: Vec<String> = project
            .iter()
            .filter(|k| r.mode == Mode::ReadWrite || k.ends_with(":read"))
            .cloned()
            .collect();
        for word in line.split(' ').skip(2) {
            if let Some(k) = word.strip_prefix('+') {
                shown.push(k.to_string());
            } else if let Some(k) = word.strip_prefix('-') {
                shown.retain(|s| s != k);
            }
        }
        shown.sort();
        let allowed: Vec<String> = sekimore_relay::policy::all_permission_keys()
            .into_iter()
            .filter(|k| {
                let (res, act) = sekimore_relay::policy::parse_permission(k).unwrap();
                expected.authorize(&r.full_name, res, act).is_ok()
            })
            .collect();
        assert_eq!(shown, allowed, "{line}\n{msg}");
    }
    assert!(
        msg.lines()
            .any(|l| l.trim() == "VendorOrg/docs (read-only) +release:read -pr:read"),
        "{msg}"
    );
}

#[tokio::test]
async fn issue_labels_need_label_permission() {
    let f = start_api(project_case_a(&["issue:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        title: "t".into(),
        labels: vec!["bug".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/create", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap().contains("issue:label"));
    assert!(recorded(&f.recorder).is_empty());
    // Without labels it goes through
    let r = ApiRequest {
        title: "t".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/create", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.number, Some(7));
}

#[tokio::test]
async fn pr_create_reaches_mock_with_required_headers() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        head: "sekimore/main-abc1234".into(),
        base: "main".into(),
        title: "t".into(),
        body: "b".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/create", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(resp.ok);
    assert_eq!(resp.number, Some(42));
    assert_eq!(resp.url.as_deref(), Some("https://github.example/pr/42"));
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].method, "POST");
    assert_eq!(rec[0].path, "/api/v3/repos/LibOrg/awesome-lib/pulls");
    let h = |name: &str| {
        rec[0]
            .headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    assert_eq!(h("authorization"), "Bearer gho_test");
    assert!(
        h("user-agent").starts_with("sekimore-relay/"),
        "{}",
        h("user-agent")
    );
    assert_eq!(h("x-github-api-version"), "2022-11-28");
    assert_eq!(rec[0].body["head"], "sekimore/main-abc1234");
    assert_eq!(rec[0].body["base"], "main");
}

#[tokio::test]
async fn missing_upstream_token_is_503_not_a_crash() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, false).await;
    let r = ApiRequest {
        head: "sekimore/topic".into(),
        base: "main".into(),
        title: "t".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/create", Some(&f.token), &r).await;
    assert_eq!(code, 503);
    // #479: the agent cannot log in; the message says who can
    assert!(resp
        .error
        .unwrap()
        .contains("Ask a human to run: sgw login"));
}

#[tokio::test]
async fn bootstrap_registers_key_and_issues_token() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let key = gen_pubkey();
    let (code, resp) = post_bootstrap(f.addr, &key).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(resp.ok && resp.added);
    let token = resp.token.clone().unwrap();
    assert!(token.starts_with("skm_"));
    assert_eq!(resp.project.as_deref(), Some("case-a"));
    assert_eq!(resp.repos.len(), 2);
    assert_eq!(resp.git_domain.as_deref(), Some("github.com"));
    assert_eq!(resp.upstream.as_deref(), Some("github.com"));
    assert!(resp.fingerprint.unwrap().starts_with("SHA256:"));
    // The issued token works against the API
    let (code, _) = post(f.addr, "/whoami", Some(&token), &ApiRequest::default()).await;
    assert_eq!(code, 200);
    // Re-registering is idempotent
    let (code, resp2) = post_bootstrap(f.addr, &key).await;
    assert_eq!(code, 200);
    assert!(!resp2.added);
    assert_eq!(f.ctx.keys.count(), 1);
    // Malformed key
    let (code, resp3) = post_bootstrap(f.addr, "not a key").await;
    assert_eq!(code, 400);
    assert!(!resp3.ok);
}

#[tokio::test]
async fn bootstrap_manual_and_kill_switch() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Manual, true).await;
    let (code, resp) = post_bootstrap(f.addr, &gen_pubkey()).await;
    assert_eq!(code, 404);
    assert!(resp.error.unwrap().contains("manual"));

    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    std::fs::write(&f.ctx.bootstrap_disabled_path, "x").unwrap();
    let (code, resp) = post_bootstrap(f.addr, &gen_pubkey()).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap().contains("disabled"));
}

/// #228: every API entry — the bootstrap, an allowed call, a refused one and an unknown token —
/// names the agent's edge to the relay's API, so the row in docs/paths.yml can be found from it.
#[tokio::test]
async fn audit_names_the_edge_of_every_api_entry() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let (_, resp) = post_bootstrap(f.addr, &gen_pubkey()).await;
    let token = resp.token.unwrap();
    let _ = post(f.addr, "/whoami", Some(&token), &ApiRequest::default()).await;
    let _ = post(
        f.addr,
        "/pr/merge",
        Some(&token),
        &ApiRequest {
            number: 1,
            ..req("LibOrg/awesome-lib")
        },
    )
    .await;
    let _ = post(f.addr, "/whoami", Some("skm_bogus"), &ApiRequest::default()).await;
    let text = std::fs::read_to_string(&f.audit_path).unwrap();
    for event in ["bootstrap_ok", "api_ok", "api_error", "token_denied"] {
        let line = text
            .lines()
            .find(|l| l.contains(&format!("\"event\":\"{event}\"")))
            .unwrap_or_else(|| panic!("no {event} in {text}"));
        assert!(line.contains("\"edge\":\"dev.relay.api\""), "{line}");
    }
    // and the operator's own entries carry none
    assert!(!text
        .lines()
        .any(|l| l.contains("token_issued") && l.contains("\"edge\"")));
}

#[tokio::test]
async fn audit_has_no_plaintext_token() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let (_, resp) = post_bootstrap(f.addr, &gen_pubkey()).await;
    let token = resp.token.unwrap();
    let _ = post(f.addr, "/whoami", Some(&token), &ApiRequest::default()).await;
    let _ = post(
        f.addr,
        "/pr/merge",
        Some(&token),
        &ApiRequest {
            number: 1,
            ..req("LibOrg/awesome-lib")
        },
    )
    .await;
    let _ = post(f.addr, "/whoami", Some("skm_bogus"), &ApiRequest::default()).await;
    let text = std::fs::read_to_string(&f.audit_path).unwrap();
    assert!(text.contains("\"event\":\"bootstrap_ok\""));
    assert!(text.contains("\"event\":\"api_error\""));
    assert!(text.contains("\"event\":\"token_denied\""));
    assert!(
        !text.contains(&token),
        "plaintext token leaked into audit log"
    );
    assert!(!text.contains(&f.token));
    let tokens_json = std::fs::read_to_string(f.dir.path().join("tokens.json")).unwrap();
    assert!(!tokens_json.contains(&token));
}

#[tokio::test]
async fn healthz_and_method_checks() {
    let f = start_api(project_case_a(&[]), BootstrapMode::Auto, true).await;
    let resp = http()
        .get(format!("http://{}/healthz", f.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let resp = http()
        .get(format!("http://{}/whoami", f.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 405);
    let resp = http()
        .post(format!("http://{}/nope", f.addr))
        .bearer_auth(&f.token)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
}

// ---- releases (0.2.6) ----

#[tokio::test]
async fn release_create_needs_the_permission() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        tag: "v1.2.3".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/create", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    assert!(!resp.ok);
    assert!(
        recorded(&f.recorder).is_empty(),
        "a denied release must not reach upstream"
    );
}

#[tokio::test]
async fn release_create_asks_github_to_write_the_notes_by_default() {
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v1.2.3".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/create", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.url.as_deref(),
        Some("https://github.example/releases/v1.2.3")
    );
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].path, "/api/v3/repos/LibOrg/awesome-lib/releases");
    assert_eq!(rec[0].body["tag_name"], "v1.2.3");
    assert_eq!(rec[0].body["generate_release_notes"], true);
    // The tag is the title when none is given, so a release is never untitled.
    assert_eq!(rec[0].body["name"], "v1.2.3");
    assert_eq!(rec[0].body["draft"], false);
    assert_eq!(rec[0].body["prerelease"], false);
}

#[tokio::test]
async fn release_create_keeps_an_explicit_body_and_title() {
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v1.2.3".into(),
        title: "Big one".into(),
        body: "handwritten".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/create", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert_eq!(rec[0].body["name"], "Big one");
    assert_eq!(rec[0].body["body"], "handwritten");
    // A body of one's own means no generated notes unless they were asked for.
    assert_eq!(rec[0].body["generate_release_notes"], false);
}

#[tokio::test]
async fn release_create_can_combine_a_body_with_generated_notes() {
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v1.2.3".into(),
        body: "intro".into(),
        generate_notes: true,
        draft: true,
        prerelease: true,
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/release/create", Some(&f.token), &r).await;
    assert_eq!(code, 200);
    let rec = recorded(&f.recorder);
    assert_eq!(rec[0].body["body"], "intro");
    assert_eq!(rec[0].body["generate_release_notes"], true);
    assert_eq!(rec[0].body["draft"], true);
    assert_eq!(rec[0].body["prerelease"], true);
}

#[tokio::test]
async fn release_create_reports_a_missing_tag_instead_of_crashing() {
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v9.9.9-missing".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/create", Some(&f.token), &r).await;
    assert!(code >= 400, "unpushed tag must fail, got {code}");
    assert!(!resp.ok);
}

#[tokio::test]
async fn release_view_and_list_need_only_read() {
    let f = start_api(project_case_a(&["release:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        tag: "v1.0.0".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.url.as_deref(),
        Some("https://github.example/releases/v1.0.0")
    );

    let (code, resp) = post(
        f.addr,
        "/release/list",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("v1.1.0") && msg.contains("v1.0.0"), "{msg}");
    assert!(msg.contains("[draft]"), "a draft should be marked: {msg}");

    // read does not grant create
    let r = ApiRequest {
        tag: "v2.0.0".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/release/create", Some(&f.token), &r).await;
    assert_eq!(code, 403);
}

#[tokio::test]
async fn release_view_finds_a_draft_that_the_by_tag_lookup_cannot_see() {
    // `release view` shares the lookup `release edit` uses, so the same fallback applies. This is
    // no wider than release:read already was: `release list` has always shown drafts (#247).
    let f = start_api(project_case_a(&["release:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        tag: "v3.0.0-workflow-draft".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.url.as_deref(),
        Some("https://github.example/releases/v3.0.0-workflow-draft")
    );
    assert!(
        resp.message.unwrap_or_default().contains("(draft)"),
        "a draft should be marked as one"
    );
}

#[tokio::test]
async fn release_view_says_so_when_the_tag_has_none() {
    let f = start_api(project_case_a(&["release:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        tag: "v0.0.0-none".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(resp.ok);
    assert!(resp.url.is_none());
    assert!(
        resp.message.unwrap_or_default().contains("no release"),
        "should say there is none"
    );
}

#[tokio::test]
async fn a_release_outside_the_project_is_refused() {
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v1.2.3".into(),
        ..req("Other/elsewhere")
    };
    let (code, resp) = post(f.addr, "/release/create", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(!resp.ok);
    assert!(recorded(&f.recorder).is_empty());
}

// ---- path traversal (0.2.7) ----

/// A tag or ref is agent-supplied text that lands in the request path. The URL parser resolves
/// `..` when it builds the request, so an unescaped `../` would walk out of the project's repo and
/// reach another one with the operator's token. Both must stay inside `/repos/<repo>/`.
#[tokio::test]
async fn an_agent_cannot_escape_its_repository_through_a_tag() {
    let f = start_api(
        project_case_a(&["release:read", "ci:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    for evil in [
        "../../../Other/Secret/releases",
        "..%2f..%2fOther/Secret",
        "v1.0.0/../../../Other/Secret",
    ] {
        let r = ApiRequest {
            tag: evil.to_string(),
            ..req("LibOrg/awesome-lib")
        };
        let (_, _) = post(f.addr, "/release/view", Some(&f.token), &r).await;
        for call in recorded(&f.recorder) {
            assert!(
                call.path.starts_with("/api/v3/repos/LibOrg/awesome-lib/"),
                "tag {evil:?} reached {} — outside the project",
                call.path
            );
        }
    }
}

#[tokio::test]
async fn an_agent_cannot_escape_its_repository_through_a_ci_ref() {
    let f = start_api(project_case_a(&["ci:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        git_ref: "../../../Other/Secret/commits/main".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (_, _) = post(f.addr, "/ci/runs", Some(&f.token), &r).await;
    for call in recorded(&f.recorder) {
        assert!(
            call.path.starts_with("/api/v3/repos/LibOrg/awesome-lib/"),
            "ref reached {} — outside the project",
            call.path
        );
    }
}

// ---- Dependabot alerts (0.2.28, #132) ----

#[tokio::test]
async fn security_alerts_are_one_line_each_and_need_security_read() {
    let f = start_api(
        project_case_a(&["security:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let (st, resp) = post(
        f.addr,
        "/security/alerts",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(st, 200);
    let msg = resp.message.unwrap();
    // severity, ecosystem/package, manifest, advisory, fix — the triage columns, in one line
    assert!(
        msg.contains("#7 [high] pip/urllib3 uv.lock (runtime) GHSA-xxxx-yyyy-zzzz CVE-2026-0001 fixed in 2.6.0 — urllib3"),
        "{msg}"
    );
    assert!(
        msg.contains(
            "#3 [low] cargo/rustls relay/Cargo.lock GHSA-aaaa-bbbb-cccc no fix yet — rustls"
        ),
        "{msg}"
    );
    // The default filter is open alerts, and the call stays inside the repository
    let calls = recorded(&f.recorder);
    let get = calls.iter().find(|c| c.method == "GET").unwrap();
    assert!(
        get.path
            .starts_with("/api/v3/repos/LibOrg/awesome-lib/dependabot/alerts?"),
        "{}",
        get.path
    );
    assert!(get.path.contains("state=open"), "{}", get.path);

    // `all` drops the filter; anything else is refused before reaching GitHub
    let n = calls.len();
    let r = ApiRequest {
        state: "all".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (st, _) = post(f.addr, "/security/alerts", Some(&f.token), &r).await;
    assert_eq!(st, 200);
    let last = recorded(&f.recorder).into_iter().last().unwrap();
    assert!(!last.path.contains("state="), "{}", last.path);
    let r = ApiRequest {
        state: "everything".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (st, resp) = post(f.addr, "/security/alerts", Some(&f.token), &r).await;
    assert_eq!(st, 400);
    assert!(resp.error.unwrap().contains("open / dismissed / fixed"));
    assert_eq!(
        recorded(&f.recorder).len(),
        n + 1,
        "the bad state must not reach GitHub"
    );

    // A project without the key gets nothing, and GitHub is never asked
    let g = start_api(
        project_case_a(&["ci:read", "pr:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let (st, _) = post(
        g.addr,
        "/security/alerts",
        Some(&g.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(st, 403);
    assert!(recorded(&g.recorder).is_empty());
}

#[tokio::test]
async fn dismissing_an_alert_is_its_own_permission_and_needs_a_reason() {
    // security:read is not enough: hiding a vulnerability is a different authority from seeing it
    let f = start_api(
        project_case_a(&["security:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 7,
        reason: "tolerable_risk".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (st, _) = post(f.addr, "/security/dismiss", Some(&f.token), &r).await;
    assert_eq!(st, 403);
    let (st, _) = post(f.addr, "/security/reopen", Some(&f.token), &r).await;
    assert_eq!(st, 403);
    assert!(
        recorded(&f.recorder).iter().all(|c| c.method != "PATCH"),
        "nothing may be written without security:dismiss"
    );

    let g = start_api(
        project_case_a(&["security:dismiss"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    // The reason has to be one GitHub knows, and the comment stays within its limit
    let bad = ApiRequest {
        number: 7,
        reason: "meh".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (st, resp) = post(g.addr, "/security/dismiss", Some(&g.token), &bad).await;
    assert_eq!(st, 400);
    assert!(resp.error.unwrap().contains("tolerable_risk"));
    let long = ApiRequest {
        number: 7,
        reason: "not_used".into(),
        body: "x".repeat(281),
        ..req("LibOrg/awesome-lib")
    };
    let (st, _) = post(g.addr, "/security/dismiss", Some(&g.token), &long).await;
    assert_eq!(st, 400);
    assert!(recorded(&g.recorder).is_empty(), "refused before GitHub");

    // The real thing: state, reason and comment reach the alert, and nothing else does
    let ok = ApiRequest {
        number: 7,
        reason: "not_used".into(),
        body: "test-only dependency".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (st, resp) = post(g.addr, "/security/dismiss", Some(&g.token), &ok).await;
    assert_eq!(st, 200);
    assert_eq!(resp.message.unwrap(), "dismissed alert #7 (not_used)");
    let patch = recorded(&g.recorder)
        .into_iter()
        .find(|c| c.method == "PATCH")
        .unwrap();
    assert_eq!(
        patch.path,
        "/api/v3/repos/LibOrg/awesome-lib/dependabot/alerts/7"
    );
    assert_eq!(patch.body["state"], "dismissed");
    assert_eq!(patch.body["dismissed_reason"], "not_used");
    assert_eq!(patch.body["dismissed_comment"], "test-only dependency");

    // Reopening under the same key, with no comment carried over
    let (st, resp) = post(
        g.addr,
        "/security/reopen",
        Some(&g.token),
        &ApiRequest {
            number: 7,
            ..req("LibOrg/awesome-lib")
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(resp.message.unwrap(), "reopened alert #7");
    let last = recorded(&g.recorder).into_iter().last().unwrap();
    assert_eq!(last.body, serde_json::json!({"state": "open"}));

    // The audit knows the difference between the two writes
    let audit = std::fs::read_to_string(&g.audit_path).unwrap();
    assert!(audit.contains("security_alert_dismissed"), "{audit}");
    assert!(
        audit.contains("not_used"),
        "the reason is in the audit: {audit}"
    );
    assert!(audit.contains("security_alert_reopened"), "{audit}");
}

// ---- reviewer requests and project fields (0.2.7) ----

#[tokio::test]
async fn requesting_a_review_is_its_own_permission() {
    // pr:review submits an opinion; pr:request_review notifies a human. Granting one must not
    // grant the other.
    let f = start_api(project_case_a(&["pr:review"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        reviewers: vec!["alice".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/request-review", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn requesting_a_review_sends_people_and_teams() {
    let f = start_api(
        project_case_a(&["pr:request_review"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 42,
        reviewers: vec!["alice".into(), "bob".into()],
        team_reviewers: vec!["platform".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/request-review", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1);
    assert_eq!(
        rec[0].path,
        "/api/v3/repos/LibOrg/awesome-lib/pulls/42/requested_reviewers"
    );
    assert_eq!(rec[0].body["reviewers"][0], "alice");
    assert_eq!(rec[0].body["team_reviewers"][0], "platform");
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("alice") && msg.contains("@platform"), "{msg}");
}

#[tokio::test]
async fn requesting_a_review_needs_somebody_to_ask() {
    let f = start_api(
        project_case_a(&["pr:request_review"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 42,
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/pr/request-review", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn project_fields_returns_the_option_ids_update_item_needs() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        project_id: "PVT_board".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/fields", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("fields payload");
    let nodes = raw["data"]["node"]["fields"]["nodes"]
        .as_array()
        .expect("field nodes");
    assert_eq!(nodes[0]["id"], "PVTF_status");
    // The option id is the part a human previously had to supply by hand
    assert_eq!(nodes[0]["options"][0]["id"], "OPT_todo");
}

#[tokio::test]
async fn project_fields_needs_project_read() {
    let f = start_api(
        project_case_a(&["project:add_item"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        project_id: "PVT_board".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/project/fields", Some(&f.token), &r).await;
    assert_eq!(code, 403);
}

// ---- project board scoping (0.2.7) ----

/// Every Projects endpoint takes a node id, and a node id says nothing about who owns it. Without
/// a declared list, `project:add_item` on one repo would reach any board the upstream token can
/// see. Each endpoint is listed here so a new one cannot quietly skip the check.
fn project_endpoints() -> Vec<(&'static str, ApiRequest)> {
    let base = |id: &str| ApiRequest {
        repo: "LibOrg/awesome-lib".into(),
        project_id: id.into(),
        ..Default::default()
    };
    vec![
        (
            "/project/add-item",
            ApiRequest {
                content_id: "I_1".into(),
                ..base("PVT_elsewhere")
            },
        ),
        (
            "/project/update-item",
            ApiRequest {
                item_id: "PVTI_1".into(),
                field_id: "PVTF_1".into(),
                value: Some(serde_json::json!("x")),
                ..base("PVT_elsewhere")
            },
        ),
        (
            "/project/archive",
            ApiRequest {
                item_id: "PVTI_1".into(),
                ..base("PVT_elsewhere")
            },
        ),
        (
            "/project/unarchive",
            ApiRequest {
                item_id: "PVTI_1".into(),
                ..base("PVT_elsewhere")
            },
        ),
        ("/project/list", base("PVT_elsewhere")),
        (
            "/project/list",
            ApiRequest {
                archived: "only".into(),
                ..base("PVT_elsewhere")
            },
        ),
        ("/project/fields", base("PVT_elsewhere")),
    ]
}

#[tokio::test]
async fn a_board_outside_the_project_is_refused_everywhere() {
    let f = start_api(
        project_case_a(&["project:read", "project:add_item", "project:update_item"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    for (path, r) in project_endpoints() {
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path} allowed a board outside the project");
        assert!(
            resp.error
                .unwrap_or_default()
                .contains("not in this project"),
            "{path} should say why"
        );
    }
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing may reach upstream for a board outside the project"
    );
}

#[tokio::test]
async fn without_a_declared_board_every_project_call_is_refused() {
    // Default deny: a project id is unbounded, so an empty list refuses rather than allows.
    let f = start_api_with_boards(
        project_case_a(&["project:read", "project:add_item", "project:update_item"]),
        BootstrapMode::Auto,
        true,
        vec![],
    )
    .await;
    for (path, mut r) in project_endpoints() {
        r.project_id = TEST_BOARD.into();
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path} should refuse with no board declared");
        assert!(
            resp.error
                .unwrap_or_default()
                .contains("relay.project.boards"),
            "{path} should point at the setting to add"
        );
    }
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn a_declared_board_still_works() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        project_id: TEST_BOARD.into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

/// #890: `archived` takes `only` or `include`. Anything else, a near miss included, is refused
/// before GitHub is asked, rather than read as the live board.
#[tokio::test]
async fn an_archived_state_the_gateway_does_not_know_is_refused() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    for bad in ["ONLY", "archived", "only,include", "all"] {
        let r = ApiRequest {
            project_id: TEST_BOARD.into(),
            archived: bad.into(),
            ..req("LibOrg/awesome-lib")
        };
        let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
        assert_eq!(code, 400, "{bad}");
        assert!(
            resp.error.unwrap_or_default().contains("only or include"),
            "{bad}"
        );
    }
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn the_permission_is_checked_before_the_board() {
    // An agent without the permission should hear about the permission, not about boards.
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        project_id: "PVT_elsewhere".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    let e = resp.error.unwrap_or_default();
    assert!(e.contains("project:read"), "{e}");
}

// ---- reading pull requests and issues (0.2.8) ----

#[tokio::test]
async fn reading_a_pull_request_needs_pr_read() {
    // issue:read is a different key and must not open pr view / comments / list.
    let f = start_api(
        project_case_a(&["pr:create", "issue:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    for path in ["/pr/view", "/pr/comments", "/pr/list"] {
        let r = ApiRequest {
            number: 7,
            ..req("LibOrg/awesome-lib")
        };
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path}: {:?}", resp.error);
        assert!(resp.error.unwrap_or_default().contains("pr:read"));
    }
    assert!(
        recorded(&f.recorder).is_empty(),
        "a denied read must not reach upstream"
    );
}

#[tokio::test]
async fn reading_an_issue_needs_issue_read_which_create_does_not_give() {
    // issue:create writes; it says nothing about being allowed to read the tracker.
    let f = start_api(
        project_case_a(&["issue:create", "issue:comment", "pr:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    for path in ["/issue/view", "/issue/comments", "/issue/list"] {
        let r = ApiRequest {
            number: 47,
            ..req("LibOrg/awesome-lib")
        };
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path}: {:?}", resp.error);
        assert!(
            resp.error.unwrap_or_default().contains("issue:read"),
            "{path} should name the permission it wants"
        );
    }
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn pr_view_reports_the_branches_and_the_counts() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("raw PR");
    assert_eq!(raw["title"], "Add the thing");
    assert_eq!(raw["head"], "sekimore/topic");
    assert_eq!(raw["base"], "main");
    assert_eq!(raw["author"], "alice");
    assert_eq!(raw["changed_files"], 3);
    assert_eq!(raw["additions"], 40);
    assert_eq!(raw["review_comments"], 1);
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("main ← sekimore/topic"), "{msg}");
    assert!(
        msg.contains("why it is needed"),
        "the body belongs in it: {msg}"
    );
    // One read, and it stays inside the project's repository.
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].path, "/api/v3/repos/LibOrg/awesome-lib/pulls/7");
}

#[tokio::test]
async fn pr_comments_merges_the_three_sources_in_order() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("raw comments");
    let items = raw.as_array().expect("a list");

    // carol 09:00 (comment), alice 10:00 (review), alice 10:05 (inline), bob 11:00 (comment).
    // The empty COMMENTED review at 10:05 is only a container and is left out.
    let got: Vec<(&str, &str)> = items
        .iter()
        .map(|i| {
            (
                i["kind"].as_str().unwrap_or(""),
                i["author"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("comment", "carol"),
            ("review", "alice"),
            // #165: an empty COMMENTED review is the envelope its line comments hang from, so it
            // survives the fetch; the renderer is what drops one that turns out to be childless.
            ("review_envelope", "alice"),
            ("inline", "alice"),
            ("comment", "bob"),
        ],
        "the three sources must come back as one timeline"
    );

    // The review carries its state, the inline comment its place in the diff. Found by kind
    // rather than by index, so adding an entry to the timeline does not silently move these.
    let inline = items
        .iter()
        .find(|i| i["kind"] == "inline")
        .expect("an inline comment");
    assert_eq!(items[1]["state"], "CHANGES_REQUESTED");
    assert_eq!(inline["path"], "src/main.rs");
    assert_eq!(inline["line"], 40);
    assert_eq!(inline["in_reply_to_id"], 555);
    // #165: the id `pr reply` needs, and the review it was submitted with.
    assert_eq!(inline["id"], 2451);
    assert_eq!(inline["review_id"], 902);
    assert!(
        items[0].get("state").is_none(),
        "a plain comment has no state"
    );

    // All three endpoints were asked, and none of them left the project's repository.
    let calls = recorded(&f.recorder);
    let paths: Vec<String> = calls
        .iter()
        .map(|c| c.path.clone())
        .filter(|p| !p.contains("graphql"))
        .collect();
    assert_eq!(paths.len(), 3, "{paths:?}");
    for p in &paths {
        assert!(
            p.starts_with("/api/v3/repos/LibOrg/awesome-lib/"),
            "{p} is outside the project"
        );
    }
    // 0.2.59: plus the one query for the review conversations, which REST cannot answer. It names
    // no repository in its path, so the repository it names in its variables is what is checked.
    let gql: Vec<_> = calls
        .iter()
        .filter(|c| c.path.contains("graphql"))
        .collect();
    assert_eq!(gql.len(), 1, "{calls:?}");
    assert_eq!(gql[0].body["variables"]["owner"], "LibOrg");
    assert_eq!(gql[0].body["variables"]["name"], "awesome-lib");

    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("review CHANGES_REQUESTED"), "{msg}");
    assert!(msg.contains("src/main.rs:40"), "{msg}");
    assert!(msg.contains("CI is red"), "{msg}");
}

/// #172: the check that matters. GitHub lets a token with write access edit or delete anyone's
/// comment, so an agent deleting a reviewer's note is one API call away. The relay reads the
/// author first and refuses everything that is not its own.
#[tokio::test]
async fn a_comment_someone_else_wrote_cannot_be_touched() {
    let f = start_api(
        project_case_a(&["pr:comment_update", "pr:comment_delete"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    // 4242 is the agent's own in the fixture; any other id belongs to a person.
    for (path, id) in [("/pr/comment-edit", 9999u64), ("/pr/comment-delete", 9999)] {
        let r = ApiRequest {
            number: 8,
            comment_id: id,
            body: "rewritten".into(),
            ..req("LibOrg/awesome-lib")
        };
        let (status, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(
            status, 403,
            "{path} must refuse a comment written by someone else"
        );
        let err = resp.error.unwrap_or_default();
        assert!(
            err.contains("not by this agent"),
            "{path} should say whose it is: {err:?}"
        );
    }
    // And nothing reached the upstream: no PATCH, no DELETE.
    let rec = common::recorded(&f.recorder);
    assert!(
        !rec.iter()
            .any(|c| c.method == "PATCH" || c.method == "DELETE"),
        "a refused edit must not touch the upstream: {:?}",
        rec.iter().map(|c| (&c.method, &c.path)).collect::<Vec<_>>()
    );
}

/// Its own comment goes through, on the endpoint the id belongs to.
#[tokio::test]
async fn the_agents_own_comment_can_be_corrected_and_withdrawn() {
    let f = start_api(
        project_case_a(&["pr:comment_update", "pr:comment_delete"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 8,
        comment_id: 4242,
        body: "corrected".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (status, _) = post(f.addr, "/pr/comment-edit", Some(&f.token), &r).await;
    assert_eq!(status, 200);

    let r2 = ApiRequest {
        number: 8,
        comment_id: 4242,
        ..req("LibOrg/awesome-lib")
    };
    let (status, _) = post(f.addr, "/pr/comment-delete", Some(&f.token), &r2).await;
    assert_eq!(status, 200);

    let rec = common::recorded(&f.recorder);
    let patch = rec.iter().find(|c| c.method == "PATCH").expect("an edit");
    assert!(
        patch.path.ends_with("/issues/comments/4242"),
        "{}",
        patch.path
    );
    assert_eq!(patch.body["body"], "corrected");
    assert!(
        rec.iter()
            .any(|c| c.method == "DELETE" && c.path.ends_with("/issues/comments/4242")),
        "a delete was sent"
    );
}

/// A line comment and a conversation comment live in different namespaces; `--inline` says which.
#[tokio::test]
async fn an_inline_comment_is_edited_on_the_pulls_endpoint() {
    let f = start_api(
        project_case_a(&["pr:comment_update"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 8,
        comment_id: 4242,
        body: "corrected".into(),
        inline: true,
        ..req("LibOrg/awesome-lib")
    };
    let (status, _) = post(f.addr, "/pr/comment-edit", Some(&f.token), &r).await;
    assert_eq!(status, 200);
    let rec = common::recorded(&f.recorder);
    let patch = rec.iter().find(|c| c.method == "PATCH").expect("an edit");
    assert!(
        patch.path.ends_with("/pulls/comments/4242"),
        "{}",
        patch.path
    );
}

/// Posting is not the authority to rewrite or remove: pr:comment alone gets neither.
#[tokio::test]
async fn pr_comment_alone_does_not_allow_editing_or_deleting() {
    let f = start_api(project_case_a(&["pr:comment"]), BootstrapMode::Auto, true).await;
    for path in ["/pr/comment-edit", "/pr/comment-delete"] {
        let r = ApiRequest {
            number: 8,
            comment_id: 4242,
            body: "rewritten".into(),
            ..req("LibOrg/awesome-lib")
        };
        let (status, _) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(status, 403, "{path} must need its own permission");
    }
}

/// The conversation on a pull request and on an issue share one namespace, so the command's
/// name proves nothing. pr:comment_update alone must not rewrite a comment on an issue (#47 is
/// an issue in the fixture), and must reach nothing upstream that writes.
#[tokio::test]
async fn pr_comment_update_does_not_reach_an_issue() {
    let f = start_api(
        project_case_a(&["pr:comment_update", "pr:comment_delete"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    for path in ["/pr/comment-edit", "/pr/comment-delete"] {
        let r = ApiRequest {
            number: 47,
            comment_id: 4242,
            body: "rewritten".into(),
            ..req("LibOrg/awesome-lib")
        };
        let (status, _) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(status, 403, "{path} on an issue must need issue:*");
    }
    let rec = common::recorded(&f.recorder);
    assert!(
        !rec.iter()
            .any(|c| c.method == "PATCH" || c.method == "DELETE"),
        "{:?}",
        rec.iter().map(|c| (&c.method, &c.path)).collect::<Vec<_>>()
    );
}

/// The agent's own comment, named with a number it does not sit on. Without this check an id
/// from a pull request would ride on an issue's permission (4242 is on #8, #47 is an issue).
#[tokio::test]
async fn a_comment_on_another_number_is_refused() {
    let f = start_api(
        project_case_a(&["issue:comment_update"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 47,
        comment_id: 4242,
        body: "rewritten".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (status, resp) = post(f.addr, "/issue/comment-edit", Some(&f.token), &r).await;
    assert_eq!(status, 403);
    let err = resp.error.unwrap_or_default();
    assert!(err.contains("not on #47"), "{err:?}");
    let rec = common::recorded(&f.recorder);
    assert!(!rec.iter().any(|c| c.method == "PATCH"));
}

/// A line comment lives on the pulls endpoint, outside anything issue:* grants.
#[tokio::test]
async fn inline_on_an_issue_is_refused() {
    let f = start_api(
        project_case_a(&["issue:comment_update"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 47,
        comment_id: 4242,
        body: "rewritten".into(),
        inline: true,
        ..req("LibOrg/awesome-lib")
    };
    let (status, _) = post(f.addr, "/issue/comment-edit", Some(&f.token), &r).await;
    assert_eq!(status, 400);
    let rec = common::recorded(&f.recorder);
    assert!(!rec.iter().any(|c| c.path.contains("/pulls/comments/")));
}

/// #173: the numbers in a rendered diff are the ones `pr review --comment path:line:body` takes.
/// If they drift, an agent leaves its note on the wrong line, so they are pinned here.
#[tokio::test]
async fn a_diff_carries_githubs_line_numbers() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (status, resp) = post(f.addr, "/pr/diff", Some(&f.token), &r).await;
    assert_eq!(status, 200);
    let raw = resp.raw.expect("a diff page");
    // Without --path it takes the first file, so an agent holding only the number gets a diff
    assert_eq!(raw["path"], "src/main.rs");
    assert_eq!(raw["file_index"], 1);
    assert_eq!(raw["file_count"], 3);
    let got: Vec<(Option<u64>, &str)> = raw["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (l["line"].as_u64(), l["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(
        got,
        vec![
            (None, "hunk"),
            (Some(38), "ctx"),
            (None, "del"), // deleted: not in the new file, so nothing to comment on
            (Some(39), "add"),
            (Some(40), "add"),
            (Some(41), "ctx"),
        ]
    );
    // The next file is named, so a whole pull request can be read without guessing paths
    assert_eq!(raw["next_path"], "logo.png");
    assert_eq!(raw["has_more_after"], false);
}

/// A file GitHub sends no patch for says so, rather than rendering as an empty diff.
#[tokio::test]
async fn a_binary_file_says_it_has_no_patch() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        file_path: "logo.png".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (status, resp) = post(f.addr, "/pr/diff", Some(&f.token), &r).await;
    assert_eq!(status, 200);
    let raw = resp.raw.expect("a diff page");
    assert!(raw["no_patch"].as_str().unwrap_or("").contains("binary"));
    assert_eq!(raw["lines"].as_array().map(Vec::len), Some(0));
}

/// A path the pull request does not touch is refused, and says how to find the ones it does.
/// Without this the caller gets the first file instead and reviews the wrong one.
#[tokio::test]
async fn a_path_outside_the_pull_request_is_refused() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        file_path: "src/secrets.rs".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (status, resp) = post(f.addr, "/pr/diff", Some(&f.token), &r).await;
    assert_eq!(status, 403);
    let err = resp.error.unwrap_or_default();
    assert!(err.contains("does not touch"), "{err:?}");
    assert!(
        err.contains("pr files"),
        "it should say how to look: {err:?}"
    );
}

/// A window walks forward through one file, and says when there is more.
#[tokio::test]
async fn a_long_file_is_read_a_window_at_a_time() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        window: 2,
        ..req("LibOrg/awesome-lib")
    };
    let (status, resp) = post(f.addr, "/pr/diff", Some(&f.token), &r).await;
    assert_eq!(status, 200);
    let raw = resp.raw.expect("a diff page");
    assert_eq!(raw["lines"].as_array().map(Vec::len), Some(2));
    assert_eq!(raw["has_more_after"], true);
    assert_eq!(raw["end"], 2);

    // The second page starts where the first ended, and the numbering carries on correctly
    let r2 = ApiRequest {
        number: 7,
        window: 2,
        before: Some(2),
        ..req("LibOrg/awesome-lib")
    };
    let (status, resp) = post(f.addr, "/pr/diff", Some(&f.token), &r2).await;
    assert_eq!(status, 200);
    let raw = resp.raw.expect("a diff page");
    let got: Vec<Option<u64>> = raw["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["line"].as_u64())
        .collect();
    assert_eq!(got, vec![None, Some(39)]);
}

/// `pr files` lists what moved, and carries no patches: it is the cheap half of reading a diff.
#[tokio::test]
async fn pr_files_lists_the_paths_without_their_patches() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (status, resp) = post(f.addr, "/pr/files", Some(&f.token), &r).await;
    assert_eq!(status, 200);
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("src/main.rs"), "{msg}");
    assert!(msg.contains("3 files, +3 -1"), "{msg}");
    let raw = serde_json::to_string(&resp.raw).unwrap_or_default();
    assert!(
        !raw.contains("ctx one"),
        "pr files must not carry patches: {raw}"
    );
}

/// Reading a diff is reading the pull request: without pr:read there is no diff.
#[tokio::test]
async fn reading_a_diff_needs_pr_read() {
    let f = start_api(project_case_a(&["pr:comment"]), BootstrapMode::Auto, true).await;
    for path in ["/pr/files", "/pr/diff"] {
        let r = ApiRequest {
            number: 7,
            ..req("LibOrg/awesome-lib")
        };
        let (status, _) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(status, 403, "{path} must need pr:read");
    }
}

/// #173: every file's patch rides along on this endpoint whether or not it is wanted, and `rest`
/// truncates at 1 MiB — a response cut mid-JSON does not parse. So the page has to stay well under
/// GitHub's 100, or a wide pull request fails to read at all: exactly the case this is for.
#[tokio::test]
async fn the_file_list_is_asked_for_in_small_pages() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (status, _) = post(f.addr, "/pr/files", Some(&f.token), &r).await;
    assert_eq!(status, 200);
    let rec = common::recorded(&f.recorder);
    let call = rec
        .iter()
        .find(|c| c.path.contains("/pulls/7/files"))
        .expect("the files endpoint");
    let per_page: u32 = call
        .path
        .split("per_page=")
        .nth(1)
        .and_then(|s| s.split('&').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert!(
        per_page > 0 && per_page <= 30,
        "a page of patches must fit under RESPONSE_CAP: {}",
        call.path
    );
    // The first page, asked for without a page number (#827)
    assert!(!call.path.contains("page=2"), "{}", call.path);
    // The fixture returns fewer files than a page holds, so the walk stops without asking again
    assert_eq!(
        rec.iter()
            .filter(|c| c.path.contains("/pulls/7/files"))
            .count(),
        1,
        "a short page means there is no more to fetch"
    );
}

/// #167: a review can point at lines of the diff, not only carry a body. The notes ride on the
/// same request GitHub already takes for the verdict.
#[tokio::test]
async fn a_review_carries_its_line_comments_upstream() {
    let f = start_api(project_case_a(&["pr:review"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        event: "REQUEST_CHANGES".into(),
        body: "two things".into(),
        comments: vec![
            sekimore_relay::api::types::ReviewComment {
                path: "src/main.rs".into(),
                line: 40,
                start_line: None,
                body: "this should be >=".into(),
            },
            sekimore_relay::api::types::ReviewComment {
                path: "src/lib.rs".into(),
                line: 7,
                start_line: None,
                body: "see RFC 3339: the offset is required".into(),
            },
            sekimore_relay::api::types::ReviewComment {
                path: "src/api.rs".into(),
                line: 212,
                start_line: Some(207),
                body: "the whole match is unreachable".into(),
            },
        ],
        ..req("LibOrg/awesome-lib")
    };
    let (status, _) = post(f.addr, "/pr/review", Some(&f.token), &r).await;
    assert_eq!(status, 200);

    let rec = common::recorded(&f.recorder);
    let call = rec
        .iter()
        .find(|c| c.path.ends_with("/pulls/7/reviews"))
        .expect("a review was submitted");
    assert_eq!(call.body["event"], "REQUEST_CHANGES");
    let sent = call.body["comments"]
        .as_array()
        .expect("comments were sent");
    assert_eq!(sent.len(), 3, "{:?}", call.body);
    assert_eq!(sent[0]["path"], "src/main.rs");
    assert_eq!(sent[0]["line"], 40);
    // A body with a colon in it survives; prose about code is full of them.
    assert_eq!(sent[1]["body"], "see RFC 3339: the offset is required");
    // 0.2.59: a note over a range names both ends. A note on one line names neither, because
    // GitHub reads start_line: null as a range and refuses it.
    assert_eq!(sent[2]["start_line"], 207);
    assert_eq!(sent[2]["line"], 212);
    for one_line in [&sent[0], &sent[1]] {
        assert!(
            one_line.get("start_line").is_none(),
            "a single-line note must not carry the key at all: {one_line:?}"
        );
    }
}

/// Without comments the request must not grow an empty array: to GitHub that is not the same as
/// the key being absent.
#[tokio::test]
async fn a_review_with_no_line_comments_sends_no_comments_key() {
    let f = start_api(project_case_a(&["pr:review"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        event: "APPROVE".into(),
        body: "lgtm".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (status, _) = post(f.addr, "/pr/review", Some(&f.token), &r).await;
    assert_eq!(status, 200);
    let rec = common::recorded(&f.recorder);
    let call = rec
        .iter()
        .find(|c| c.path.ends_with("/pulls/7/reviews"))
        .expect("a review was submitted");
    assert!(call.body.get("comments").is_none(), "{:?}", call.body);
}

// ---- resolving a review conversation (0.2.59) ----

/// The `reviewThreads` read queries the relay sent, in the order it sent them. The mutations and
/// the unrelated GraphQL calls are not reads, and the walk's shape is counted in reads.
fn reads(rec: &[common::Recorded]) -> Vec<&serde_json::Value> {
    rec.iter()
        .filter(|c| c.path.contains("graphql"))
        .filter(|c| {
            c.body
                .get("query")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|q| q.contains("reviewThreads("))
        })
        .map(|c| &c.body)
        .collect()
}

/// The whole point: the id an agent needs in order to settle a conversation reaches it through
/// `pr comments`, which is where the guide already sends it to read the review. Without this the
/// command would exist with nothing to feed it — REST carries no thread id anywhere.
#[tokio::test]
async fn pr_comments_carries_the_thread_id_a_resolve_needs() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let raw = resp.raw.clone().expect("raw comments");
    let line = raw
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == "inline")
        .expect("the line comment");
    assert_eq!(line["id"], 2451);
    // joined from GraphQL on databaseId, which is the same number REST calls id
    assert_eq!(line["thread_id"], "PRRT_one");
    assert_eq!(
        line["resolved"], true,
        "a reader must be able to see a conversation is already settled"
    );

    // and it is in what a person reads, not only in the JSON
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("thread PRRT_one (resolved)"), "{msg}");

    // the join costs exactly one extra call, and only because there was a line comment to join to
    let rec = common::recorded(&f.recorder);
    assert_eq!(
        rec.iter().filter(|c| c.path.contains("graphql")).count(),
        1,
        "{rec:?}"
    );
}

#[tokio::test]
async fn resolving_and_unresolving_send_the_two_different_mutations() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        thread_id: "PRRT_one".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.unwrap_or_default(),
        "resolved PRRT_one on #7",
        "the answer says what the thread now is"
    );

    let mutation = |rec: &[common::Recorded]| -> String {
        rec.iter()
            .filter(|c| c.path.contains("graphql"))
            .filter_map(|c| c.body.get("query").and_then(|q| q.as_str()))
            .find(|q| q.starts_with("mutation"))
            .unwrap_or_default()
            .to_string()
    };
    let sent = mutation(&common::recorded(&f.recorder));
    assert!(
        sent.contains("resolveReviewThread(input:{threadId:$thread})")
            && !sent.contains("unresolveReviewThread"),
        "{sent}"
    );

    // the other direction is the other mutation, not the same one with a flag
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let back = ApiRequest {
        unresolve: true,
        ..r.clone()
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &back).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.unwrap_or_default(),
        "unresolved PRRT_one on #7"
    );
    let sent = mutation(&common::recorded(&f.recorder));
    assert!(
        sent.contains("unresolveReviewThread(input:{threadId:$thread})"),
        "{sent}"
    );
}

/// A thread id is a global node id: it names its object without naming a repository. An agent
/// holding `pr:resolve` on one pull request must not be able to settle a conversation on another
/// one, so the thread is looked up on the number the caller named before anything is written.
#[tokio::test]
async fn a_thread_from_somewhere_else_is_refused_before_the_mutation() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        thread_id: "PRRT_elsewhere".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(
        code, 403,
        "the relay refused it, as with a foreign comment id"
    );
    let err = resp.error.unwrap_or_default();
    assert!(
        err.contains("PRRT_elsewhere") && err.contains("#7"),
        "the refusal names the thread and the pull request: {err}"
    );
    let rec = common::recorded(&f.recorder);
    assert!(
        rec.iter()
            .filter_map(|c| c.body.get("query").and_then(|q| q.as_str()))
            .all(|q| !q.contains("Mutation") && !q.starts_with("mutation")),
        "nothing was written upstream: {rec:?}"
    );
}

/// `pr:comment` lets the agent answer a review note. Declaring the note settled is a different
/// authority, so it has a key of its own and this is the proof that it is not folded in.
#[tokio::test]
async fn pr_comment_does_not_carry_pr_resolve() {
    let f = start_api(
        project_case_a(&["pr:comment", "pr:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 7,
        thread_id: "PRRT_one".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    let err = resp.error.unwrap_or_default();
    assert!(
        err.contains("pr:resolve"),
        "the denial names the key: {err}"
    );
    assert!(
        common::recorded(&f.recorder).is_empty(),
        "a refused call reaches no upstream"
    );
}

/// #827: the ownership check asks the thread which pull request it is on, so a conversation is
/// settled however many came before it. #408's conversations never run out: walking them, the
/// relay used to give up at its page budget and refuse.
#[tokio::test]
async fn a_thread_is_settled_however_many_conversations_the_pull_request_has() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 408,
        thread_id: "PRRT_far_down".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.unwrap_or_default(),
        "resolved PRRT_far_down on #408"
    );
    let rec = common::recorded(&f.recorder);
    assert!(
        reads(&rec).is_empty(),
        "no walk of the conversations: {rec:?}"
    );
    assert_eq!(where_asked(&rec), ["PRRT_far_down"]);
}

/// The thread's own answer is held to the pull request and the repository the caller named:
/// another pull request of the same repository, a thing that is no thread, and an id GitHub
/// cannot resolve are each refused as foreign, and nothing is written.
#[tokio::test]
async fn a_thread_the_answer_places_elsewhere_is_refused_before_the_mutation() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    for id in [
        "PRRT_next_door",
        "PRRT_fork",
        "IC_a_comment",
        "PRRT_unknown",
    ] {
        let r = ApiRequest {
            number: 7,
            thread_id: id.into(),
            ..req("LibOrg/awesome-lib")
        };
        let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
        assert_eq!(code, 403, "{id}");
        let err = resp.error.unwrap_or_default();
        assert_eq!(
            err,
            format!("thread {id} is not a review conversation on #7")
        );
    }
    let rec = common::recorded(&f.recorder);
    assert!(rec
        .iter()
        .filter_map(|c| c.body.get("query").and_then(|q| q.as_str()))
        .all(|q| !q.starts_with("mutation")));
}

/// Only "no such node" says the thread is not on this pull request; GitHub's other errors are
/// passed on as they came, not turned into a refusal that sends the agent looking for a mistake.
#[tokio::test]
async fn a_thread_lookup_github_refused_for_another_reason_says_so() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        thread_id: "PRRT_rate_limited".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(code, 502, "{:?}", resp.error);
    let err = resp.error.unwrap_or_default();
    assert!(err.contains("API rate limit exceeded"), "{err}");
    assert!(!err.contains("is not a review conversation"), "{err}");
    let rec = common::recorded(&f.recorder);
    assert!(rec
        .iter()
        .filter_map(|c| c.body.get("query").and_then(|q| q.as_str()))
        .all(|q| !q.starts_with("mutation")));
}

/// The thread ids `pr resolve` asked GitHub to place, in order.
fn where_asked(rec: &[common::Recorded]) -> Vec<String> {
    rec.iter()
        .filter(|c| {
            c.body
                .get("query")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|q| q.contains("node(id:$thread)"))
        })
        .filter_map(|c| {
            c.body
                .pointer("/variables/thread")?
                .as_str()
                .map(str::to_string)
        })
        .collect()
}

/// The regression the outer paging exists for: a conversation that GitHub puts on the second
/// page of `reviewThreads`. Before the relay followed the cursor it saw only the first page, so
/// such a thread could never be resolved — the ownership check refused it as one it could not
/// see. It has to be found, and settled.
#[tokio::test]
async fn a_thread_on_the_second_page_is_found_and_resolved() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 409,
        thread_id: "PRRT_page2".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.unwrap_or_default(),
        "resolved PRRT_page2 on #409"
    );
    // #827: the thread is asked where it is; no page of conversations is walked for it
    let rec = common::recorded(&f.recorder);
    assert!(reads(&rec).is_empty(), "{rec:?}");
    assert_eq!(where_asked(&rec), ["PRRT_page2"]);
}

/// The walk costs one request when one request is enough. `pr comments` is a read an agent runs
/// constantly, and most pull requests have their conversations on a single page.
#[tokio::test]
async fn a_pull_request_whose_threads_fit_on_one_page_asks_once() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        thread_id: "PRRT_one".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = common::recorded(&f.recorder);
    // #827: one question to the thread, then the mutation
    assert!(reads(&rec).is_empty(), "{rec:?}");
    assert_eq!(where_asked(&rec), ["PRRT_one"]);
}

/// The ids have to reach the reader, not only the ownership check: a conversation on the second
/// page is one the agent has to be able to see a thread id for in `pr comments`, or it has
/// nothing to pass to `pr resolve`.
#[tokio::test]
async fn a_thread_id_from_the_second_page_reaches_pr_comments() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 409,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.clone().expect("raw comments");
    let line = raw
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == 7777)
        .expect("the line comment whose thread is on the second page");
    assert_eq!(line["thread_id"], "PRRT_page2");
    assert_eq!(line["resolved"], false);
    assert!(
        resp.message
            .unwrap_or_default()
            .contains("thread PRRT_page2"),
        "and a person reading the review sees it too"
    );
}

/// The inner window and the display window have to be the same size, pointed at the same end.
///
/// `--limit 100` reads the oldest hundred line comments on the pull request, and the join asks
/// GraphQL for the first hundred comments of each conversation — the same end — so every one of
/// them is joined directly. (#778: past that window the reply chain carries the join; see
/// `a_comment_past_the_hundredth_of_its_conversation_keeps_its_thread_id`.)
///
/// #410 is one conversation of 151 comments, longer than either window. The mock honours the
/// count and the end the query names, so reading the wrong end of it shows up here: every
/// displayed comment would come back without an id while the ids sat on comments no reader can
/// reach, and the conversation could not be settled from what `pr comments` printed.
#[tokio::test]
async fn a_long_conversation_keeps_a_thread_id_on_what_is_displayed() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 410,
        // The widest window a caller can open, which is the one the two constants are matched at.
        // Asking for the default thirty would leave the interesting boundary untested: the join
        // could be cut to any number above thirty and nothing here would notice.
        first: 100,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let raw = resp.raw.clone().expect("raw comments");
    let shown: Vec<&serde_json::Value> = raw
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "inline")
        .collect();
    assert_eq!(
        shown.len(),
        100,
        "the reader got a full window, so the join is tested at the size it is matched at"
    );
    // Not "most of them": every single one, because every single one is on the page a reader got.
    for c in &shown {
        assert_eq!(
            c["thread_id"], "PRRT_long",
            "a displayed comment with no thread id cannot be resolved from what was printed: {c}"
        );
        assert_eq!(c["resolved"], false);
    }
    // and in what a person reads, not only in the JSON
    assert!(
        resp.message
            .unwrap_or_default()
            .contains("thread PRRT_long"),
        "the id reaches the rendered review too"
    );
    // still one request: matching the windows costs no extra round trip
    let rec = common::recorded(&f.recorder);
    assert_eq!(reads(&rec).len(), 1, "{rec:?}");
}

/// And the id that reached the reader is one `pr resolve` accepts: the point of printing it.
#[tokio::test]
async fn a_long_conversation_can_still_be_settled() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 410,
        thread_id: "PRRT_long".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.unwrap_or_default(),
        "resolved PRRT_long on #410"
    );
}

// ---- #778: comments past the first page ----

/// The pages the relay asked for at `suffix`, as `page=` values, in order.
fn pages_read(rec: &[common::Recorded], suffix: &str) -> Vec<String> {
    rec.iter()
        .filter(|c| c.method == "GET" && c.path.split('?').next().unwrap().ends_with(suffix))
        .map(|c| {
            c.path
                .split_once('?')
                .map(|(_, q)| q.to_string())
                .unwrap_or_default()
        })
        .collect()
}

/// `pr comments` on #(6000 + n), which holds n line comments, with `--limit first`.
async fn paged_comments(n: u64, first: u32) -> (ApiResponse, Vec<String>) {
    paged_comments_window(n, first, 0).await
}

/// `pr comments --last last` on #(6000 + n).
async fn newest_comments(n: u64, last: u32) -> (ApiResponse, Vec<String>) {
    paged_comments_window(n, 0, last).await
}

async fn paged_comments_window(n: u64, first: u32, last: u32) -> (ApiResponse, Vec<String>) {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let number = PAGED_PRS.start() + n;
    let r = ApiRequest {
        number,
        first,
        last,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let pages = pages_read(
        &common::recorded(&f.recorder),
        &format!("/pulls/{number}/comments"),
    );
    (resp, pages)
}

/// The `#id`s of the line comments `pr comments` printed, in the order printed.
fn printed_full_ids(resp: &ApiResponse) -> Vec<u64> {
    resp.message
        .as_deref()
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            l.split("  #")
                .nth(1)?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .collect()
}

/// Which line comments of a paged pull request `pr comments` printed, by their place in it:
/// the i-th has the id `paged_comment_id(number, i)`.
fn printed_ids(resp: &ApiResponse) -> Vec<u64> {
    printed_full_ids(resp)
        .iter()
        .map(|id| id % 10_000)
        .collect()
}

#[tokio::test]
async fn no_comments_is_one_request_and_says_so() {
    let (resp, pages) = paged_comments(0, 100).await;
    assert_eq!(
        resp.message.as_deref(),
        Some(format!("no comments on PR #{}", PAGED_PRS.start()).as_str())
    );
    assert_eq!(pages, ["per_page=100&page=1"]);
}

/// One full page and nothing after it: every comment printed, no "more" line. Telling a full
/// last page from one with more behind it costs the one empty page.
#[tokio::test]
async fn exactly_one_full_page_is_all_printed_and_not_called_more() {
    let (resp, pages) = paged_comments(100, 100).await;
    let ids = printed_ids(&resp);
    assert_eq!(ids, (1..=100).collect::<Vec<_>>());
    let msg = resp.message.unwrap_or_default();
    assert!(!msg.contains("more on GitHub"), "{msg}");
    assert_eq!(pages, ["per_page=100&page=1", "per_page=100&page=2"]);
}

/// The 101st is past the window `--limit 100` reads: it is not printed, and the reader is told
/// there is more and how to read it, rather than shown the window as the whole review.
#[tokio::test]
async fn one_past_the_limit_says_there_is_more() {
    let (resp, _) = paged_comments(101, 100).await;
    assert_eq!(printed_ids(&resp), (1..=100).collect::<Vec<_>>());
    let msg = resp.message.unwrap_or_default();
    // 0.3.1's line, then where the rest is (#827)
    assert!(
        msg.ends_with(
            "(more on GitHub: this is the oldest 100 of each kind; read further with --limit, \
             up to 1000)\n(the next 100 of each kind: --offset 100)"
        ),
        "{msg}"
    );
}

/// And a wider `--limit` reaches it, on the second page.
#[tokio::test]
async fn the_101st_comment_is_read_from_the_second_page() {
    let (resp, pages) = paged_comments(101, 200).await;
    let ids = printed_ids(&resp);
    assert_eq!(ids.len(), 101);
    assert_eq!(ids.last(), Some(&101));
    assert!(!resp.message.unwrap_or_default().contains("more on GitHub"));
    // the last page is short, and a short page ends the walk
    assert_eq!(pages, ["per_page=100&page=1", "per_page=100&page=2"]);
}

/// The default window: one request of one more than thirty, which is what tells it there is more.
#[tokio::test]
async fn the_default_window_is_one_request_and_says_there_is_more() {
    let (resp, pages) = paged_comments(150, 0).await;
    assert_eq!(printed_ids(&resp), (1..=30).collect::<Vec<_>>());
    assert!(resp
        .message
        .unwrap_or_default()
        .contains("this is the oldest 30 of each kind; read further with --limit"));
    assert_eq!(pages, ["per_page=31&page=1"]);
}

/// One read takes no more than `COMMENTS_MAX` of a source, however much is asked for, and says
/// where the rest is: `--offset` reads on from there (#827), so none is out of reach.
#[tokio::test]
async fn a_read_takes_a_thousand_and_says_where_the_rest_is() {
    let (resp, pages) = paged_comments(1001, 5000).await;
    let ids = printed_ids(&resp);
    assert_eq!(ids.len(), 1000);
    assert_eq!(ids.last(), Some(&1000));
    let msg = resp.message.unwrap_or_default();
    assert!(
        msg.ends_with(
            "(more on GitHub: this is the oldest 1000 of each kind; the next 1000: --offset 1000)"
        ),
        "{msg}"
    );
    // ten full pages and the one that shows there is more: bounded
    assert_eq!(pages.len(), 11, "{pages:?}");
    assert_eq!(pages[10], "per_page=100&page=11");
}

/// `pr reply` on `number` to `comment_id`: what it answered, and the line comments it posted.
async fn reply(number: u64, comment_id: u64) -> (u16, ApiResponse, Vec<common::Recorded>) {
    let f = start_api(project_case_a(&["pr:comment"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number,
        comment_id,
        body: "fixed in the next commit".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/reply", Some(&f.token), &r).await;
    let posted = common::recorded(&f.recorder)
        .into_iter()
        .filter(|c| c.method == "POST")
        .collect();
    (code, resp, posted)
}

/// The operator's report: the 150th line comment of a review is printed with its id, and
/// `pr reply` with that id posts the answer to it.
#[tokio::test]
async fn the_150th_line_comment_can_be_replied_to() {
    let (resp, _) = paged_comments(150, 200).await;
    let number = PAGED_PRS.start() + 150;
    let id = paged_comment_id(number, 150);
    let msg = resp.message.clone().unwrap_or_default();
    // printed where it falls, with the id `pr reply` takes
    assert!(
        msg.contains(&format!("src/main.rs:150  #{id}\n  line comment 150")),
        "{msg}"
    );
    assert_eq!(printed_full_ids(&resp).last(), Some(&id));

    let (code, resp, posted) = reply(number, id).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(posted.len(), 1, "{posted:?}");
    assert_eq!(
        posted[0].path,
        format!("/api/v3/repos/LibOrg/awesome-lib/pulls/{number}/comments")
    );
    assert_eq!(
        posted[0].body,
        serde_json::json!({"body": "fixed in the next commit", "in_reply_to": id})
    );
    // answered where it was asked: nothing to say
    assert_eq!(resp.message, None);
}

/// A reply is answered in its conversation, on the comment that opened it: GitHub takes no reply
/// to a reply. #412 names the opener in `in_reply_to_id`.
#[tokio::test]
async fn a_reply_to_a_reply_is_posted_to_the_conversation() {
    let ids = long_thread_ids(412);
    let (code, resp, posted) = reply(412, ids[150]).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(posted.len(), 1, "{posted:?}");
    assert_eq!(posted[0].body["in_reply_to"], ids[0]);
    assert_eq!(
        resp.message.unwrap_or_default(),
        format!(
            "comment {} is a reply; answered in its conversation, on #{}",
            ids[150], ids[0]
        )
    );
}

/// An id from another pull request is refused before anything is posted: the answer would land
/// there.
#[tokio::test]
async fn a_reply_to_a_comment_on_another_pull_request_is_refused() {
    let other = paged_comment_id(PAGED_PRS.start() + 3, 2);
    let (code, resp, posted) = reply(PAGED_PRS.start() + 4, other).await;
    assert_ne!(code, 200);
    assert!(resp
        .error
        .unwrap_or_default()
        .contains(&format!("comment {other} is not a line comment on #")),);
    assert!(posted.is_empty(), "{posted:?}");
}

/// `pr comments --limit first` on one of the long conversations: its line comments as JSON.
async fn long_conversation(
    number: u64,
    first: u32,
    last: u32,
) -> (ApiResponse, Vec<serde_json::Value>, usize) {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number,
        first,
        last,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let shown: Vec<serde_json::Value> = resp
        .raw
        .clone()
        .expect("raw comments")
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "inline")
        .cloned()
        .collect();
    let threads = reads(&common::recorded(&f.recorder)).len();
    (resp, shown, threads)
}

/// #412 and #413 are each one conversation of 250 comments; the thread read holds the first and
/// the last hundred, so the middle fifty are joined only along their reply chain — whether a
/// reply names the conversation's opener (#412) or the comment before it (#413). Every one
/// carries the thread id, from the one thread read.
#[tokio::test]
async fn the_middle_of_a_long_conversation_keeps_its_thread_id_along_the_reply_chain() {
    for number in [412, 413] {
        let (_, shown, threads) = long_conversation(number, 300, 0).await;
        assert_eq!(shown.len(), 250, "#{number}");
        for c in &shown {
            assert_eq!(c["thread_id"], "PRRT_long", "#{number}: {c}");
        }
        assert_eq!(threads, 1, "#{number}");
    }
}

/// #410: 151 comments, read whole. The comments past the hundredth carry the thread id too,
/// and the thread read is still one page of each conversation, from each end.
#[tokio::test]
async fn a_comment_past_the_hundredth_of_its_conversation_keeps_its_thread_id() {
    let (_, shown, threads) = long_conversation(410, 200, 0).await;
    assert_eq!(shown.len(), 151);
    assert_eq!(shown.last().unwrap()["id"], 9150);
    for c in &shown {
        assert_eq!(c["thread_id"], "PRRT_long", "{c}");
    }
    assert_eq!(threads, 1);
}

/// `issue comments` pages the same way.
#[tokio::test]
async fn issue_comments_read_past_the_first_page() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let number = PAGED_ISSUES.start() + 150;
    let r = ApiRequest {
        number,
        first: 200,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.raw.as_ref().unwrap().as_array().unwrap().len(), 150);
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("issue comment 150"), "{msg}");
    assert!(!msg.contains("more on GitHub"), "{msg}");

    let r = ApiRequest {
        number,
        first: 100,
        ..req("LibOrg/awesome-lib")
    };
    let (_, resp) = post(f.addr, "/issue/comments", Some(&f.token), &r).await;
    let msg = resp.message.unwrap_or_default();
    assert!(!msg.contains("issue comment 101"), "{msg}");
    assert!(msg.contains("this is the oldest 100 of each kind"), "{msg}");
}

// ---- #778: the newest comments, `--last` ----

/// Fewer than asked for: all of them, one request (one page carries no `Link` header), no "more".
#[tokio::test]
async fn last_with_fewer_comments_than_asked_is_all_of_them() {
    let (resp, pages) = newest_comments(20, 30).await;
    assert_eq!(printed_ids(&resp), (1..=20).collect::<Vec<_>>());
    assert!(!resp.message.unwrap_or_default().contains("more on GitHub"));
    assert_eq!(pages, ["per_page=100&page=1"]);
}

/// Exactly one full page: the one request, and nothing called more.
#[tokio::test]
async fn last_of_exactly_one_page_is_one_request() {
    let (resp, pages) = newest_comments(100, 100).await;
    assert_eq!(printed_ids(&resp), (1..=100).collect::<Vec<_>>());
    assert!(!resp.message.unwrap_or_default().contains("more on GitHub"));
    assert_eq!(pages, ["per_page=100&page=1"]);
}

/// Across a page boundary: the last page is short, so the window takes the tail of the page
/// before it too, and says the older ones are there.
#[tokio::test]
async fn last_across_a_page_boundary_takes_the_tail_of_both() {
    let (resp, pages) = newest_comments(150, 80).await;
    assert_eq!(printed_ids(&resp), (71..=150).collect::<Vec<_>>());
    let msg = resp.message.unwrap_or_default();
    assert!(
        msg.ends_with(
            "(more on GitHub: this is the newest 80 of each kind; read further with --last, \
             up to 1000)"
        ),
        "{msg}"
    );
    assert_eq!(pages, ["per_page=100&page=1", "per_page=100&page=2"]);
}

/// More asked for than there are: all of them, oldest first, and nothing called more.
#[tokio::test]
async fn last_larger_than_the_total_is_all_of_them() {
    let (resp, _) = newest_comments(150, 500).await;
    assert_eq!(printed_ids(&resp), (1..=150).collect::<Vec<_>>());
    assert!(!resp.message.unwrap_or_default().contains("more on GitHub"));
}

/// A long listing is read from its end: the first page names the last in its `Link` header,
/// and only the pages the window needs are read after it — not the nine in between.
#[tokio::test]
async fn last_reads_from_the_last_page_back() {
    let (resp, pages) = newest_comments(1001, 30).await;
    assert_eq!(printed_ids(&resp), (972..=1001).collect::<Vec<_>>());
    assert!(resp
        .message
        .unwrap_or_default()
        .contains("this is the newest 30 of each kind"));
    assert_eq!(
        pages,
        [
            "per_page=100&page=1",
            "per_page=100&page=11",
            "per_page=100&page=10"
        ]
    );
}

/// The newest comment is printed with the id `pr reply` takes.
#[tokio::test]
async fn last_one_is_the_newest_and_can_be_answered() {
    let (resp, _) = newest_comments(150, 1).await;
    let id = paged_comment_id(PAGED_PRS.start() + 150, 150);
    assert_eq!(printed_full_ids(&resp), [id]);
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains(&format!("src/main.rs:150  #{id}")), "{msg}");
}

/// The newest of a conversation longer than a page of its comments: each reply names the one
/// before it, so their chain leads out of the window. The thread read's newest page (`latest`)
/// is what carries their thread id, still in one read.
#[tokio::test]
async fn the_newest_of_a_long_conversation_keep_its_thread_id() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 410,
        last: 30,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.clone().expect("raw comments");
    let shown: Vec<&serde_json::Value> = raw
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "inline")
        .collect();
    assert_eq!(shown.len(), 30);
    assert_eq!(shown[0]["id"], 9121);
    for c in &shown {
        assert_eq!(c["thread_id"], "PRRT_long", "{c}");
    }
    assert!(resp
        .message
        .unwrap_or_default()
        .contains("thread PRRT_long"));
    assert_eq!(reads(&common::recorded(&f.recorder)).len(), 1);
}

/// `issue comments --last` too.
#[tokio::test]
async fn issue_comments_last_is_the_newest() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: PAGED_ISSUES.start() + 150,
        last: 10,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.unwrap();
    let bodies: Vec<&str> = raw
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["body"].as_str().unwrap())
        .collect();
    let want: Vec<String> = (141..=150).map(|i| format!("issue comment {i}")).collect();
    assert_eq!(bodies, want);
    assert!(resp
        .message
        .unwrap_or_default()
        .contains("this is the newest 10 of each kind; read further with --last"));
}

/// The answer says which window it read, so an agent can tell a gateway that knows `--last`
/// from one that read the oldest instead.
#[tokio::test]
async fn the_answer_carries_the_window_it_read() {
    let (resp, _) = newest_comments(150, 80).await;
    assert_eq!(
        resp.window,
        Some(CommentPage {
            end: "newest".into(),
            count: 80,
            more: true,
            offset: Some(0),
        })
    );
    let (resp, _) = paged_comments(20, 0).await;
    assert_eq!(
        resp.window,
        Some(CommentPage {
            end: "oldest".into(),
            count: 30,
            more: false,
            offset: Some(0),
        })
    );
}

/// `pr comments --last` on #(5000 + n), whose `Link` header has `next` but no `last`.
async fn newest_without_last(n: u64, last: u32) -> (u16, ApiResponse, Vec<String>) {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let number = PAGED_PRS_NO_LAST.start() + n;
    let r = ApiRequest {
        number,
        last,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    let pages = pages_read(
        &common::recorded(&f.recorder),
        &format!("/pulls/{number}/comments"),
    );
    (code, resp, pages)
}

/// A full first page with no `rel="last"`: the end is found by reading forward, not guessed,
/// so what is shown as the newest is the newest.
#[tokio::test]
async fn without_a_last_link_the_newest_are_found_by_reading_forward() {
    let (code, resp, pages) = newest_without_last(150, 30).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(printed_ids(&resp), (121..=150).collect::<Vec<_>>());
    assert!(resp
        .message
        .unwrap_or_default()
        .contains("this is the newest 30 of each kind"));
    assert_eq!(pages, ["per_page=100&page=1", "per_page=100&page=2"]);
}

/// And past what the relay reads, refused rather than shown as the newest.
#[tokio::test]
async fn without_a_last_link_a_listing_past_the_budget_is_refused() {
    let (code, resp, pages) = newest_without_last(1150, 30).await;
    assert_ne!(code, 200);
    let err = resp.error.unwrap_or_default();
    assert!(
        err.contains("did not say which page of this listing is the last")
            && err.contains("--limit"),
        "{err}"
    );
    assert_eq!(pages.len(), 11, "bounded: {pages:?}");
}

/// #411's one line comment is in the newest of more review conversations than the relay walks
/// from the front. `--last` walks them from the end, and finds it on the first page it reads
/// (the mock has one page more before it).
#[tokio::test]
async fn last_reads_the_review_conversations_from_the_end() {
    let (resp, shown, threads) = long_conversation(411, 0, 10).await;
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["thread_id"], "PRRT_newest");
    assert!(resp
        .message
        .unwrap_or_default()
        .contains(&format!("#{FAR_THREAD_COMMENT}  thread PRRT_newest")));
    assert_eq!(threads, 2);
}

/// Read from the front, the walk runs out first; the comment is shown without a thread, and the
/// reader is told why rather than left to think it cannot be settled.
#[tokio::test]
async fn a_walk_that_runs_out_says_so() {
    let (resp, shown, threads) = long_conversation(411, 10, 0).await;
    assert_eq!(shown.len(), 1);
    assert!(
        shown[0].get("thread_id").is_none_or(|t| t.is_null()),
        "{:?}",
        shown[0]
    );
    let msg = resp.message.unwrap_or_default();
    assert!(
        msg.ends_with(
            "(a line comment without a thread may be in a review conversation past the ones \
             the relay reads; it can still be answered with pr reply)"
        ),
        "{msg}"
    );
    // #827: the budget of one request
    assert_eq!(threads, 30);
}

/// #414 has all three sources, 150 of each, interleaved. `--last 2` takes the newest two of
/// each and prints them as one timeline, each line comment under its review.
#[tokio::test]
async fn last_orders_and_nests_all_three_sources() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: MIXED_PR,
        last: 2,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        resp.message.unwrap_or_default(),
        "2026-09-18 bob    [comment]\n  conversation 149\n\n\
         2026-09-18 alice  review COMMENTED\n  review 149\n    src/main.rs:149  #41420149\n      line 149\n\n\
         2026-09-18 bob    [comment]\n  conversation 150\n\n\
         2026-09-18 alice  review COMMENTED\n  review 150\n    src/main.rs:150  #41420150\n      line 150\n\n\
         (more on GitHub: this is the newest 2 of each kind; read further with --last, up to 1000)"
    );
    // each source read from its last page, back to the page before only where needed
    let rec = common::recorded(&f.recorder);
    for source in [
        "/issues/414/comments",
        "/pulls/414/reviews",
        "/pulls/414/comments",
    ] {
        assert_eq!(
            pages_read(&rec, source),
            ["per_page=100&page=1", "per_page=100&page=2"],
            "{source}"
        );
    }
}

#[tokio::test]
async fn resolving_without_a_thread_id_says_where_to_find_one() {
    let f = start_api(project_case_a(&["pr:resolve"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        thread_id: "   ".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/resolve", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    let err = resp.error.unwrap_or_default();
    assert!(err.contains("pr comments"), "{err}");
    assert!(common::recorded(&f.recorder).is_empty());
}

/// GitHub refuses a review that says nothing, with a message that does not say which half is
/// missing; the relay answers before spending the call.
#[tokio::test]
async fn a_review_that_says_nothing_is_refused_here() {
    let f = start_api(project_case_a(&["pr:review"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        event: "COMMENT".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (status, resp) = post(f.addr, "/pr/review", Some(&f.token), &r).await;
    assert_eq!(status, 400);
    let err = resp.error.unwrap_or_default();
    assert!(
        err.contains("body, line comments"),
        "the refusal should name both ways to say something: {err:?}"
    );
}

#[tokio::test]
async fn an_empty_commented_review_is_not_listed() {
    // GitHub wraps line comments in a review with no body. It says nothing, so it is noise.
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (_, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    let raw = resp.raw.expect("raw comments");
    let reviews = raw
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "review")
        .count();
    assert_eq!(reviews, 1, "only the review that actually said something");
}

#[tokio::test]
async fn issue_view_says_when_it_is_really_a_pull_request() {
    // The issues endpoint serves PRs too. Returning one silently as an issue would mislead.
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;

    let r = ApiRequest {
        number: 47,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("raw issue");
    assert_eq!(raw["title"], "Crash on empty input");
    assert_eq!(raw["labels"][0], "bug");
    assert_eq!(raw["assignees"][0], "bob");
    assert_eq!(raw["is_pull_request"], false);
    assert!(!resp.message.unwrap_or_default().contains("pr view"));

    let r = ApiRequest {
        number: 8,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("raw issue");
    assert_eq!(raw["is_pull_request"], true, "#8 is a pull request");
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("pull request"), "{msg}");
    // #834: the github form
    assert!(
        msg.contains("this is a pull request, not an issue: sgw-agent github pr view --number 8"),
        "it should point at the right command: {msg}"
    );
}

#[tokio::test]
async fn issue_list_drops_the_pull_requests_github_mixes_in() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let (code, resp) = post(
        f.addr,
        "/issue/list",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("raw issues");
    let items = raw.as_array().expect("a list");
    assert_eq!(
        items.len(),
        2,
        "the pull request must be dropped: {items:?}"
    );
    assert_eq!(items[0]["number"], 47);
    assert_eq!(items[1]["number"], 52);
    let msg = resp.message.unwrap_or_default();
    assert!(
        msg.contains("#47 [open] Crash on empty input (alice, 3 comments)"),
        "{msg}"
    );
    assert!(!msg.contains("#38"), "a PR belongs to pr list: {msg}");
}

/// #644: the listing says who has taken an issue, in the words `issue view` uses, and says
/// nothing for one nobody has. `--json` carries the logins and none of the rest of the user.
#[tokio::test]
async fn issue_list_shows_the_assignees() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let (code, resp) = post(
        f.addr,
        "/issue/list",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let msg = resp.message.unwrap_or_default();
    let lines: Vec<&str> = msg.lines().collect();
    assert_eq!(
        lines,
        [
            "#47 [open] Crash on empty input (alice, 3 comments)",
            "#52 [open] Retry the upload (alice, 0 comments, assignees: bob, carol)",
        ],
        "an unassigned issue's line stays as it was"
    );
    let raw = resp.raw.expect("raw issues");
    assert_eq!(raw[0]["assignees"], serde_json::json!([]));
    assert_eq!(raw[1]["assignees"], serde_json::json!(["bob", "carol"]));
    assert!(
        !raw.to_string().contains("avatar"),
        "only the login is kept: {raw}"
    );
    // Without --assignee the listing is not filtered.
    let path = &recorded(&f.recorder)[0].path;
    assert!(!path.contains("assignee"), "{path}");
}

#[tokio::test]
async fn issue_list_passes_its_filters_as_query_values() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        state: "all".into(),
        labels: vec!["bug".into(), "p1".into()],
        assignee: "bob".into(),
        first: 5,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let path = &recorded(&f.recorder)[0].path;
    assert!(
        path.starts_with("/api/v3/repos/LibOrg/awesome-lib/issues?"),
        "{path}"
    );
    assert!(path.contains("state=all"), "{path}");
    assert!(path.contains("per_page=5"), "{path}");
    assert!(
        path.contains("labels=bug%2Cp1"),
        "a comma is escaped in a query value: {path}"
    );
    assert!(path.contains("assignee=bob"), "{path}");
}

#[tokio::test]
async fn a_bad_state_is_the_agents_mistake_not_an_upstream_call() {
    let f = start_api(
        project_case_a(&["issue:read", "pr:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    for path in ["/issue/list", "/pr/list"] {
        let r = ApiRequest {
            state: "banana".into(),
            ..req("LibOrg/awesome-lib")
        };
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 400, "{path}: {:?}", resp.error);
        assert!(resp
            .error
            .unwrap_or_default()
            .contains("open, closed or all"));
    }
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn pr_list_shows_the_branches_and_honours_base() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        base: "main".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let msg = resp.message.unwrap_or_default();
    assert!(
        msg.contains("#41 [open] Older change (alice, main ← sekimore/topic)\n"),
        "{msg}"
    );
    // #644: an assigned one says so; a requested reviewer is not an assignee. #652 shows the
    // reviewer too, after the assignees and under its own word
    assert!(
        msg.contains(
            "#43 [open, draft] Tidy the parser (alice, main ← sekimore/parser, assignees: bob, \
             review requested: carol"
        ),
        "{msg}"
    );
    let raw = resp.raw.expect("raw pull requests");
    assert_eq!(raw[0]["assignees"], serde_json::json!([]));
    assert_eq!(raw[1]["assignees"], serde_json::json!(["bob"]));
    assert_eq!(raw[1]["requested_reviewers"], serde_json::json!(["carol"]));
    assert!(!raw.to_string().contains("avatar"), "{raw}");
    // #730: over GraphQL, with the state and the base as variables
    let call = &recorded(&f.recorder)[0];
    assert!(call.path.ends_with("/graphql"), "{call:?}");
    assert_eq!(
        call.body["variables"]["states"],
        serde_json::json!(["OPEN"])
    );
    assert_eq!(call.body["variables"]["base"], "main");
}

#[tokio::test]
async fn a_limit_is_clamped_rather_than_passed_on() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        first: 9999,
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/issue/list", Some(&f.token), &r).await;
    assert_eq!(code, 200);
    // #730: read 30 at a time, however many are asked for
    let path = &recorded(&f.recorder)[0].path;
    assert!(path.contains("per_page=30"), "{path}");
}

#[tokio::test]
async fn reading_a_repository_outside_the_project_is_refused() {
    let f = start_api(
        project_case_a(&["pr:read", "issue:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    for path in [
        "/pr/view",
        "/pr/comments",
        "/pr/list",
        "/issue/view",
        "/issue/comments",
        "/issue/list",
    ] {
        let r = ApiRequest {
            number: 7,
            ..req("Other/elsewhere")
        };
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path}: {:?}", resp.error);
        assert!(resp.error.unwrap_or_default().contains("not in project"));
    }
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing outside the project may reach upstream"
    );
}

#[tokio::test]
async fn a_read_only_repository_can_still_be_read() {
    // Reading is not a write, so read-only mode is no obstacle.
    let f = start_api(
        project_case_a(&["pr:read", "issue:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 7,
        ..req("VendorOrg/reference-impl")
    };
    let (code, resp) = post(f.addr, "/pr/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, resp) = post(
        f.addr,
        "/issue/list",
        Some(&f.token),
        &req("VendorOrg/reference-impl"),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

#[tokio::test]
async fn pr_comments_renders_one_entry_per_block() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (_, resp) = post(f.addr, "/pr/comments", Some(&f.token), &r).await;
    let msg = resp.message.unwrap_or_default();
    // Date, author, then what kind of entry it is; the body indented underneath. #165: a review
    // owns the line comments submitted with it, so they are nested rather than listed beside it,
    // and each carries the id `pr reply` needs. The empty COMMENTED review is kept here because
    // it has one; with none it would print nothing.
    // 0.2.59: and the conversation it belongs to, which is what `pr resolve` takes. This one is
    // already settled upstream, so it is marked — an unmarked conversation is still open.
    assert_eq!(
        msg,
        "2026-09-17 carol  [comment]\n  first\n\n\
         2026-09-17 alice  review CHANGES_REQUESTED\n  the null check is inverted\n\n\
         2026-09-17 alice  review COMMENTED\n    src/main.rs:40  #2451  thread PRRT_one (resolved)\n      this should be >=\n\n\
         2026-09-17 bob    [comment]\n  CI is red"
    );
}

// ---- search (0.2.7) ----

#[tokio::test]
async fn search_needs_its_own_permission() {
    // Reading one issue and searching across repositories are different authorities: a search is
    // the only operation not addressed to a repository.
    let f = start_api(
        project_case_a(&["issue:read", "pr:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        query: "is:open".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/search/issues", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn a_search_is_scoped_to_the_project_in_the_query() {
    let f = start_api(project_case_a(&["search:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        query: "is:open label:bug".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/search/issues", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1);
    // Every repository of the project is named in the query the relay sends
    let sent = rec[0].path.clone();
    for repo in [
        "repo%3ALibOrg/awesome-lib",
        "repo%3AVendorOrg/reference-impl",
    ] {
        assert!(sent.contains(repo), "{repo} missing from {sent}");
    }
    assert!(
        sent.contains("is%3Aopen"),
        "the caller's own query survives"
    );
}

#[tokio::test]
async fn a_result_from_outside_the_project_is_dropped() {
    // The mock answers with one repository the project does not own. Scoping the query is a
    // request; dropping what comes back anyway is the guarantee.
    let f = start_api(project_case_a(&["search:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        query: "is:open".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/search/issues", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let msg = resp.message.clone().unwrap_or_default();
    assert!(!msg.contains("Other/Secret"), "leaked: {msg}");
    assert!(!msg.contains("OUTSIDE"), "leaked: {msg}");
    assert!(msg.contains("LibOrg/awesome-lib#7"), "{msg}");

    let hits = resp.raw.expect("hits");
    let arr = hits.as_array().expect("an array of hits");
    assert_eq!(arr.len(), 2, "only the two in-project hits: {arr:?}");
    for h in arr {
        assert_eq!(h["repository"], "LibOrg/awesome-lib");
    }
    // The search API mixes issues and pull requests; the caller has to be able to tell them apart
    assert_eq!(arr[0]["kind"], "issue");
    assert_eq!(arr[1]["kind"], "pr");
}

#[tokio::test]
async fn a_repo_qualifier_of_the_agents_own_cannot_widen_the_search() {
    // GitHub honours a repo: the caller writes, so the filter on the way back is what holds.
    let f = start_api(project_case_a(&["search:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        query: "is:open repo:Other/Secret".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/search/issues", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let arr = resp.raw.expect("hits");
    for h in arr.as_array().expect("array") {
        assert_eq!(
            h["repository"], "LibOrg/awesome-lib",
            "a hand-written repo: must not widen the answer"
        );
    }
}

#[tokio::test]
async fn a_search_needs_a_query() {
    let f = start_api(project_case_a(&["search:read"]), BootstrapMode::Auto, true).await;
    let (code, _) = post(
        f.addr,
        "/search/issues",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 400);
    assert!(recorded(&f.recorder).is_empty());
}

// ---- finishing what the agent can already start (0.2.9) ----

#[tokio::test]
async fn merge_sends_the_method_and_the_commit_message() {
    let f = start_api(project_case_a(&["pr:merge"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        method: "squash".into(),
        title: "Squashed title".into(),
        body: "the whole story".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 2, "the lookup, then the merge");
    assert_eq!(rec[0].method, "GET");
    assert_eq!(rec[0].path, "/api/v3/repos/LibOrg/awesome-lib/pulls/42");
    assert_eq!(rec[1].method, "PUT");
    assert_eq!(
        rec[1].path,
        "/api/v3/repos/LibOrg/awesome-lib/pulls/42/merge"
    );
    assert_eq!(rec[1].body["merge_method"], "squash");
    assert_eq!(rec[1].body["commit_title"], "Squashed title");
    assert_eq!(rec[1].body["commit_message"], "the whole story");
}

#[tokio::test]
async fn a_squash_only_repository_is_no_longer_a_dead_end() {
    // PR 405 in the mock rejects anything but a squash, the way a squash-only repository does.
    let f = start_api(project_case_a(&["pr:merge"]), BootstrapMode::Auto, true).await;
    let plain = ApiRequest {
        number: 405,
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/pr/merge", Some(&f.token), &plain).await;
    assert_ne!(
        code, 200,
        "the default merge commit should still be refused"
    );

    let squash = ApiRequest {
        number: 405,
        method: "squash".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &squash).await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

#[tokio::test]
async fn merge_without_options_sends_only_the_head_commit() {
    // No option given means no option key in the request; the head commit the check saw goes up
    // as `sha` (#553), so the upstream refuses if the branch moved since.
    let f = start_api(project_case_a(&["pr:merge"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 2);
    assert_eq!(rec[1].body, serde_json::json!({"sha": "c0ffee"}));
}

#[tokio::test]
async fn an_unknown_merge_method_is_rejected_before_upstream() {
    let f = start_api(project_case_a(&["pr:merge"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        method: "fast-forward".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 400, "{:?}", resp.error);
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing should reach upstream"
    );
}

#[tokio::test]
async fn deleting_the_branch_uses_the_name_the_upstream_gave() {
    // The caller never names the branch: it comes from the pull request, so this cannot become
    // "delete any ref". PR 7 in the mock has head sekimore/topic.
    let f = start_api(
        project_case_a_deleting_merged_branches(&["pr:merge"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 7,
        delete_branch: true,
        // A branch name in a field the handler must ignore for this purpose.
        head: "main".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    let deletes: Vec<_> = rec.iter().filter(|c| c.method == "DELETE").collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(
        deletes[0].path,
        "/api/v3/repos/LibOrg/awesome-lib/git/refs/heads/sekimore%2Ftopic"
    );
    assert!(resp.message.unwrap_or_default().contains("sekimore/topic"));
}

#[tokio::test]
async fn the_branch_survives_a_merge_that_did_not_happen() {
    // The mock refuses a plain merge commit on 405; nothing may be deleted after that.
    let f = start_api(
        project_case_a_deleting_merged_branches(&["pr:merge"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 405,
        delete_branch: true,
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_ne!(code, 200);
    assert!(
        !recorded(&f.recorder).iter().any(|c| c.method == "DELETE"),
        "a failed merge must not delete the branch"
    );
}

// ---- #553: a merge checks the pull request's base and head ----

/// Merge `number` in LibOrg/awesome-lib under `p`; the status, the error, and what reached upstream.
async fn merge_in(p: Project, number: u64) -> (u16, Option<String>, Vec<common::Recorded>) {
    let f = start_api(p, BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    (code, resp.error, recorded(&f.recorder))
}

fn merge_was_sent(rec: &[common::Recorded]) -> bool {
    rec.iter()
        .any(|c| c.method == "PUT" && c.path.ends_with("/merge"))
}

fn case_a_merging(any_head: bool) -> Project {
    let mut p = project_case_a(&["pr:merge"]);
    p.repos[0].merge_any_head = any_head;
    p
}

#[tokio::test]
async fn a_merge_into_a_base_outside_bases_is_refused_before_anything_changes() {
    // PR 4501 targets `release`; the repository allows `main`. With or without merge_any_head.
    for any_head in [false, true] {
        let (code, err, rec) = merge_in(case_a_merging(any_head), 4501).await;
        assert_eq!(code, 403, "{err:?}");
        let err = err.unwrap_or_default();
        assert!(err.contains("#4501"), "{err}");
        assert!(err.contains("release"), "names the base: {err}");
        assert!(err.contains("bases"), "names the setting: {err}");
        assert!(!merge_was_sent(&rec), "{rec:?}");
        assert!(rec.iter().all(|c| c.method == "GET"), "only the lookup");
    }
}

#[tokio::test]
async fn a_merge_into_a_base_a_glob_matches_goes_through() {
    let mut p = case_a_merging(false);
    p.repos[0].bases = vec!["main".into(), "feat/*".into()];
    let (code, err, rec) = merge_in(p, 4502).await;
    assert_eq!(code, 200, "{err:?}");
    assert!(merge_was_sent(&rec));
}

#[tokio::test]
async fn empty_bases_still_merge_into_any_base() {
    let mut p = case_a_merging(false);
    p.repos[0].bases.clear();
    let (code, err, rec) = merge_in(p, 4501).await;
    assert_eq!(code, 200, "{err:?}");
    assert!(merge_was_sent(&rec));
}

#[tokio::test]
async fn a_head_outside_push_is_refused_unless_the_repository_opts_out() {
    // PR 4503: someone else's branch, feature/teammate, in the same repository.
    let (code, err, rec) = merge_in(case_a_merging(false), 4503).await;
    assert_eq!(code, 403, "{err:?}");
    let err = err.unwrap_or_default();
    assert!(err.contains("feature/teammate"), "{err}");
    assert!(err.contains("merge_any_head"), "names the way out: {err}");
    assert!(!merge_was_sent(&rec));

    let (code, err, rec) = merge_in(case_a_merging(true), 4503).await;
    assert_eq!(code, 200, "{err:?}");
    assert!(merge_was_sent(&rec));
}

#[tokio::test]
async fn a_head_in_a_fork_is_refused_even_with_a_branch_name_push_allows() {
    // PR 4504: sekimore/topic, but in attacker/awesome-lib. PR 4505: the fork is gone and the
    // upstream names no head repository at all.
    for n in [4504, 4505] {
        let (code, err, rec) = merge_in(case_a_merging(false), n).await;
        assert_eq!(code, 403, "#{n}: {err:?}");
        assert!(err.unwrap_or_default().contains("fork"), "#{n}");
        assert!(!merge_was_sent(&rec), "#{n}");

        let (code, err, rec) = merge_in(case_a_merging(true), n).await;
        assert_eq!(code, 200, "#{n} with merge_any_head: {err:?}");
        assert!(merge_was_sent(&rec), "#{n}");
    }
}

#[tokio::test]
async fn merging_a_fork_never_deletes_a_branch_of_the_same_name_here() {
    // PR 4508 comes from attacker/awesome-lib's `release`. With merge_any_head and
    // delete_merged_branch both on, the merge goes through and LibOrg's own `release` stays.
    let mut p = case_a_merging(true);
    p.repos[0].delete_merged_branch = true;
    let f = start_api(p, BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 4508,
        delete_branch: true,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert!(merge_was_sent(&rec));
    assert!(!rec.iter().any(|c| c.method == "DELETE"), "{rec:?}");
}

#[tokio::test]
async fn a_lookup_that_fails_refuses_the_merge() {
    // 4404 is not found, 4500 is an upstream error, 4507 names no head commit: none is merged.
    for n in [4404, 4500, 4507] {
        let (code, err, rec) = merge_in(case_a_merging(true), n).await;
        assert_ne!(code, 200, "#{n}: {err:?}");
        assert!(!merge_was_sent(&rec), "#{n}: {rec:?}");
    }
}

#[tokio::test]
async fn a_closed_pull_request_is_left_to_the_upstream_to_refuse() {
    // PR 4506 is already merged; its base and head pass, so the merge goes up as before and the
    // upstream's refusal comes back. Nothing is deleted after it.
    let mut p = case_a_merging(false);
    p.repos[0].delete_merged_branch = true;
    let f = start_api(p, BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 4506,
        delete_branch: true,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 502, "{:?}", resp.error);
    assert!(
        resp.error.unwrap_or_default().contains("not mergeable"),
        "the upstream's answer"
    );
    let rec = recorded(&f.recorder);
    assert!(merge_was_sent(&rec));
    assert!(!rec.iter().any(|c| c.method == "DELETE"));
}

#[tokio::test]
async fn merging_still_needs_pr_merge() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        method: "squash".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn reopening_rides_on_the_permission_that_closes() {
    for (path, grant) in [("/pr/reopen", "pr:close"), ("/issue/reopen", "issue:close")] {
        let f = start_api(project_case_a(&[grant]), BootstrapMode::Auto, true).await;
        let r = ApiRequest {
            number: 42,
            ..req("LibOrg/awesome-lib")
        };
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 200, "{path}: {:?}", resp.error);
        let rec = recorded(&f.recorder);
        // 0.2.15: an issue write looks the number up first, to learn whether it names a pull
        // request. /pr/reopen already knows what it is addressing and does not.
        let writes: Vec<_> = rec.iter().filter(|c| c.method == "PATCH").collect();
        assert_eq!(writes.len(), 1, "{path}");
        assert_eq!(writes[0].body["state"], "open", "{path}");
    }
}

#[tokio::test]
async fn reopening_is_refused_without_the_close_permission() {
    for (path, other) in [
        ("/pr/reopen", "pr:create"),
        ("/issue/reopen", "issue:create"),
    ] {
        let f = start_api(project_case_a(&[other]), BootstrapMode::Auto, true).await;
        let r = ApiRequest {
            number: 42,
            ..req("LibOrg/awesome-lib")
        };
        let (code, _) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path}");
        assert!(recorded(&f.recorder).is_empty(), "{path}");
    }
}

#[tokio::test]
async fn removing_a_label_and_an_assignee_is_the_permission_that_adds_them() {
    let f = start_api(
        project_case_a(&["issue:label", "issue:assign"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 47,
        labels: vec!["bug".into(), "p1".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/unlabel", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let r = ApiRequest {
        number: 47,
        assignees: vec!["bob".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/unassign", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let rec = recorded(&f.recorder);
    // GitHub removes one label per request, so two names are two calls.
    // 0.2.15: each write is preceded by the kind lookup, which is a GET on the issue itself
    let paths: Vec<&str> = rec
        .iter()
        .filter(|c| c.method != "GET")
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            "/api/v3/repos/LibOrg/awesome-lib/issues/47/labels/bug",
            "/api/v3/repos/LibOrg/awesome-lib/issues/47/labels/p1",
            "/api/v3/repos/LibOrg/awesome-lib/issues/47/assignees",
        ]
    );
    let writes: Vec<_> = rec.iter().filter(|c| c.method != "GET").collect();
    assert!(writes.iter().all(|c| c.method == "DELETE"));
    assert_eq!(writes[2].body["assignees"][0], "bob");
}

#[tokio::test]
async fn removing_a_label_needs_issue_label() {
    let f = start_api(project_case_a(&["issue:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 47,
        labels: vec!["bug".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/issue/unlabel", Some(&f.token), &r).await;
    assert_eq!(code, 403);

    let r = ApiRequest {
        number: 47,
        assignees: vec!["bob".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/issue/unassign", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn a_label_name_cannot_escape_the_repository_path() {
    // The label goes into the PATH, so it needs path_segment and not url_escape: `/` and `.` have
    // to be encoded or the URL parser resolves `..` and walks out of /repos/<owner>/<repo>/.
    let f = start_api(project_case_a(&["issue:label"]), BootstrapMode::Auto, true).await;
    for evil in [
        "../../../Other/Secret/issues/1/labels/x",
        "..%2f..%2fOther/Secret",
        "bug/../../../../Other/Secret",
        "../../../../user",
    ] {
        let r = ApiRequest {
            number: 47,
            labels: vec![evil.to_string()],
            ..req("LibOrg/awesome-lib")
        };
        let (_, _) = post(f.addr, "/issue/unlabel", Some(&f.token), &r).await;
        for call in recorded(&f.recorder) {
            // 0.2.15: the kind lookup (GET .../issues/47) happens first, so the prefix stops
            // at the issue. A label that resolved out of the repository still fails this.
            assert!(
                call.path
                    .starts_with("/api/v3/repos/LibOrg/awesome-lib/issues/47"),
                "label {evil:?} reached {} — outside the project",
                call.path
            );
        }
    }
    assert!(
        !recorded(&f.recorder).is_empty(),
        "the calls should have been made, just contained"
    );
}

#[tokio::test]
async fn updating_a_pull_request_rides_on_pr_create() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        title: "A better title".into(),
        body: "a better body".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/update", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].method, "PATCH");
    assert_eq!(rec[0].path, "/api/v3/repos/LibOrg/awesome-lib/pulls/42");
    assert_eq!(rec[0].body["title"], "A better title");
    assert_eq!(rec[0].body["body"], "a better body");
    // Nothing was said about the base, so nothing is sent about it.
    assert!(rec[0].body.get("base").is_none());
}

#[tokio::test]
async fn updating_a_pull_request_needs_pr_create() {
    let f = start_api(project_case_a(&["pr:comment"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        title: "A better title".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/pr/update", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn a_pull_request_cannot_be_retargeted_at_a_forbidden_base() {
    // LibOrg/awesome-lib allows only `main`, the same rule pr create is held to. Retargeting an
    // existing PR must not be the way around it.
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        base: "release".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/update", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    assert!(recorded(&f.recorder).is_empty());

    // The allowed base still goes through, and reaches upstream.
    let ok = ApiRequest {
        number: 42,
        base: "main".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/update", Some(&f.token), &ok).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].body["base"], "main");
}

/// #549: a glob in `bases` holds for `pr create` and for `pr update --base` alike, and `whoami`
/// prints the entries as written. The head is still held to `push`.
#[tokio::test]
async fn a_bases_glob_holds_for_pr_create_update_and_whoami() {
    let mut p = project_case_a(&["pr:create"]);
    for r in &mut p.repos {
        if r.full_name == "LibOrg/awesome-lib" {
            r.bases = vec!["main".into(), "feat/*".into()];
        }
    }
    let f = start_api(p, BootstrapMode::Auto, true).await;
    let pr = |head: &str, base: &str| ApiRequest {
        head: head.into(),
        base: base.into(),
        title: "t".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(
        f.addr,
        "/pr/create",
        Some(&f.token),
        &pr("sekimore/x", "feat/login"),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    for (head, base) in [
        ("sekimore/x", "feature/login"),
        ("sekimore/x", "feat"),
        ("sekimore/x", "Feat/login"),
        // the base's own namespace is no head
        ("feat/other", "feat/login"),
    ] {
        let (code, resp) = post(f.addr, "/pr/create", Some(&f.token), &pr(head, base)).await;
        assert_eq!(code, 403, "{head} -> {base}: {:?}", resp.error);
    }
    let update = |base: &str| ApiRequest {
        number: 42,
        base: base.into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/update", Some(&f.token), &update("feat/a/b")).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let (code, _) = post(f.addr, "/pr/update", Some(&f.token), &update("xfeat/a")).await;
    assert_eq!(code, 403);
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 2, "{rec:?}");
    assert_eq!(rec[0].body["base"], "feat/login");
    assert_eq!(rec[1].body["base"], "feat/a/b");

    let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &ApiRequest::default()).await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap();
    assert!(
        msg.lines().any(|l| l.trim() == "bases  main feat/*"),
        "{msg}"
    );
    assert!(
        msg.contains("refs/pr/<branch>   not available here"),
        "{msg}"
    );
}

#[tokio::test]
async fn pr_update_needs_something_to_change() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 42,
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/pr/update", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn editing_a_release_that_stays_a_draft_is_release_create() {
    // v2.0.0-draft is a draft in the mock. Editing its notes without publishing needs no more than
    // the permission that made it.
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v2.0.0-draft".into(),
        body: "rewritten notes".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    // A lookup to learn the draft state, then the edit itself.
    assert_eq!(rec.len(), 2);
    assert_eq!(rec[1].method, "PATCH");
    assert_eq!(rec[1].path, "/api/v3/repos/LibOrg/awesome-lib/releases/903");
    assert_eq!(rec[1].body["body"], "rewritten notes");
    assert!(rec[1].body.get("draft").is_none());
    assert!(resp.message.unwrap_or_default().starts_with("updated"));
}

#[tokio::test]
async fn publishing_a_draft_needs_release_publish() {
    // release:create made the draft; it must not also be what takes it out of draft, or --draft
    // would stop meaning anything.
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v2.0.0-draft".into(),
        set_draft: Some(false),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    // The lookup happened (it is what tells us this publishes); the edit did not.
    assert!(
        !recorded(&f.recorder).iter().any(|c| c.method == "PATCH"),
        "nothing should have been written"
    );

    let f = start_api(
        project_case_a(&["release:create", "release:publish"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    let patch = rec.iter().find(|c| c.method == "PATCH").expect("the edit");
    assert_eq!(patch.body["draft"], false);
    assert!(resp.message.unwrap_or_default().starts_with("published"));
}

#[tokio::test]
async fn release_publish_is_only_demanded_when_the_draft_really_flips() {
    // v1.0.0 is already published in the mock. Saying --draft false about it changes nothing, so it
    // is an edit, not a publish, and release:create is enough.
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v1.0.0".into(),
        set_draft: Some(false),
        title: "renamed".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    // Turning a published release back into a draft is also not a publish.
    let back = ApiRequest {
        tag: "v1.0.0".into(),
        set_draft: Some(true),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &back).await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

#[tokio::test]
async fn editing_a_release_needs_release_create_at_the_very_least() {
    // release:read can look at a release; it cannot change one.
    let f = start_api(project_case_a(&["release:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        tag: "v1.0.0".into(),
        title: "renamed".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn editing_a_release_that_does_not_exist_says_so() {
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v0.0.0-none".into(),
        title: "renamed".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    assert!(resp.error.unwrap_or_default().contains("v0.0.0-none"));
}

#[tokio::test]
async fn publishing_a_draft_the_workflow_made_falls_back_to_the_listing() {
    // GitHub's /releases/tags/ answers with published releases only, so the draft Release the
    // publish workflow leaves behind is invisible there and `release edit --draft false` used to
    // answer "no release for tag" about the one thing it exists to publish (#247).
    let f = start_api(
        project_case_a(&["release:create", "release:publish"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v3.0.0-workflow-draft".into(),
        set_draft: Some(false),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    // The by-tag lookup (404), then the listing that does see the draft, then the edit itself.
    assert_eq!(rec.len(), 3, "{rec:?}");
    assert!(
        rec[0]
            .path
            .starts_with("/api/v3/repos/LibOrg/awesome-lib/releases/tags/"),
        "{:?}",
        rec[0].path
    );
    assert_eq!(rec[1].method, "GET");
    assert_eq!(
        rec[1].path,
        "/api/v3/repos/LibOrg/awesome-lib/releases?per_page=100"
    );
    assert_eq!(rec[2].method, "PATCH");
    assert_eq!(rec[2].path, "/api/v3/repos/LibOrg/awesome-lib/releases/904");
    assert_eq!(rec[2].body["draft"], false);
    assert!(resp.message.unwrap_or_default().starts_with("published"));
}

#[tokio::test]
async fn a_draft_found_in_the_listing_still_needs_release_publish() {
    // The fallback is a second way to find the release, not a way around the boundary --draft
    // draws: release:create alone must not take it out of draft (#247).
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v3.0.0-workflow-draft".into(),
        set_draft: Some(false),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    assert!(
        !recorded(&f.recorder).iter().any(|c| c.method == "PATCH"),
        "nothing should have been written"
    );
}

#[tokio::test]
async fn a_tag_in_neither_the_by_tag_lookup_nor_the_listing_still_says_so() {
    // The fallback must not turn "no release for tag" into an upstream error, and must not invent
    // a release out of an unrelated entry in the listing (#247).
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "v0.0.0-none".into(),
        title: "renamed".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    assert!(resp
        .error
        .unwrap_or_default()
        .contains("no release for tag v0.0.0-none"));
    let rec = recorded(&f.recorder);
    // Both lookups were tried, and neither found it, so nothing was written.
    assert_eq!(rec.len(), 2, "{rec:?}");
    assert_eq!(
        rec[1].path,
        "/api/v3/repos/LibOrg/awesome-lib/releases?per_page=100"
    );
    assert!(!rec.iter().any(|c| c.method == "PATCH"));
}

#[tokio::test]
async fn an_agent_cannot_escape_its_repository_through_a_release_edit_tag() {
    let f = start_api(
        project_case_a(&["release:create"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        tag: "../../../Other/Secret/releases/1".into(),
        title: "renamed".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (_, _) = post(f.addr, "/release/edit", Some(&f.token), &r).await;
    for call in recorded(&f.recorder) {
        assert!(
            call.path.starts_with("/api/v3/repos/LibOrg/awesome-lib/"),
            "tag reached {} — outside the project",
            call.path
        );
    }
}

#[tokio::test]
async fn re_running_ci_is_its_own_permission() {
    // Reading a log and spending Actions minutes with the repository's secrets are not the same
    // authority, so ci:read must not carry ci:rerun.
    let f = start_api(project_case_a(&["ci:read"]), BootstrapMode::Auto, true).await;
    for path in ["/ci/rerun", "/ci/cancel"] {
        let r = ApiRequest {
            run_id: 1234,
            ..req("LibOrg/awesome-lib")
        };
        let (code, _) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path}");
    }
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn ci_rerun_picks_the_failed_jobs_unless_asked_for_all() {
    let f = start_api(project_case_a(&["ci:rerun"]), BootstrapMode::Auto, true).await;
    let failed = ApiRequest {
        run_id: 1234,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/ci/rerun", Some(&f.token), &failed).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let all = ApiRequest {
        run_id: 1234,
        all: true,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/ci/rerun", Some(&f.token), &all).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let cancel = ApiRequest {
        run_id: 1234,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/ci/cancel", Some(&f.token), &cancel).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let rec = recorded(&f.recorder);
    let paths: Vec<&str> = rec.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "/api/v3/repos/LibOrg/awesome-lib/actions/runs/1234/rerun-failed-jobs",
            "/api/v3/repos/LibOrg/awesome-lib/actions/runs/1234/rerun",
            "/api/v3/repos/LibOrg/awesome-lib/actions/runs/1234/cancel",
        ]
    );
}

#[tokio::test]
async fn ci_rerun_needs_a_run_id() {
    let f = start_api(project_case_a(&["ci:rerun"]), BootstrapMode::Auto, true).await;
    let r = req("LibOrg/awesome-lib");
    let (code, _) = post(f.addr, "/ci/rerun", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn the_new_operations_all_refuse_a_repository_outside_the_project() {
    let f = start_api(
        project_case_a(&[
            "pr:merge",
            "pr:close",
            "pr:create",
            "pr:resolve",
            "issue:close",
            "issue:label",
            "issue:assign",
            "release:create",
            "release:publish",
            "ci:rerun",
        ]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let cases: Vec<(&str, ApiRequest)> = vec![
        (
            "/pr/merge",
            ApiRequest {
                number: 1,
                ..req("Other/Secret")
            },
        ),
        (
            "/pr/resolve",
            ApiRequest {
                number: 1,
                thread_id: "PRRT_x".into(),
                ..req("Other/Secret")
            },
        ),
        (
            "/pr/reopen",
            ApiRequest {
                number: 1,
                ..req("Other/Secret")
            },
        ),
        (
            "/pr/update",
            ApiRequest {
                number: 1,
                title: "x".into(),
                ..req("Other/Secret")
            },
        ),
        (
            "/issue/reopen",
            ApiRequest {
                number: 1,
                ..req("Other/Secret")
            },
        ),
        (
            "/issue/unlabel",
            ApiRequest {
                number: 1,
                labels: vec!["bug".into()],
                ..req("Other/Secret")
            },
        ),
        (
            "/issue/unassign",
            ApiRequest {
                number: 1,
                assignees: vec!["bob".into()],
                ..req("Other/Secret")
            },
        ),
        (
            "/release/edit",
            ApiRequest {
                tag: "v1.0.0".into(),
                title: "x".into(),
                ..req("Other/Secret")
            },
        ),
        (
            "/ci/rerun",
            ApiRequest {
                run_id: 1,
                ..req("Other/Secret")
            },
        ),
        (
            "/ci/cancel",
            ApiRequest {
                run_id: 1,
                ..req("Other/Secret")
            },
        ),
    ];
    for (path, r) in cases {
        let (code, _) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(
            code, 403,
            "{path} should refuse a repository outside the project"
        );
    }
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn deleting_the_merged_branch_needs_the_operator_to_allow_it() {
    // `delete_merged_branch` is the operator's switch. The agent asking for --delete-branch is
    // necessary but not sufficient, and the merge must not happen behind a refusal either.
    let f = start_api(project_case_a(&["pr:merge"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 7,
        delete_branch: true,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    assert!(
        recorded(&f.recorder).is_empty(),
        "not even the merge should run"
    );

    // Without --delete-branch the same repository merges fine; only the deletion was refused. A
    // fresh fixture, so the recorder holds this request alone.
    let f = start_api(project_case_a(&["pr:merge"]), BootstrapMode::Auto, true).await;
    let plain = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/merge", Some(&f.token), &plain).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 2, "the lookup and the merge itself");
    assert_eq!(rec[1].method, "PUT");
}

/// A pull request's head is meant to be a branch that arrived through the relay — pushed to
/// `refs/for/<base>`, or to a branch `push` allows. GitHub also reads `owner:branch` as a
/// fork, which would put code the relay never saw onto a pull request against a repository
/// in the project; with `pr:merge` granted, it reaches main.
#[tokio::test]
async fn a_pull_request_cannot_be_opened_from_a_fork() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    for head in [
        "attacker/fork:payload",
        "attacker/fork:sekimore/topic", // the branch name alone is not enough
        "OtherOrg:sekimore/topic",
    ] {
        let mut r = req("LibOrg/awesome-lib");
        r.head = head.into();
        r.base = "main".into();
        r.title = "t".into();
        let (code, resp) = post(f.addr, "/pr/create", Some(&f.token), &r).await;
        assert_eq!(code, 403, "{head}");
        assert!(resp.error.unwrap_or_default().contains("head"), "{head}");
    }
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing must reach upstream"
    );
}

#[tokio::test]
async fn a_pull_request_head_has_to_be_a_branch_the_project_may_push_to() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    // Outside the sekimore/* namespace: the relay never put it there.
    for head in ["main", "develop", "feature/theirs"] {
        let mut r = req("LibOrg/awesome-lib");
        r.head = head.into();
        r.base = "main".into();
        r.title = "t".into();
        let (code, _) = post(f.addr, "/pr/create", Some(&f.token), &r).await;
        assert_eq!(code, 403, "{head}");
    }
    assert!(recorded(&f.recorder).is_empty());
}

#[tokio::test]
async fn the_ordinary_head_still_works() {
    // The check must not break the flow it exists to protect: push to sekimore/<topic>, then
    // open the PR from it.
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    for head in [
        "sekimore/topic",
        "sekimore/main-abcdef1",
        "LibOrg:sekimore/topic",
    ] {
        let mut r = req("LibOrg/awesome-lib");
        r.head = head.into();
        r.base = "main".into();
        r.title = "t".into();
        let (code, _) = post(f.addr, "/pr/create", Some(&f.token), &r).await;
        assert_eq!(code, 200, "{head}");
    }
}

/// `project add-item` takes an issue's node id and nothing handed one out, so an item could
/// join a board only in the same breath as being created — anything already filed could not
/// be put on a board at all.
#[tokio::test]
async fn a_view_carries_the_node_id_that_add_item_needs() {
    let f = start_api(
        project_case_a(&["issue:read", "pr:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;

    let r = ApiRequest {
        number: 47,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("issue view returns the object");
    assert_eq!(raw["node_id"], "I_kwDO47");

    let r = ApiRequest {
        number: 7,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/view", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("pr view returns the object");
    assert_eq!(raw["node_id"], "PR_kwDO7");
}

// ---- 0.2.15: naming a board by its number ----

#[tokio::test]
async fn a_board_can_be_named_by_its_number() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        board: Some(TEST_BOARD_NUMBER),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

#[tokio::test]
async fn the_number_selects_the_board_it_names() {
    // The whole point of keeping the mapping: with two boards, the id that goes upstream has to be
    // the one --board named. Accepting the request is not evidence that it picked the right one.
    let f = start_api_with_boards(
        project_case_a(&["project:read"]),
        BootstrapMode::Auto,
        true,
        vec![board(2, "PVT_two"), board(3, "PVT_three")],
    )
    .await;
    let r = ApiRequest {
        board: Some(3),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let sent = recorded(&f.recorder);
    let call = sent
        .iter()
        .find(|c| c.path.contains("graphql"))
        .expect("a graphql call should have been made");
    assert_eq!(
        call.body
            .pointer("/variables/project")
            .and_then(|v| v.as_str()),
        Some("PVT_three"),
        "--board 3 must resolve to the third board, not merely be accepted"
    );
}

#[tokio::test]
async fn a_number_that_is_not_a_declared_board_is_refused() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        board: Some(TEST_BOARD_NUMBER + 1),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    let msg = resp.error.unwrap_or_default();
    assert!(
        msg.contains(&format!("--board {TEST_BOARD_NUMBER}")),
        "the refusal should name the boards this project does have: {msg}"
    );
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing should reach upstream"
    );
}

#[tokio::test]
async fn a_single_board_is_the_default() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let (code, resp) = post(
        f.addr,
        "/project/list",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

#[tokio::test]
async fn with_several_boards_one_has_to_be_named() {
    let f = start_api_with_boards(
        project_case_a(&["project:read"]),
        BootstrapMode::Auto,
        true,
        vec![board(2, "PVT_two"), board(3, "PVT_three")],
    )
    .await;
    let (code, resp) = post(
        f.addr,
        "/project/list",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 400);
    let msg = resp.error.unwrap_or_default();
    assert!(
        msg.contains("--board 2") && msg.contains("--board 3"),
        "the caller should be told what it may name: {msg}"
    );
}

#[tokio::test]
async fn naming_a_board_two_ways_at_once_is_refused() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        board: Some(TEST_BOARD_NUMBER),
        project_id: TEST_BOARD.into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 400, "{:?}", resp.error);
}

#[tokio::test]
async fn a_node_id_outside_the_project_is_still_refused() {
    // The 0.2.7 check has to survive the rewrite: --board must not have opened a way past it.
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        project_id: "PVT_elsewhere".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing should reach upstream"
    );
}

#[tokio::test]
async fn list_carries_the_field_values() {
    // 0.2.15: without these a write could not be read back — update-item answered ok and the
    // board stayed invisible.
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        board: Some(TEST_BOARD_NUMBER),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let raw = resp.raw.expect("the listing");
    let status = raw
        .pointer("/data/node/items/nodes/0/fieldValues/nodes/1/name")
        .and_then(|v| v.as_str());
    assert_eq!(status, Some("Todo"), "field values should come back: {raw}");
    // #427: and which repository each item is in, since a board spans several
    let repo = raw
        .pointer("/data/node/items/nodes/0/content/repository/nameWithOwner")
        .and_then(|v| v.as_str());
    assert_eq!(repo, Some("LibOrg/awesome-lib"), "{raw}");
}

// ---- 0.2.15: a number reaches either kind, and the permission follows what it is ----
// GitHub serves pull requests from the issues endpoints. #8 in the mock is one; #47 is an issue.

#[tokio::test]
async fn closing_a_pull_request_is_refused_by_issue_close_alone() {
    // The whole of #52: a project that withheld pr:close deliberately found issue:close doing it.
    let f = start_api(project_case_a(&["issue:close"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 8,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/close", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    let msg = resp.error.unwrap_or_default();
    assert!(msg.contains("pr:close"), "should name pr:close: {msg}");
    assert!(
        !recorded(&f.recorder).iter().any(|c| c.method == "PATCH"),
        "the pull request must not be touched"
    );
}

#[tokio::test]
async fn closing_a_pull_request_works_with_pr_close() {
    // The case 0.2.13 could not reach: the proof has to be the pr one, and the lookup that decides
    // this cannot itself require issue:read, which is what stalled that attempt.
    let f = start_api(project_case_a(&["pr:close"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 8,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/close", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(recorded(&f.recorder).iter().any(|c| c.method == "PATCH"));
}

#[tokio::test]
async fn closing_an_issue_still_needs_issue_close() {
    // The converse: pr:close must not have become a way to close issues.
    let f = start_api(project_case_a(&["pr:close"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 47,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/close", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    let msg = resp.error.unwrap_or_default();
    assert!(
        msg.contains("issue:close"),
        "should name issue:close: {msg}"
    );
    assert!(!recorded(&f.recorder).iter().any(|c| c.method == "PATCH"));
}

#[tokio::test]
async fn neither_permission_asks_upstream_nothing() {
    // The lookup must not become a way for a caller with nothing to probe what a number is.
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    for path in [
        "/issue/close",
        "/issue/label",
        "/issue/assign",
        "/issue/comment",
    ] {
        let r = ApiRequest {
            number: 8,
            body: "x".into(),
            labels: vec!["bug".into()],
            assignees: vec!["bob".into()],
            ..req("LibOrg/awesome-lib")
        };
        let (code, _) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 403, "{path}");
    }
    assert!(
        recorded(&f.recorder).is_empty(),
        "a caller with neither permission learned nothing about the numbers"
    );
}

#[tokio::test]
async fn labelling_a_pull_request_needs_pr_label() {
    let f = start_api(project_case_a(&["issue:label"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 8,
        labels: vec!["bug".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/label", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap_or_default().contains("pr:label"));
    assert!(!recorded(&f.recorder).iter().any(|c| c.method == "POST"));
}

#[tokio::test]
async fn pr_label_can_be_granted_and_labels_a_pull_request() {
    // Resource::Pr gained Label and Assign so the capability stays expressible rather than being
    // removed: a project that wants its agent to label pull requests says pr:label.
    let f = start_api(project_case_a(&["pr:label"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 8,
        labels: vec!["bug".into()],
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/label", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(recorded(&f.recorder).iter().any(|c| c.method == "POST"));
}

#[tokio::test]
async fn commenting_on_a_pull_request_needs_pr_comment() {
    let f = start_api(
        project_case_a(&["issue:comment"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 8,
        body: "a note".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/comment", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap_or_default().contains("pr:comment"));
}

// ---- 0.2.15: correcting an issue ----

#[tokio::test]
async fn updating_an_issue_needs_issue_update() {
    // Not issue:create. An issue body is the change instruction, so a project can want issues
    // opened without wanting what a person wrote rewritable.
    let f = start_api(project_case_a(&["issue:create"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 47,
        body: "corrected".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/update", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap_or_default().contains("issue:update"));
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing should reach upstream"
    );
}

#[tokio::test]
async fn updating_an_issue_sends_only_what_was_given() {
    let f = start_api(project_case_a(&["issue:update"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 47,
        body: "corrected".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/update", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    let patch = rec
        .iter()
        .find(|c| c.method == "PATCH")
        .expect("the correction");
    assert_eq!(patch.body["body"], "corrected");
    // A title that was not given must not be sent: it would blank the existing one
    assert!(patch.body.get("title").is_none(), "{:?}", patch.body);
}

#[tokio::test]
async fn updating_a_pull_request_is_refused_and_names_pr_update() {
    // #8 is a pull request. pr update already edits one; a second way in under a different
    // permission is the shape #52 was about.
    let f = start_api(project_case_a(&["issue:update"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 8,
        title: "renamed".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/update", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    let msg = resp.error.unwrap_or_default();
    assert!(
        msg.contains("pr update"),
        "should point at pr update: {msg}"
    );
    assert!(
        !recorded(&f.recorder).iter().any(|c| c.method == "PATCH"),
        "the pull request must not be touched"
    );
}

#[tokio::test]
async fn updating_needs_a_title_or_a_body() {
    let f = start_api(project_case_a(&["issue:update"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 47,
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/issue/update", Some(&f.token), &r).await;
    assert_eq!(code, 400);
}

#[tokio::test]
async fn updating_an_issue_outside_the_project_is_refused() {
    let f = start_api(project_case_a(&["issue:update"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        number: 47,
        body: "corrected".into(),
        ..req("Other/Secret")
    };
    let (code, _) = post(f.addr, "/issue/update", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(recorded(&f.recorder).is_empty());
}

/// #99: resolving a declared board to its node id needs the upstream API token, and since 0.2.19
/// that token lives in the secret store, which starts locked. Doing it at start-up meant every
/// board failed to resolve and stayed refused for the life of the process — unlocking afterwards
/// never revisited it, and the denial claimed no board had been configured.
#[tokio::test]
async fn a_declared_board_is_resolved_on_first_use_not_at_start_up() {
    let f = start_api_full(
        project_case_a(&["project:read"]),
        BootstrapMode::Auto,
        true,
        vec![],
        Some(vec![sekimore_relay::config::BoardRef {
            org: None,
            user: Some("Amakata".into()),
            number: 2,
            permissions: None,
            upstream: None,
            comment: None,
        }]),
    )
    .await;

    // Nothing resolved anything at start-up, so the first request is what does it.
    let r = ApiRequest {
        board: Some(2),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);

    let sent = recorded(&f.recorder);
    assert!(
        sent.iter().any(|c| c
            .body
            .to_string()
            .contains("projectV2(number:$number){ id }")),
        "the board was never resolved; the id must have come from somewhere it should not"
    );
    assert!(
        sent.iter()
            .any(|c| c.body.to_string().contains("PVT_board2")),
        "the resolved id did not reach the upstream call"
    );
}

/// The other half of #99: a board that could not be resolved must not be remembered as refused.
/// Unlocking or logging in is meant to fix it without a restart.
#[tokio::test]
async fn a_board_that_could_not_be_resolved_is_tried_again() {
    let f = start_api_full(
        project_case_a(&["project:read"]),
        BootstrapMode::Auto,
        // No upstream token yet: the resolve call cannot authenticate
        false,
        vec![],
        Some(vec![amakata_board_2()]),
    )
    .await;
    let r = ApiRequest {
        board: Some(2),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    let msg = resp.error.unwrap_or_default();
    // #479: what the lookup answered — no token, so a login — not a guess at a locked store
    assert!(
        msg.contains("no upstream token") && msg.contains("sgw login"),
        "a declared board that would not resolve must not read as one that was never configured: {msg}"
    );

    // The token arrives (the operator logged in). The same request has to work now — the
    // failure must not have been cached.
    f.tokens
        .save("upstream.test", "gho_test", "repo")
        .await
        .unwrap();
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(
        code, 200,
        "a failed resolve was remembered: {:?}",
        resp.error
    );
}

fn amakata_board_2() -> sekimore_relay::config::BoardRef {
    sekimore_relay::config::BoardRef {
        org: None,
        user: Some("Amakata".into()),
        number: 2,
        permissions: None,
        upstream: None,
        comment: None,
    }
}

/// #479: the store was unlocked and the token in it was one GitHub no longer accepted. The denial
/// said "a locked secret store is the usual reason … sgw unlock", which does nothing; what the
/// lookup answered — a 401 — is what the agent has to pass on, with the command that fixes it.
/// Runs over both transports (`SEKIMORE_TEST_FORGE=socket` for the sidecar).
#[tokio::test]
async fn a_board_whose_lookup_got_401_names_sgw_login_not_sgw_unlock() {
    let f = start_api_full(
        project_case_a(&["project:read"]),
        BootstrapMode::Auto,
        false,
        vec![],
        Some(vec![amakata_board_2()]),
    )
    .await;
    f.tokens
        .save("upstream.test", REVOKED_TOKEN, "repo")
        .await
        .unwrap();
    let r = ApiRequest {
        board: Some(2),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    let msg = resp.error.unwrap_or_default();
    assert!(msg.contains("users/Amakata/projects/2"), "{msg}");
    assert!(
        msg.contains("HTTP 401 (Bad credentials)"),
        "GitHub's own words: {msg}"
    );
    assert!(msg.ends_with("Ask a human to run: sgw login"), "{msg}");
    assert!(!msg.contains("sgw unlock"), "{msg}");
    assert!(
        !msg.contains(REVOKED_TOKEN),
        "the token never appears: {msg}"
    );
    let audit = std::fs::read_to_string(&f.audit_path).unwrap();
    assert!(!audit.contains(REVOKED_TOKEN), "nor in the audit");
}

/// #479: the same denial with the store locked still says `sgw unlock` — from the store's own
/// answer, not a guess.
#[tokio::test]
async fn a_board_whose_lookup_found_the_store_locked_names_sgw_unlock() {
    let f = start_api_full(
        project_case_a(&["project:read"]),
        BootstrapMode::Auto,
        true,
        vec![],
        Some(vec![amakata_board_2()]),
    )
    .await;
    f.tokens.lock_for_test().await;
    let r = ApiRequest {
        board: Some(2),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    let msg = resp.error.unwrap_or_default();
    assert!(msg.contains("the secret store is locked"), "{msg}");
    assert!(msg.ends_with("Ask a human to run: sgw unlock"), "{msg}");
    assert!(!msg.contains("sgw login"), "{msg}");
}

/// #479: an upstream 401 on any call — not only a board lookup — reaches the agent with GitHub's
/// message on one line and the command a human runs.
#[tokio::test]
async fn an_upstream_401_on_a_call_tells_the_agent_who_can_fix_it() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, false).await;
    f.tokens
        .save("upstream.test", REVOKED_TOKEN, "repo")
        .await
        .unwrap();
    let (code, resp) = post(
        f.addr,
        "/pr/list",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 502, "{:?}", resp.error);
    let msg = resp.error.unwrap_or_default();
    assert!(msg.contains("HTTP 401 (Bad credentials)"), "{msg}");
    assert!(
        msg.ends_with(sekimore_relay::github::TOKEN_REJECTED),
        "{msg}"
    );
    assert!(!msg.contains('\n'), "{msg}");
}

// ---- #277: per-board permissions ----

/// Two boards on one project: board 3 adds project:update_item, board 2 takes project:read away.
fn project_with_board_deltas() -> sekimore_relay::policy::Project {
    project_case_a(&["project:read"])
        .with_board("users/tester/projects/2", &[], &["project:read"])
        .with_board("users/tester/projects/3", &["project:update_item"], &[])
}

#[tokio::test]
async fn a_board_may_allow_more_than_the_project_and_the_other_board_does_not_get_it() {
    let f = start_api_with_boards(
        project_with_board_deltas(),
        BootstrapMode::Auto,
        true,
        vec![board(2, "PVT_two"), board(3, "PVT_three")],
    )
    .await;
    let update = |n: u32| ApiRequest {
        board: Some(n),
        item_id: "PVTI_1".into(),
        field_id: "PVTSSF_1".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/update-item", Some(&f.token), &update(3)).await;
    assert_eq!(code, 200, "board 3 allows it: {:?}", resp.error);
    assert!(
        recorded(&f.recorder)
            .iter()
            .any(|c| c.path.contains("graphql")),
        "the update reached upstream"
    );
    // the adversarial case is the other declared board, not a foreign one
    let (code, resp) = post(f.addr, "/project/update-item", Some(&f.token), &update(2)).await;
    assert_eq!(code, 403);
    let msg = resp.error.unwrap_or_default();
    assert!(
        msg.contains("users/tester/projects/2") && msg.contains("project:update_item"),
        "the refusal names the board and the key: {msg}"
    );
    assert_eq!(
        recorded(&f.recorder)
            .iter()
            .filter(|c| c.path.contains("graphql"))
            .count(),
        1,
        "nothing more reached upstream"
    );
}

#[tokio::test]
async fn a_board_deny_beats_the_project_wide_allow_by_number_and_by_id() {
    let f = start_api_with_boards(
        project_with_board_deltas(),
        BootstrapMode::Auto,
        true,
        vec![board(2, "PVT_two"), board(3, "PVT_three")],
    )
    .await;
    let by_number = ApiRequest {
        board: Some(2),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &by_number).await;
    assert_eq!(code, 403, "{:?}", resp.error);
    assert!(
        resp.error
            .unwrap_or_default()
            .contains("users/tester/projects/2"),
        "names the board"
    );
    // --project-id takes the same gate as --board
    let by_id = ApiRequest {
        project_id: "PVT_two".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, _) = post(f.addr, "/project/list", Some(&f.token), &by_id).await;
    assert_eq!(code, 403);
    assert!(recorded(&f.recorder).is_empty(), "nothing reached upstream");
    let other = ApiRequest {
        board: Some(3),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &other).await;
    assert_eq!(code, 200, "{:?}", resp.error);
}

#[tokio::test]
async fn a_key_no_layer_grants_is_refused_before_any_board_is_named() {
    // project:add_item is granted nowhere: the refusal is about the permission, and says nothing
    // about boards (the_permission_is_checked_before_the_board, kept)
    let f = start_api_with_boards(
        project_with_board_deltas(),
        BootstrapMode::Auto,
        true,
        vec![board(2, "PVT_two"), board(3, "PVT_three")],
    )
    .await;
    let r = ApiRequest {
        board: Some(3),
        content_id: "I_1".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/add-item", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    let msg = resp.error.unwrap_or_default();
    assert!(msg.contains("project:add_item"), "{msg}");
    assert!(!msg.contains("projects/"), "no board is named: {msg}");
}

#[tokio::test]
async fn whoami_lists_each_board_with_its_delta() {
    let f = start_api_full(
        project_with_board_deltas(),
        BootstrapMode::Auto,
        true,
        vec![board(2, "PVT_two"), board(3, "PVT_three")],
        Some(vec![
            sekimore_relay::config::BoardRef {
                org: None,
                user: Some("tester".into()),
                number: 2,
                permissions: None,
                upstream: None,
                comment: None,
            },
            sekimore_relay::config::BoardRef {
                org: None,
                user: Some("tester".into()),
                number: 3,
                permissions: None,
                upstream: None,
                // #350: said after the delta, so the line above still reads the same
                comment: Some(" the release board ".into()),
            },
        ]),
    )
    .await;
    let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &ApiRequest::default()).await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap_or_default();
    assert!(msg.contains("boards (--board <number>"), "{msg}");
    assert!(
        msg.lines()
            .any(|l| l.trim() == "users/tester/projects/2 -project:read"),
        "a board without a comment ends at its delta: {msg}"
    );
    assert!(
        msg.lines()
            .any(|l| l.trim() == "users/tester/projects/3 +project:update_item — the release board"),
        "{msg}"
    );
}

/// #588: the board lines are what a Projects call is allowed, decided on the repository it
/// resolves to — the first when it names none, here a read-only one — and say which that is.
/// Each key shown is exactly what `authorize` and `authorize_board` allow there.
#[tokio::test]
async fn whoami_board_lines_follow_the_repository_a_call_is_decided_on() {
    let p = Project::new("ro-first")
        .with_repo("VendorOrg/reference-impl", Mode::ReadOnly, &[])
        .with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &["main"])
        .grant("project:read")
        .grant("project:add_item")
        .with_board("users/tester/projects/3", &["project:update_item"], &[]);
    let expected = p.clone();
    let declared = |n: u32| sekimore_relay::config::BoardRef {
        org: None,
        user: Some("tester".into()),
        number: n,
        permissions: None,
        upstream: None,
        comment: None,
    };
    let f = start_api_full(
        p,
        BootstrapMode::Auto,
        true,
        vec![board(2, "PVT_two"), board(3, "PVT_three")],
        Some(vec![declared(2), declared(3)]),
    )
    .await;
    let project: Vec<String> = ["project:add_item", "project:read"]
        .map(String::from)
        .to_vec();
    for (named, anchor, header) in [
        (
            "",
            "VendorOrg/reference-impl",
            "boards (--board <number>; a call is decided on VendorOrg/reference-impl (read-only), the first repo, as a call without --repo is; a line's +/- adds or removes):",
        ),
        (
            "LibOrg/awesome-lib",
            "LibOrg/awesome-lib",
            "boards (--board <number>; a call is decided on LibOrg/awesome-lib (read-write), the repo --repo / SEKIMORE_REPO names; another --repo can change these lines; a line's +/- adds or removes):",
        ),
    ] {
        let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &req(named)).await;
        assert_eq!(code, 200);
        let msg = resp.message.unwrap_or_default();
        assert!(msg.lines().any(|l| l == header), "{header}\n{msg}");
        for label in ["users/tester/projects/2", "users/tester/projects/3"] {
            let line = msg
                .lines()
                .map(str::trim)
                .find(|l| l.split(' ').next() == Some(label))
                .unwrap_or_else(|| panic!("{label} not in {msg}"));
            let mut shown = project.clone();
            for word in line.split(' ').skip(1) {
                if let Some(k) = word.strip_prefix('+') {
                    shown.push(k.to_string());
                } else if let Some(k) = word.strip_prefix('-') {
                    shown.retain(|s| s != k);
                }
            }
            shown.sort();
            let allowed: Vec<String> = sekimore_relay::policy::all_permission_keys()
                .into_iter()
                .filter(|k| k.starts_with("project:"))
                .filter(|k| {
                    let (res, act) = sekimore_relay::policy::parse_permission(k).unwrap();
                    expected
                        .authorize(anchor, res, act)
                        .is_ok_and(|a| expected.authorize_board(&a, label).is_ok())
                })
                .collect();
            assert_eq!(shown, allowed, "{named:?} {line}\n{msg}");
        }
    }
    let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &req("")).await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap_or_default();
    assert!(
        msg.lines()
            .any(|l| l.trim() == "users/tester/projects/2 -project:add_item"),
        "{msg}"
    );
    // and the decision agrees: an add without --repo is refused on the read-only first repo
    let add = ApiRequest {
        board: Some(2),
        content_id: "I_1".into(),
        ..req("")
    };
    let (code, resp) = post(f.addr, "/project/add-item", Some(&f.token), &add).await;
    assert_eq!(code, 403);
    assert!(
        resp.error.unwrap_or_default().contains("read-only"),
        "refused for the anchor's mode"
    );
    // a name outside the project is refused before whoami answers, as any call naming it is
    let (code, _) = post(f.addr, "/whoami", Some(&f.token), &req("Else/where")).await;
    assert_eq!(code, 403);
}

// ---- #291: a board on another upstream ----

/// A board declared with `upstream: ghe.example.com` is resolved there and asked there, whatever
/// `--repo` / `SEKIMORE_REPO` name (the anchor repository lives on github.com here). Before,
/// the GraphQL call went to the anchor's upstream with the GHE's node id, and github.com
/// answered "could not resolve to a node".
#[tokio::test]
async fn a_board_on_another_upstream_is_asked_there_whatever_repo_names() {
    let f = start_api_full(
        project_case_a(&["project:read"]),
        BootstrapMode::Auto,
        true,
        vec![],
        Some(vec![sekimore_relay::config::BoardRef {
            org: Some("acme".into()),
            user: None,
            number: 1,
            permissions: None,
            upstream: Some("ghe.example.com".into()),
            comment: None,
        }]),
    )
    .await;
    let r = ApiRequest {
        board: Some(1),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let ghe = recorded(&f.ghe_recorder);
    assert!(
        ghe.iter().any(|c| c
            .body
            .to_string()
            .contains("projectV2(number:$number){ id }")),
        "the board is resolved on its own upstream"
    );
    assert!(
        ghe.iter()
            .any(|c| c.body.to_string().contains("PVT_board2")),
        "and listed there: {ghe:?}"
    );
    assert!(
        recorded(&f.recorder)
            .iter()
            .all(|c| !c.path.contains("graphql")),
        "nothing about the board reaches the anchor repository's upstream: {:?}",
        recorded(&f.recorder)
    );
    // whoami says where the board lives
    let (code, resp) = post(f.addr, "/whoami", Some(&f.token), &ApiRequest::default()).await;
    assert_eq!(code, 200);
    let msg = resp.message.unwrap_or_default();
    assert!(
        msg.contains("orgs/acme/projects/1 (on ghe.example.com)"),
        "{msg}"
    );
}

/// #339: the dev container reports its user's uid for the signing socket. A missing uid is refused;
/// a gateway that offers no signing key says so and changes nothing, for root too (#881).
#[tokio::test]
async fn signing_owner_takes_the_dev_users_uid() {
    let f = start_api(project_case_a(&[]), BootstrapMode::Auto, true).await;
    let (code, _) = post(
        f.addr,
        "/signing/owner",
        Some(&f.token),
        &ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 400, "a uid is required");
    let root = ApiRequest {
        uid: Some(0),
        ..Default::default()
    };
    let (code, resp) = post(f.addr, "/signing/owner", Some(&f.token), &root).await;
    // #881: root is not refused: the state still comes back (the owner is left alone)
    assert_eq!(code, 200, "{resp:?}");
    assert_eq!(resp.signing.as_ref().map(|s| s.state.as_str()), Some("off"));
    let dev = ApiRequest {
        uid: Some(501),
        ..Default::default()
    };
    let (code, resp) = post(f.addr, "/signing/owner", Some(&f.token), &dev).await;
    assert_eq!(code, 200, "{resp:?}");
    // #881: and the state, which dev's setup reads to say nothing of an owner
    assert_eq!(resp.signing.as_ref().map(|s| s.state.as_str()), Some("off"));
    assert!(resp.message.unwrap_or_default().contains("no signing key"));
    let (code, _) = post(f.addr, "/signing/owner", None, &dev).await;
    assert_eq!(code, 401, "a project token is still required");
    assert!(recorded(&f.recorder).is_empty(), "nothing reaches upstream");
}

fn task_req(number: u64) -> ApiRequest {
    ApiRequest {
        number,
        ..req("LibOrg/awesome-lib")
    }
}

fn patches(f: &ApiFixture) -> Vec<common::Recorded> {
    recorded(&f.recorder)
        .into_iter()
        .filter(|r| r.method == "PATCH")
        .collect()
}

/// #345: the boxes are listed with the id `check --id` takes; a fenced or inline `[ ]` is not one.
#[tokio::test]
async fn tasks_lists_the_boxes_with_their_ids() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let (code, resp) = post(f.addr, "/issue/tasks", Some(&f.token), &task_req(60)).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let msg = resp.message.unwrap_or_default();
    assert_eq!(msg.lines().count(), 4, "{msg}");
    assert!(
        msg.contains("[x] push image") && msg.contains("(Deploy › Production)"),
        "{msg}"
    );
    assert!(patches(&f).is_empty());
}

/// Ticking flips the one mark, writes nothing else, and is audited with the item's text.
#[tokio::test]
async fn check_flips_one_box_and_nothing_else() {
    let f = start_api(project_case_a(&["issue:check"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        task_match: "build".into(),
        ..task_req(60)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let p = patches(&f);
    assert_eq!(p.len(), 1, "one write");
    assert!(p[0].path.ends_with("/issues/60"), "{}", p[0].path);
    let written = p[0].body["body"].as_str().unwrap();
    assert_eq!(
        written,
        common::TASK_BODY.replace("- [ ] build", "- [x] build")
    );
    let audit = std::fs::read_to_string(&f.audit_path).unwrap();
    assert!(
        audit.contains("task_checked") && audit.contains("\"item\":\"build\""),
        "{audit}"
    );
}

/// Two items with the same text are refused with both listed, and narrowed by the parent.
#[tokio::test]
async fn an_ambiguous_match_is_refused_and_narrowed_by_parent() {
    let f = start_api(project_case_a(&["issue:check"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        task_match: "smoke".into(),
        ..task_req(60)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    let e = resp.error.unwrap_or_default();
    assert!(
        e.contains("2 items") && e.contains("--parent") && e.contains("Staging"),
        "{e}"
    );
    assert!(patches(&f).is_empty());
    let r = ApiRequest {
        task_match: "smoke".into(),
        parent: "production".into(),
        ..task_req(60)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let written = patches(&f)[0].body["body"].as_str().unwrap().to_string();
    assert!(
        written.contains("- Production\n  - [x] smoke test"),
        "{written}"
    );
    assert!(
        written.contains("- Staging\n  - [ ] smoke test"),
        "{written}"
    );
}

/// The number decides the key: a pull request's box needs pr:check, whichever command was typed.
#[tokio::test]
async fn a_pull_requests_box_needs_pr_check() {
    let f = start_api(project_case_a(&["issue:check"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        task_match: "tests".into(),
        ..task_req(61)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(resp.error.unwrap_or_default().contains("pr:check"));
    assert!(patches(&f).is_empty());
}

/// Someone else's comment is in scope; a comment on another number is not.
#[tokio::test]
async fn a_box_in_someone_elses_comment_on_this_number_is_ticked() {
    let f = start_api(project_case_a(&["issue:check"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        task_match: "diff".into(),
        comment_id: 700,
        ..task_req(60)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let p = patches(&f);
    assert!(p[0].path.ends_with("/issues/comments/700"), "{}", p[0].path);
    assert_eq!(
        p[0].body["body"].as_str().unwrap(),
        "Reviewer checklist:\n- [x] read the diff\n"
    );
    let r = ApiRequest {
        task_match: "elsewhere".into(),
        comment_id: 701,
        ..task_req(60)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp);
    assert!(resp.error.unwrap_or_default().contains("not on #60"));
    assert_eq!(patches(&f).len(), 1, "nothing more was written");
}

/// A box already in the asked state is left alone; unticking takes the same key.
#[tokio::test]
async fn an_already_ticked_box_is_not_written_and_uncheck_works() {
    let f = start_api(project_case_a(&["issue:check"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        task_match: "push".into(),
        ..task_req(60)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 200);
    assert!(resp.message.unwrap_or_default().starts_with("already [x]"));
    assert!(patches(&f).is_empty());
    let r = ApiRequest {
        task_match: "push".into(),
        uncheck: true,
        ..task_req(60)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(patches(&f)[0].body["body"]
        .as_str()
        .unwrap()
        .contains("- [ ] push image"));
}

/// A text a person edited between the read and the write is not overwritten.
#[tokio::test]
async fn a_text_edited_meanwhile_is_not_overwritten() {
    let f = start_api(project_case_a(&["issue:check"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        task_match: "ship".into(),
        ..task_req(62)
    };
    let (code, resp) = post(f.addr, "/issue/check", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{:?}", resp);
    assert!(resp.error.unwrap_or_default().contains("changed while"));
    assert!(patches(&f).is_empty());
}

fn board_items(resp: &sekimore_relay::api::types::ApiResponse) -> Vec<String> {
    resp.raw
        .as_ref()
        .and_then(|r| r.pointer("/data/node/items/nodes"))
        .and_then(|n| n.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.get("id").and_then(|v| v.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// #344: a board past one page is read on with the cursor the page ends at, and `--all` reads
/// every page into one answer whose cursor says nothing is left.
#[tokio::test]
async fn a_board_past_one_page_is_read_on() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let page = |first: u32, after: &str, all: bool| ApiRequest {
        board: Some(TEST_BOARD_NUMBER),
        first,
        after: after.into(),
        all,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &page(2, "", false)).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(board_items(&resp), vec!["PVTI_p1", "PVTI_p2"]);
    let cursor = resp
        .raw
        .as_ref()
        .and_then(|r| r.pointer("/data/node/items/pageInfo/endCursor"))
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    let (code, resp) = post(
        f.addr,
        "/project/list",
        Some(&f.token),
        &page(2, &cursor, false),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        board_items(&resp),
        vec!["PVTI_p3"],
        "the page after the cursor"
    );

    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &page(0, "", true)).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(board_items(&resp), vec!["PVTI_p1", "PVTI_p2", "PVTI_p3"]);
    let more = resp
        .raw
        .as_ref()
        .and_then(|r| r.pointer("/data/node/items/pageInfo/hasNextPage"))
        .and_then(|v| v.as_bool());
    assert_eq!(more, Some(false), "nothing is left after --all");
}

/// #344: more than a page used to fall back to 20 without a word, which read as a board of 20.
#[tokio::test]
async fn a_page_larger_than_github_allows_is_refused_not_shrunk() {
    let f = start_api(project_case_a(&["project:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        board: Some(TEST_BOARD_NUMBER),
        first: 101,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/project/list", Some(&f.token), &r).await;
    assert_eq!(code, 400);
    let e = resp.error.unwrap_or_default();
    assert!(e.contains("at most 100") && e.contains("--all"), "{e}");
    assert!(
        recorded(&f.recorder).is_empty(),
        "refused before asking upstream"
    );
}

/// #479: `check`'s question to the upstream, over HTTP: the stored token accepted (as whom),
/// refused (401), or no answer at all — which is "not checked", never "rejected".
#[tokio::test]
async fn the_token_check_tells_accepted_rejected_and_unreachable_apart() {
    use sekimore_relay::cli::operator::TokenAcceptance;
    use sekimore_relay::github::upstream_token::UpstreamTokenStore;
    use sekimore_relay::github::GitHub;
    let dir = tempfile::tempdir().unwrap();
    let (api, _) = mock_github().await;
    let ask = |base: url::Url, token: &'static str| {
        let store = std::sync::Arc::new(UpstreamTokenStore::in_memory(
            "upstream.test",
            &dir.path().join("t"),
        ));
        async move {
            store.save("upstream.test", token, "repo").await.unwrap();
            let graphql = base.join("graphql").unwrap();
            let gh = GitHub::new(
                base,
                graphql,
                reqwest::Client::builder().no_proxy().build().unwrap(),
                store,
                std::sync::Arc::new(sekimore_relay::audit::Audit::disabled()),
            );
            TokenAcceptance::from_whoami(gh.whoami().await)
        }
    };
    assert_eq!(
        ask(api.clone(), "gho_test").await,
        TokenAcceptance::Accepted("agent-bot".into())
    );
    assert_eq!(ask(api, REVOKED_TOKEN).await, TokenAcceptance::Rejected);
    // Nothing listens there: no answer, so no verdict
    let (_held, closed) = refusing_port();
    let unreachable = url::Url::parse(&format!("http://{closed}/api/v3")).unwrap();
    match ask(unreachable, "gho_test").await {
        TokenAcceptance::NotChecked(why) => {
            assert!(why.contains("upstream request failed"), "{why}");
            assert!(!why.contains("gho_test"), "the token never appears: {why}");
        }
        other => panic!("{other:?}"),
    }
}
