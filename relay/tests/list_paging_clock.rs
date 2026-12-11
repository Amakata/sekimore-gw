//! #827: a request's clock running out. Its own test binary, because the clock is shortened
//! for the whole process (`SEKIMORE_TEST_WALK_TIME_MS`, a test hook).
//!
//! `Slow/…` repositories answer 300 ms late, so a clock of 500 ms is spent by two pages.

mod common;

use common::*;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::policy::{Mode, Project};

/// `pr list --milestone` looks the milestone up first, on the same clock as the listing. When
/// the lookup takes it all, the listing has read nothing: that is said, and never printed as
/// "no open pull requests".
#[tokio::test]
async fn a_pr_list_whose_clock_the_milestone_lookup_spent_says_so() {
    std::env::set_var("SEKIMORE_TEST_WALK_TIME_MS", "500");
    for sidecar in [false, true] {
        let forge = if sidecar {
            Forge::Sidecar
        } else {
            Forge::BuiltIn
        };
        let project = Project::new("clock")
            .with_repo("Slow/n150", Mode::ReadWrite, &["main"])
            .grant("pr:read");
        let f = start_api_on(project, BootstrapMode::Auto, true, vec![], None, forge).await;
        let cli = agent_cli(&f).await;
        // m150 is on the second page of milestones: 600 ms, past the 500 ms clock
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "--repo",
                "Slow/n150",
                "github",
                "pr",
                "list",
                "--milestone",
                "m150",
            ],
        )
        .await;
        assert_eq!(code, 1, "{out}");
        assert!(!out.contains("no open pull requests"), "{out}");
        assert!(err.contains("ran out before any was read"), "{err}");
        // the lookup found it, and no listing page was asked for
        let rec = recorded(&f.recorder);
        assert_eq!(
            rec.iter()
                .filter(|c| c.path.contains("/milestones"))
                .count(),
            2,
            "{rec:?}"
        );
        assert!(!rec.iter().any(|c| c.path.contains("graphql")), "{rec:?}");
    }
}
