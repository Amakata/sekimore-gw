//! sekimore-relay — a relay that mediates an AI agent's git / GitHub API operations under per-project policy.
//!
//! See `relay/README.md` for the module layout.

pub mod agent_setup;
pub mod api;
pub mod audit;
pub mod cli;
pub mod config;
pub mod config_diff;
pub mod forge;
pub mod fsutil;
pub mod gateway;
pub mod git;
pub mod github;
#[cfg(feature = "host")]
pub mod host;
pub mod i18n;
pub mod netutil;
pub mod passthrough;
pub mod paths;
pub mod pktline;
pub mod policy;
pub mod proxy_credential;
pub mod redact;
pub mod settings;
pub mod ssh;
pub mod store;
pub mod tasks;
pub mod tokens;
pub mod vars;
pub mod version;
pub mod webui;
