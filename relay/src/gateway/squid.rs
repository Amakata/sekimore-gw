//! Squid's management (`src/proxy_manager.py`, the proxy part of `src/orchestrator.py`, and the
//! control-socket client of `src/secret_store.py`), moved to Rust beside the Python and held to it
//! by the equivalence harness (0.3.0 plan, "α6"; Issue #531). Not yet run by anything.
//!
//! Work in progress: so far only the template's filling (`pyformat`, Python's `str.format`).

pub mod pyformat;
