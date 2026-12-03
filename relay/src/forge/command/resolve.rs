//! #717: a target whose settings name something by other than its id (a Confluence page tree by
//! its title) has it resolved by its built-in before the gateway makes a rule from it.
//!
//! The sidecar is asked on the target's first call after the gateway starts (`POST /resolve`).
//! An answer in which every name resolved is kept until the gateway stops; one with a name left
//! unresolved is used for that call only, and asked again on the next. A call that fails is the
//! call's error: nothing is assumed.

use hyper::StatusCode;
use serde_json::{Map, Value};

use super::{CommandRequest, CommandSidecar};
use crate::api::ApiError;
use crate::audit::Actor;
use crate::forge::builtin::Resolved;
use crate::forge::target::WireTarget;
use crate::paths;
use crate::policy::ServiceTarget;

impl CommandSidecar {
    /// The settings `t`'s rule and calls are made from: as written, or resolved.
    pub(super) async fn settings_of(
        &self,
        t: &ServiceTarget,
        project: &str,
    ) -> Result<Map<String, Value>, ApiError> {
        if !self.builtin.is_some_and(|k| k.resolves(&t.settings)) {
            return Ok(t.settings.clone());
        }
        if let Some(s) = self.resolved.lock().await.get(&t.name) {
            return Ok(s.clone());
        }
        let body = CommandRequest {
            command: String::new(),
            permission: String::new(),
            project: project.to_string(),
            args: Map::new(),
            credentials: self.credentials()?,
            target: Some(WireTarget {
                name: t.name.clone(),
                settings: t.settings.clone(),
            }),
            service: self.service.clone(),
            targets: Vec::new(),
        };
        let bytes = serde_json::to_vec(&body).map_err(|e| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("encode a request for the {} sidecar: {e}", self.name),
        })?;
        let reply = self.post("/resolve", &bytes, "resolve").await?;
        let r: Resolved = reply
            .data
            .and_then(|d| serde_json::from_value(d).ok())
            .filter(|r: &Resolved| only_resolved(&t.settings, &r.settings))
            .ok_or_else(|| ApiError {
                status: StatusCode::BAD_GATEWAY,
                message: format!(
                    "the {} sidecar's answer to /resolve for the target {} is not the target's settings with names resolved, so nothing was done",
                    self.name, t.name
                ),
            })?;
        let said = r.said.join(", ");
        let unresolved = r.unresolved.join("; ");
        let mut fields = vec![("sidecar", self.name.as_str()), ("target", &t.name)];
        if !said.is_empty() {
            fields.push(("resolved", &said));
        }
        if unresolved.is_empty() {
            self.audit.log_edge(
                paths::RELAY_SIDECAR,
                "target_resolved",
                Actor::System,
                &fields,
            );
            self.resolved
                .lock()
                .await
                .insert(t.name.clone(), r.settings.clone());
        } else {
            self.audit.deny_edge(
                paths::RELAY_SIDECAR,
                "target_unresolved",
                Actor::System,
                &unresolved,
                &fields,
            );
        }
        Ok(r.settings)
    }
}

/// Whether `got` is `written` with names replaced by ids, and nothing else changed: a string
/// below the top level may become a number, nothing else may differ.
pub(super) fn only_resolved(written: &Map<String, Value>, got: &Map<String, Value>) -> bool {
    fn same(w: &Value, g: &Value, deep: bool) -> bool {
        match (w, g) {
            (Value::String(_), Value::Number(_)) => deep,
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y, deep))
            }
            (Value::Object(a), Value::Object(b)) => map(a, b, true),
            _ => w == g,
        }
    }
    fn map(w: &Map<String, Value>, g: &Map<String, Value>, deep: bool) -> bool {
        w.len() == g.len()
            && w.iter()
                .all(|(k, x)| g.get(k).is_some_and(|y| same(x, y, deep)))
    }
    map(written, got, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn a_resolution_only_turns_names_into_ids() {
        let w =
            m(json!({"space": "HB", "read": {"trees": [1, "Guide"], "exclude": {"trees": "X"}}}));
        assert!(only_resolved(&w, &w));
        assert!(only_resolved(
            &w,
            &m(json!({"space": "HB", "read": {"trees": [1, 10], "exclude": {"trees": 20}}}))
        ));
        for bad in [
            // an exclusion dropped, a tree added, a key dropped, an id changed, a key added
            json!({"space": "HB", "read": {"trees": [1, 10], "exclude": {"trees": []}}}),
            json!({"space": "HB", "read": {"trees": [1, 10, 11], "exclude": {"trees": 20}}}),
            json!({"space": "HB", "read": {"trees": [1, 10]}}),
            json!({"space": "HB", "read": {"trees": [2, 10], "exclude": {"trees": 20}}}),
            json!({"space": "HB", "read": {"trees": [1, 10], "exclude": {"trees": 20}}, "x": 1}),
            json!({"space": "XX", "read": {"trees": [1, 10], "exclude": {"trees": 20}}}),
            json!({"space": 5, "read": {"trees": [1, 10], "exclude": {"trees": 20}}}),
        ] {
            assert!(!only_resolved(&w, &m(bad.clone())), "{bad}");
        }
    }
}
