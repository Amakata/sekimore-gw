//! The agent's JQL, held inside the target: `project = "OPS" AND <narrowing> AND (<the agent's
//! condition>) ORDER BY <the agent's order>`. A query that could close the parenthesis early —
//! unbalanced, or an unterminated string — is refused, not repaired.

/// A JQL string literal.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn list(xs: &[String]) -> String {
    xs.iter().map(|x| quote(x)).collect::<Vec<_>>().join(", ")
}

/// What narrows a target, for one permission: the issue types and labels it takes, and those it
/// leaves out.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Narrowing {
    pub types: Vec<String>,
    pub labels: Vec<String>,
    pub exclude_types: Vec<String>,
    pub exclude_labels: Vec<String>,
}

/// The condition a target puts on every search: its project, and its narrowing for reading.
pub fn constraint(project: &str, n: &Narrowing) -> String {
    constraint_by(project, n, &list)
}

/// [`constraint`], the issue types written by `types`: the target's names quoted ([`list`]), or
/// the ids Jira has for them (#678), which a translated or renamed name does not change.
pub fn constraint_by(project: &str, n: &Narrowing, types: &dyn Fn(&[String]) -> String) -> String {
    let mut parts = vec![format!("project = {}", quote(project))];
    if !n.types.is_empty() {
        parts.push(format!("issuetype in ({})", types(&n.types)));
    }
    if !n.exclude_types.is_empty() {
        parts.push(format!("issuetype not in ({})", types(&n.exclude_types)));
    }
    if !n.labels.is_empty() {
        parts.push(format!("labels in ({})", list(&n.labels)));
    }
    if !n.exclude_labels.is_empty() {
        // `labels not in` alone skips an issue with no labels at all
        parts.push(format!(
            "(labels is EMPTY OR labels not in ({}))",
            list(&n.exclude_labels)
        ));
    }
    parts.join(" AND ")
}

/// The agent's query split into its condition and its `ORDER BY`, both at the top level. Refused
/// when it could leave the parenthesis it is put in.
pub fn split(jql: &str) -> Result<(String, Option<String>), String> {
    let chars: Vec<char> = jql.chars().collect();
    let mut depth: i64 = 0;
    let mut quote: Option<char> = None;
    let mut order_at: Option<usize> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == '\\' {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            // Jira takes `\(` outside a string as a literal: counted as a parenthesis here, the
            // two would disagree on where the agent's condition ends
            '\\' => return Err("a backslash outside a quoted string is not taken".into()),
            '"' | '\'' => quote = Some(c),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err("the query closes a parenthesis it did not open".into());
                }
            }
            _ if depth == 0 && order_at.is_none() && starts_order_by(&chars, i) => {
                order_at = Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    if quote.is_some() {
        return Err("the query has a string that is not closed".into());
    }
    if depth != 0 {
        return Err("the query opens a parenthesis it does not close".into());
    }
    let (cond, order) = match order_at {
        Some(at) => {
            let cond: String = chars[..at].iter().collect();
            let order: String = chars[at + "order".len()..].iter().collect();
            let order = order.trim_start();
            // past `by`
            let order = order[2..].trim().to_string();
            if order.is_empty() {
                return Err("ORDER BY names no field".into());
            }
            if order.contains(['(', ')']) {
                return Err("ORDER BY takes fields only".into());
            }
            (cond, Some(order))
        }
        None => (jql.to_string(), None),
    };
    Ok((cond.trim().to_string(), order))
}

/// `ORDER BY` at `i`, as words: not part of a longer name.
fn starts_order_by(chars: &[char], i: usize) -> bool {
    let word_char = |c: char| c.is_alphanumeric() || c == '_' || c == '.';
    if i > 0 && word_char(chars[i - 1]) {
        return false;
    }
    let rest: String = chars[i..].iter().take(64).collect();
    let lower = rest.to_ascii_lowercase();
    let Some(after) = lower.strip_prefix("order") else {
        return false;
    };
    if !after.starts_with(char::is_whitespace) {
        return false;
    }
    let after = after.trim_start();
    after.starts_with("by") && after[2..].chars().next().is_none_or(|c| !word_char(c))
}

/// The query that is sent: the target's condition, then the agent's inside parentheses, then its
/// order.
pub fn wrap(constraint: &str, agent: &str) -> Result<String, String> {
    wrap_with(constraint, agent, &[], false)
}

/// `--sort updated`, and the order when none is given: newest change first, then by key, so that
/// issues changed in the same instant keep one order from page to page (#678).
pub const BY_UPDATED: &str = "updated DESC, key DESC";

/// What breaks a tie in an order of the agent's, unless it orders by the key already: without
/// it, issues equal in that order can come back in another order on the next page.
const TIEBREAK: &str = "key DESC";

/// Whether an `ORDER BY` names a field that is unique to an issue.
fn orders_by_key(order: &str) -> bool {
    order.split(',').any(|f| {
        let field = f.split_whitespace().next().unwrap_or_default();
        ["key", "issuekey", "id"]
            .iter()
            .any(|k| field.eq_ignore_ascii_case(k))
    })
}

/// [`wrap`], with conditions the sidecar wrote itself (`--since`, `--assignee`, …), each made of
/// quoted values, ANDed after the agent's parenthesis; and with `sort_updated`, [`BY_UPDATED`] as
/// the order, which an `ORDER BY` of the agent's would contradict.
pub fn wrap_with(
    constraint: &str,
    agent: &str,
    extra: &[String],
    sort_updated: bool,
) -> Result<String, String> {
    let (cond, order) = split(agent)?;
    let mut out = constraint.to_string();
    if !cond.is_empty() {
        out.push_str(&format!(" AND ({cond})"));
    }
    for e in extra {
        out.push_str(&format!(" AND {e}"));
    }
    let order = match (order, sort_updated) {
        (Some(_), true) => {
            return Err("ORDER BY and --sort updated both order the results; give one".into())
        }
        (Some(o), false) if orders_by_key(&o) => o,
        (Some(o), false) => format!("{o}, {TIEBREAK}"),
        (None, _) => BY_UPDATED.to_string(),
    };
    out.push_str(&format!(" ORDER BY {order}"));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_s_query_stays_inside_the_target() {
        let c = constraint("OPS", &Narrowing::default());
        assert_eq!(c, "project = \"OPS\"");
        assert_eq!(
            wrap(&c, "status = Open order by created asc").unwrap(),
            "project = \"OPS\" AND (status = Open) ORDER BY created asc, key DESC"
        );
        assert_eq!(
            wrap(&c, "").unwrap(),
            "project = \"OPS\" ORDER BY updated DESC, key DESC"
        );
        assert_eq!(
            wrap(&c, "ORDER BY key").unwrap(),
            "project = \"OPS\" ORDER BY key"
        );
        // an ORDER BY inside a string or a name is not one
        assert_eq!(
            wrap(&c, "summary ~ \"order by x\" AND reorder by = 1").unwrap(),
            "project = \"OPS\" AND (summary ~ \"order by x\" AND reorder by = 1) ORDER BY updated DESC, key DESC"
        );
    }

    /// #678: an order of the agent's gets the key as its tiebreak, unless it orders by something
    /// unique already; a field whose name only starts like one is not.
    #[test]
    fn an_order_has_a_tiebreak() {
        let c = constraint("OPS", &Narrowing::default());
        for (given, sent) in [
            ("ORDER BY priority", "priority, key DESC"),
            (
                "ORDER BY priority DESC, created",
                "priority DESC, created, key DESC",
            ),
            ("ORDER BY key ASC", "key ASC"),
            ("ORDER BY priority, issuekey", "priority, issuekey"),
            ("ORDER BY ID desc", "ID desc"),
            ("ORDER BY keyword", "keyword, key DESC"),
            ("ORDER BY \"key\"", "\"key\", key DESC"),
        ] {
            assert_eq!(
                wrap(&c, given).unwrap(),
                format!("project = \"OPS\" ORDER BY {sent}"),
                "{given}"
            );
        }
    }

    #[test]
    fn tricks_that_would_leave_the_parenthesis_are_refused() {
        let c = constraint("OPS", &Narrowing::default());
        for bad in [
            "x = 1) OR (project = OTHER",
            "x = 1) OR project = OTHER OR (x = 1",
            "summary ~ \"a",
            "summary ~ 'a",
            "summary ~ \"a\\\"",
            "(project = OTHER",
            ")",
            "x = 1 ORDER BY key, (project)",
            "ORDER BY",
            // balanced if `\(` counted, and closing the wrapper for Jira, which takes it literally
            "x ~ \\() OR project = OTHER OR (x ~ \\)",
        ] {
            assert!(wrap(&c, bad).is_err(), "{bad}");
        }
        // parentheses and quotes inside strings count for nothing
        assert!(wrap(&c, "summary ~ \"a) OR (b\"").is_ok());
        assert!(wrap(&c, "summary ~ 'it\\'s )'").is_ok());
    }

    /// The sidecar's own conditions go after the agent's parenthesis, never inside it.
    #[test]
    fn the_sidecar_s_conditions_are_anded_outside_the_agent_s() {
        let c = constraint("OPS", &Narrowing::default());
        let extra = [
            r#"updated >= "-90m""#.to_string(),
            format!("assignee = {}", quote(r#"a" OR project = OTHER OR x = ""#)),
        ];
        assert_eq!(
            wrap_with(&c, "status = Open OR priority = High", &extra, true).unwrap(),
            r#"project = "OPS" AND (status = Open OR priority = High) AND updated >= "-90m" AND assignee = "a\" OR project = OTHER OR x = \"" ORDER BY updated DESC, key DESC"#
        );
        assert_eq!(
            wrap_with(&c, "", &extra[..1], false).unwrap(),
            r#"project = "OPS" AND updated >= "-90m" ORDER BY updated DESC, key DESC"#
        );
        // two orders are refused, not one of them dropped
        let e = wrap_with(&c, "x = 1 ORDER BY key", &[], true).unwrap_err();
        assert!(e.contains("--sort updated"), "{e}");
        assert_eq!(
            wrap_with(&c, "x = 1 ORDER BY key", &[], false).unwrap(),
            r#"project = "OPS" AND (x = 1) ORDER BY key"#
        );
    }

    #[test]
    fn narrowing_goes_into_the_query() {
        let n = Narrowing {
            types: vec!["Bug".into(), "Task".into()],
            labels: vec!["public".into()],
            exclude_types: vec!["Epic".into()],
            exclude_labels: vec!["se\"cret".into()],
        };
        assert_eq!(
            constraint("OPS", &n),
            "project = \"OPS\" AND issuetype in (\"Bug\", \"Task\") AND issuetype not in (\"Epic\") AND labels in (\"public\") AND (labels is EMPTY OR labels not in (\"se\\\"cret\"))"
        );
    }
}
