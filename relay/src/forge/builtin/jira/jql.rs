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
    if !after.starts_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let after = after.trim_start_matches(|c: char| c.is_ascii_whitespace());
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

// ---- #792: the fields the agent's query names --------------------------------------------

/// A field the agent's query names, as written there.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldRef {
    /// `cf[10306]` or `customfield_10306`: the number, canonical (no leading zero)
    Custom(String),
    /// A name, bare or quoted, without its quotes
    Name(String),
}

/// The system fields the agent's query may name, lower case: Jira's own clause names and their
/// aliases. Left out: `text` (it searches every text field, custom ones too), `filter` and
/// `request` (a saved filter is a query of its own), any field an app adds (`approvals`, a Service
/// Management custom field), and any not on both Cloud and Data Center: a custom field may hold
/// such a name where Jira does not.
const SYSTEM: &[&str] = &[
    "affectedversion",
    "assignee",
    "attachments",
    "category",
    "comment",
    "component",
    "created",
    "createddate",
    "creator",
    "description",
    "due",
    "duedate",
    "environment",
    "fixversion",
    "id",
    "issue",
    "issuekey",
    "issuetype",
    "key",
    "labels",
    "lastviewed",
    "level",
    "originalestimate",
    "parent",
    "priority",
    "project",
    "remainingestimate",
    "reporter",
    "resolution",
    "resolutiondate",
    "resolved",
    "status",
    "statuscategory",
    "summary",
    "timeestimate",
    "timeoriginalestimate",
    "timespent",
    "type",
    "updated",
    "updateddate",
    "voter",
    "votes",
    "watcher",
    "watchers",
    "worklogauthor",
    "worklogcomment",
    "worklogdate",
    "workratio",
];

/// Jira's own JQL functions, lower case. A function of an app can take a query of its own in a
/// string (`subtasksOf("…")`), which this check does not read: it is refused.
const FUNCTIONS: &[&str] = &[
    "approved",
    "approver",
    "breached",
    "cascadeoption",
    "closedsprints",
    "completed",
    "componentsleadbyuser",
    "currentlogin",
    "currentuser",
    "earliestunreleasedversion",
    "elapsed",
    "endofday",
    "endofmonth",
    "endofweek",
    "endofyear",
    "everbreached",
    "futuresprints",
    "issuehistory",
    "issueswithremotelinksbyglobalid",
    "lastlogin",
    "latestreleasedversion",
    "linkedissues",
    "membersof",
    "myapproval",
    "mypending",
    "now",
    "opensprints",
    "paused",
    "pending",
    "pendingby",
    "projectsleadbyuser",
    "projectswhereuserhaspermission",
    "projectswhereuserhasrole",
    "releasedversions",
    "remaining",
    "running",
    "standardissuetypes",
    "startofday",
    "startofmonth",
    "startofweek",
    "startofyear",
    "subtaskissuetypes",
    "unreleasedversions",
    "updatedby",
    "votedissues",
    "watchedissues",
    "withincalendarhours",
];

/// Whether `name` is a system field the agent's query may name.
pub fn is_system(name: &str) -> bool {
    name.is_ascii() && SYSTEM.contains(&name.to_ascii_lowercase().as_str())
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    /// A bare word: a name, a value, a keyword
    Word(String),
    /// A quoted string as written between its quotes; whether it holds a backslash
    Str { text: String, backslash: bool },
    /// `( ) , [ ]`, an operator, `! & && | ||`
    Punct(&'static str),
}

/// A token and where it is in the text, in bytes.
#[derive(Debug, Clone)]
struct Spanned {
    tok: Tok,
    start: usize,
    end: usize,
}

/// Longest first where one starts another.
const PUNCT: &[&str] = &[
    "&&", "||", "!=", "!~", ">=", "<=", "(", ")", ",", "[", "]", "=", "~", ">", "<", "!", "&", "|",
];

/// What a bare word is made of: letters and digits in any script, and `_ - . * / : @ + $ %`.
/// Anything else outside a string is refused rather than guessed at.
fn word_char(c: char) -> bool {
    c.is_alphanumeric() || "_-.*/:@+$%".contains(c)
}

fn tokens(s: &str) -> Result<Vec<Spanned>, String> {
    let mut out = Vec::new();
    let mut it = s.char_indices().peekable();
    while let Some(&(i, c)) = it.peek() {
        if c.is_ascii_whitespace() {
            it.next();
            continue;
        }
        if c == '"' || c == '\'' {
            it.next();
            let mut text = String::new();
            let mut backslash = false;
            let mut end = None;
            while let Some((j, d)) = it.next() {
                if d == '\\' {
                    backslash = true;
                    text.push(d);
                    if let Some((_, e)) = it.next() {
                        text.push(e);
                    }
                    continue;
                }
                if d == c {
                    end = Some(j + d.len_utf8());
                    break;
                }
                text.push(d);
            }
            let end = end.ok_or("the query has a string that is not closed")?;
            out.push(Spanned {
                tok: Tok::Str { text, backslash },
                start: i,
                end,
            });
            continue;
        }
        if word_char(c) {
            let mut end = i;
            while let Some(&(j, d)) = it.peek() {
                if !word_char(d) {
                    break;
                }
                end = j + d.len_utf8();
                it.next();
            }
            out.push(Spanned {
                tok: Tok::Word(s[i..end].to_string()),
                start: i,
                end,
            });
            continue;
        }
        let rest = &s[i..];
        let Some(p) = PUNCT.iter().find(|p| rest.starts_with(**p)) else {
            return Err(format!("{c:?} is not taken outside a quoted string"));
        };
        for _ in 0..p.len() {
            it.next();
        }
        out.push(Spanned {
            tok: Tok::Punct(p),
            start: i,
            end: i + p.len(),
        });
    }
    Ok(out)
}

/// What the check does with a field, given as written: keep it, write it as another
/// (`cf[10106]` for a name), or refuse the query with a message.
pub type Classify<'a> = dyn Fn(&FieldRef, &str) -> Result<Option<String>, String> + 'a;

/// #792: the agent's query, each field it names (in its condition and its `ORDER BY`) held to
/// `classify`, and written again with the replacements it gives. Refused when it is not JQL as
/// this reads it: a field could hide in what is not read.
pub fn check_fields(agent: &str, classify: &Classify<'_>) -> Result<String, String> {
    Ok(check_query(agent, classify, &|_, _| None)?.0)
}

/// #843: the fields whose values a query may name by a name Jira translates, each as its kind
/// in the sidecar's lookups (`issue list --status` and the like).
fn value_kind(r: &FieldRef) -> Option<&'static str> {
    let FieldRef::Name(n) = r else {
        return None;
    };
    match n.to_ascii_lowercase().as_str() {
        "status" => Some("status"),
        "priority" => Some("priority"),
        "issuetype" | "type" => Some("type"),
        "resolution" => Some("resolution"),
        _ => None,
    }
}

/// #843: the ids a quoted value of a field of a kind stands for, when it is a name Jira shows
/// translated, which its JQL does not match on Data Center; `None` leaves the value as written.
pub type Values<'a> = dyn Fn(&'static str, &str) -> Option<Vec<String>> + 'a;

/// #843: a quoted value [`check_query`] wrote as the ids it stands for.
#[derive(Debug, Clone, PartialEq)]
pub struct ById {
    /// `status`, `priority`, `issuetype` or `resolution`
    pub field: &'static str,
    /// The value as the agent wrote it, without its quotes
    pub given: String,
    pub ids: Vec<String>,
}

/// #843: the quoted values the agent's query gives a status, a priority, an issue type or a
/// resolution (`=`, `!=`, `IN`, `NOT IN`, `WAS`, `CHANGED FROM` / `TO`), each with its kind:
/// what [`check_query`] may write as ids, read without a lookup.
pub fn named_values(agent: &str) -> Result<Vec<(&'static str, String)>, String> {
    let found = std::cell::RefCell::new(Vec::new());
    check_query(agent, &|_, _| Ok(None), &|kind, v| {
        let mut found = found.borrow_mut();
        if !found
            .iter()
            .any(|(k, x): &(&str, String)| *k == kind && x == v)
        {
            found.push((kind, v.to_string()));
        }
        None
    })?;
    Ok(found.into_inner())
}

/// [`check_fields`], and (#843) each quoted value [`named_values`] finds written as the ids
/// `values` gives for it: `status = "<translated>"` as `status = 10001`; where it gives more
/// than one, `=` as `in (…)`, `!=` as `not in (…)`, `WAS` as `WAS IN (…)` (a `CHANGED FROM` /
/// `TO` is then left as written). Returns what was written so.
pub fn check_query(
    agent: &str,
    classify: &Classify<'_>,
    values: &Values<'_>,
) -> Result<(String, Vec<ById>), String> {
    let (cond, order) = split(agent)?;
    let mut p = Parser::new(&cond, classify, values)?;
    if !p.done() {
        p.or()?;
        if !p.done() {
            return Err(p.unexpected());
        }
    }
    let mut out = p.rewritten();
    let by_id = std::mem::take(&mut p.by_id);
    if let Some(order) = order {
        let mut p = Parser::new(&order, classify, values)?;
        p.order()?;
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str("ORDER BY ");
        out.push_str(&p.rewritten());
    }
    // #843 review: a name of many entries grows the query; what is sent is bounded too
    if !by_id.is_empty() && out.len() > MAX_SENT {
        return Err(format!(
            "the query with its translated names written as ids is longer than {MAX_SENT} bytes; quote fewer of them, or write their ids"
        ));
    }
    Ok((out, by_id))
}

/// #843: where a value of a clause stands, which decides how more than one id is written.
#[derive(Debug, Clone, Copy)]
enum Slot {
    /// After `=` or `!=`, the operator's token: more ids make it `in` / `not in`
    Compare { op: usize, negated: bool },
    /// An element of a list in parentheses
    InList,
    /// After `IN`, `NOT IN` or `WAS [NOT] IN`, not in parentheses
    AfterIn,
    /// After `WAS [NOT]`
    Was,
    /// After `CHANGED … FROM` / `TO`: one value only
    Single,
}

struct Parser<'a> {
    text: &'a str,
    toks: Vec<Spanned>,
    at: usize,
    classify: &'a Classify<'a>,
    /// #843
    values: &'a Values<'a>,
    /// (start, end, replacement, padded): a padded replacement (#843, a value written as ids)
    /// is kept apart from the words beside it by a space
    edits: Vec<(usize, usize, String, bool)>,
    /// The parentheses open where the parser is
    depth: usize,
    /// #843: the values written as ids
    by_id: Vec<ById>,
}

/// How deep parentheses may nest in the agent's query: a query a person writes does not reach
/// it; unbounded, the parser's recursion would overflow the stack.
const MAX_DEPTH: usize = 32;

/// The longest query the agent may give, in bytes.
pub const MAX_LEN: usize = 8 * 1024;

/// #843 review: how long the agent's query may grow when its translated names are written as
/// ids
const MAX_SENT: usize = 4 * MAX_LEN;

impl<'a> Parser<'a> {
    fn new(
        text: &'a str,
        classify: &'a Classify<'a>,
        values: &'a Values<'a>,
    ) -> Result<Parser<'a>, String> {
        Ok(Parser {
            text,
            toks: tokens(text)?,
            at: 0,
            classify,
            values,
            edits: Vec::new(),
            depth: 0,
            by_id: Vec::new(),
        })
    }

    fn done(&self) -> bool {
        self.at >= self.toks.len()
    }

    fn peek_at(&self, n: usize) -> Option<&Tok> {
        self.toks.get(self.at + n).map(|t| &t.tok)
    }

    fn unexpected(&self) -> String {
        match self.toks.get(self.at) {
            Some(t) => format!(
                "the sidecar does not read the query at {:?}; it takes conditions joined by AND, OR, NOT and parentheses, each `<field> <operator> <value>`",
                &self.text[t.start..t.end]
            ),
            None => "the query ends where a field, an operator or a value is wanted".into(),
        }
    }

    /// Whether the token `n` on is the keyword `kw` (a bare word, without case).
    fn is_kw(&self, n: usize, kw: &str) -> bool {
        matches!(self.peek_at(n), Some(Tok::Word(w)) if w.eq_ignore_ascii_case(kw))
    }

    fn is_punct(&self, n: usize, p: &str) -> bool {
        matches!(self.peek_at(n), Some(Tok::Punct(q)) if *q == p)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        let yes = self.is_kw(0, kw);
        if yes {
            self.at += 1;
        }
        yes
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        let yes = self.is_punct(0, p);
        if yes {
            self.at += 1;
        }
        yes
    }

    fn expect_punct(&mut self, p: &str) -> Result<(), String> {
        if self.eat_punct(p) {
            Ok(())
        } else {
            Err(self.unexpected())
        }
    }

    fn or(&mut self) -> Result<(), String> {
        self.and()?;
        while self.eat_kw("or") || self.eat_punct("||") || self.eat_punct("|") {
            self.and()?;
        }
        Ok(())
    }

    fn and(&mut self) -> Result<(), String> {
        self.not()?;
        while self.eat_kw("and") || self.eat_punct("&&") || self.eat_punct("&") {
            self.not()?;
        }
        Ok(())
    }

    fn not(&mut self) -> Result<(), String> {
        while self.eat_kw("not") || self.eat_punct("!") {}
        if self.eat_punct("(") {
            self.deeper()?;
            self.or()?;
            self.depth -= 1;
            return self.expect_punct(")");
        }
        self.clause()
    }

    /// One parenthesis further in, refused past the limit.
    fn deeper(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(format!(
                "the query nests parentheses more than {MAX_DEPTH} deep"
            ));
        }
        Ok(())
    }

    /// `field op operand`, and the history forms: `WAS [NOT] [IN] operand [predicates]`,
    /// `CHANGED [predicates]`.
    fn clause(&mut self) -> Result<(), String> {
        // #843: the kind of value the clause's field takes, where a translated name may be
        // written as its id
        let kind = value_kind(&self.field()?);
        const CMP: &[&str] = &["=", "!=", "~", "!~", ">", ">=", "<", "<="];
        if let Some(Tok::Punct(p)) = self.peek_at(0) {
            if CMP.contains(p) {
                let slot = matches!(*p, "=" | "!=").then_some(Slot::Compare {
                    op: self.at,
                    negated: *p == "!=",
                });
                self.at += 1;
                return self.operand(kind.zip(slot));
            }
            return Err(self.unexpected());
        }
        if self.eat_kw("in") {
            return self.operand(kind.map(|k| (k, Slot::AfterIn)));
        }
        if self.eat_kw("not") {
            if !self.eat_kw("in") {
                return Err(self.unexpected());
            }
            return self.operand(kind.map(|k| (k, Slot::AfterIn)));
        }
        if self.eat_kw("is") {
            self.eat_kw("not");
            return self.value(None);
        }
        if self.eat_kw("was") {
            self.eat_kw("not");
            let slot = if self.eat_kw("in") {
                Slot::AfterIn
            } else {
                Slot::Was
            };
            self.operand(kind.map(|k| (k, slot)))?;
            return self.predicates(None);
        }
        if self.eat_kw("changed") {
            return self.predicates(kind);
        }
        Err(self.unexpected())
    }

    /// The history predicates; `FROM` and `TO` take values of the clause's field (`kind`).
    fn predicates(&mut self, kind: Option<&'static str>) -> Result<(), String> {
        while ["after", "before", "on", "by", "during", "from", "to"]
            .iter()
            .any(|k| self.is_kw(0, k))
        {
            let names_value = self.is_kw(0, "from") || self.is_kw(0, "to");
            self.at += 1;
            self.operand(kind.filter(|_| names_value).map(|k| (k, Slot::Single)))?;
        }
        Ok(())
    }

    /// A value, a function, or a list of them in parentheses; `named`: the kind of value it is
    /// and where it stands, when one may be written as ids (#843).
    fn operand(&mut self, named: Option<(&'static str, Slot)>) -> Result<(), String> {
        if self.eat_punct("(") {
            self.deeper()?;
            // #843 review: `CHANGED TO ("X")` takes one value still
            let named = named.map(|(k, slot)| match slot {
                Slot::Single => (k, Slot::Single),
                _ => (k, Slot::InList),
            });
            self.operand(named)?;
            while self.eat_punct(",") {
                self.operand(named)?;
            }
            self.depth -= 1;
            return self.expect_punct(")");
        }
        if let (Some(Tok::Word(name)), true) = (self.peek_at(0), self.is_punct(1, "(")) {
            if !FUNCTIONS.contains(&name.to_lowercase().as_str()) {
                return Err(format!(
                    "{name}() is not a function the sidecar passes on; Jira's own functions only"
                ));
            }
            self.at += 2;
            if self.eat_punct(")") {
                return Ok(());
            }
            self.value(None)?;
            while self.eat_punct(",") {
                self.value(None)?;
            }
            return self.expect_punct(")");
        }
        self.value(named)
    }

    fn value(&mut self, named: Option<(&'static str, Slot)>) -> Result<(), String> {
        let Some(t) = self.toks.get(self.at).cloned() else {
            return Err(self.unexpected());
        };
        match &t.tok {
            Tok::Word(_) => {}
            // #843: a quoted value only; one with an escape is not compared (Jira decodes it)
            Tok::Str { text, backslash } => {
                if let (Some((kind, slot)), false) = (named, *backslash) {
                    self.by_ids(kind, slot, text, &t);
                }
            }
            Tok::Punct(_) => return Err(self.unexpected()),
        }
        self.at += 1;
        Ok(())
    }

    /// #843: the value `t` written as the ids `values` gives for it, if any, as `slot` takes
    /// them.
    fn by_ids(&mut self, kind: &'static str, slot: Slot, text: &str, t: &Spanned) {
        let Some(ids) = (self.values)(kind, text).filter(|ids| !ids.is_empty()) else {
            return;
        };
        let joined = ids.join(", ");
        let instead = match slot {
            _ if ids.len() == 1 => joined,
            Slot::Compare { op, negated } => {
                let op = &self.toks[op];
                let word = if negated { "not in" } else { "in" };
                self.edits.push((op.start, op.end, word.to_string(), true));
                format!("({joined})")
            }
            Slot::InList => joined,
            Slot::AfterIn => format!("({joined})"),
            Slot::Was => format!("in ({joined})"),
            Slot::Single => return,
        };
        self.edits.push((t.start, t.end, instead, true));
        self.by_id.push(ById {
            field: if kind == "type" { "issuetype" } else { kind },
            given: text.to_string(),
            ids,
        });
    }

    /// A field: a bare word, a quoted name, or `cf[N]`; held to `classify`. What it was read
    /// as.
    fn field(&mut self) -> Result<FieldRef, String> {
        let Some(first) = self.toks.get(self.at).cloned() else {
            return Err(self.unexpected());
        };
        let (r, end) = match &first.tok {
            Tok::Word(w) if self.is_punct(1, "[") => {
                // only `cf[N]`: an entity property (`issue.property[x].y`) and the like are not
                // read here
                let num = match (self.peek_at(2), self.is_punct(3, "]")) {
                    (Some(Tok::Word(n)), true) if w.eq_ignore_ascii_case("cf") => n.clone(),
                    _ => return Err(self.unexpected()),
                };
                let end = self.toks[self.at + 3].end;
                self.at += 4;
                (custom_num(&num).map(FieldRef::Custom), end)
            }
            Tok::Word(w) => {
                self.at += 1;
                (Some(name_ref(w)), first.end)
            }
            Tok::Str { text, backslash } => {
                self.at += 1;
                // Jira decodes an escape (`Secret`): a name with one is not compared
                (
                    (!backslash)
                        .then(|| name_ref(text.trim_matches(|c: char| c.is_ascii_whitespace()))),
                    first.end,
                )
            }
            Tok::Punct(_) => return Err(self.unexpected()),
        };
        let given = &self.text[first.start..end];
        // what is not read as a field is refused as a name no field has
        let r = r.unwrap_or_else(|| FieldRef::Name(given.to_string()));
        if let Some(instead) = (self.classify)(&r, given)? {
            self.edits.push((first.start, end, instead, false));
        }
        Ok(r)
    }

    /// `field [ASC|DESC]`, separated by commas.
    fn order(&mut self) -> Result<(), String> {
        loop {
            self.field()?;
            if !self.eat_kw("asc") {
                self.eat_kw("desc");
            }
            if self.done() {
                return Ok(());
            }
            self.expect_punct(",")?;
        }
    }

    fn rewritten(&self) -> String {
        let mut edits = self.edits.clone();
        edits.sort_by_key(|(s, _, _, _)| *s);
        let mut out = String::new();
        let mut from = 0;
        // #843 review: `status="X"` is not to become `statusin (…)`, nor `"X"AND` `1AND`
        let apart = |c: char| !c.is_whitespace() && !matches!(c, '(' | ')' | ',');
        for (s, e, r, padded) in &edits {
            out.push_str(&self.text[from..*s]);
            if *padded && out.chars().next_back().is_some_and(apart) {
                out.push(' ');
            }
            out.push_str(r);
            if *padded && self.text[*e..].chars().next().is_some_and(apart) {
                out.push(' ');
            }
            from = *e;
        }
        out.push_str(&self.text[from..]);
        out.trim().to_string()
    }
}

/// A name as a field: `customfield_10306`, and `cf[10306]` written in quotes, are the custom
/// field; anything else is a name.
fn name_ref(name: &str) -> FieldRef {
    let lower = name.to_ascii_lowercase();
    let num = lower.strip_prefix("customfield_").or_else(|| {
        lower
            .strip_prefix("cf")
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix('['))
            .and_then(|r| r.strip_suffix(']'))
            .map(str::trim)
    });
    match num.map(custom_num) {
        Some(Some(n)) => FieldRef::Custom(n),
        // `cf[x]`, `customfield_01`: no field's; refused as a name no field has
        _ => FieldRef::Name(name.to_string()),
    }
}

/// A custom field's number, canonical: digits, no leading zero, at most 18 of them.
fn custom_num(n: &str) -> Option<String> {
    (!n.is_empty() && n.len() <= 18 && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0'))
        .then(|| n.to_string())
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

    /// #792: a classifier as the sidecar's, with one read field (10106, Story Points)
    fn classify(r: &FieldRef, given: &str) -> Result<Option<String>, String> {
        match r {
            FieldRef::Name(n) if is_system(n) => Ok((given != n).then(|| n.clone())),
            FieldRef::Custom(n) if n == "10106" => Ok(Some("cf[10106]".into())),
            FieldRef::Name(n) if n.eq_ignore_ascii_case("story points") => {
                Ok(Some("cf[10106]".into()))
            }
            _ => Err(format!("hidden {given}")),
        }
    }

    #[test]
    fn every_field_a_query_names_is_classified() {
        for (given, sent) in [
            ("", ""),
            ("status = Open", "status = Open"),
            ("\"Story Points\" > 3", "cf[10106] > 3"),
            ("CF[ 10106 ] > 3", "cf[10106] > 3"),
            ("customfield_10106 > 3", "cf[10106] > 3"),
            ("'status' = Open", "status = Open"),
            (
                "NOT NOT !(status = Open) AND key in (OPS-1, \"OPS-2\")",
                "NOT NOT !(status = Open) AND key in (OPS-1, \"OPS-2\")",
            ),
            (
                "assignee was in (a, b) before startOfDay(-1d) by currentUser()",
                "assignee was in (a, b) before startOfDay(-1d) by currentUser()",
            ),
            // a field in a string is data
            (
                "summary ~ \"cf[10306] ~ x\" ORDER BY priority",
                "summary ~ \"cf[10306] ~ x\" ORDER BY priority",
            ),
            ("ORDER BY \"Story Points\" DESC", "ORDER BY cf[10106] DESC"),
        ] {
            assert_eq!(check_fields(given, &classify).unwrap(), sent, "{given}");
        }
    }

    #[test]
    fn what_is_not_read_as_a_field_is_refused() {
        for bad in [
            "cf[10306] ~ x",
            "cf[010106] ~ x",
            "cf[10106x] ~ x",
            "\"cf[10306]\" ~ x",
            "customfield_10306 ~ x",
            "\"Secret\" ~ x",
            "\"st\\u0061tus\" = Open",
            "\u{212A}ey = OPS-1",
            "status\u{3000}= Open",
            "status\u{a0}= Open",
            "status = Open ORDER BY cf[10306]",
            "status = Open ORDER BY priority, \"Secret\" DESC",
            "status = Open || !(cf[10306] ~ x)",
            "status = Open & cf[10306] ~ x",
            "issue in subtasksOf(\"cf[10306] ~ x\")",
            "issue in \"subtasksOf\"(\"x\")",
            "issue.property[x].y = 1",
            "cf[10306].x = 1",
            "status = Open status = Done",
            "status = Open;",
            "status",
            "status =",
            "status in ()",
            "(status = Open",
            "= Open",
            "status = Open ORDER BY",
            "status = Open ORDER BY priority priority",
        ] {
            assert!(check_fields(bad, &classify).is_err(), "{bad}");
        }
    }

    /// Nesting is bounded, so a deep query is an error, not a stack overflow; `NOT` repeated is
    /// read in a loop.
    #[test]
    fn nesting_is_bounded() {
        let nest = |n: usize| format!("{}status = Open{}", "(".repeat(n), ")".repeat(n));
        assert!(check_fields(&nest(32), &classify).is_ok());
        let e = check_fields(&nest(33), &classify).unwrap_err();
        assert!(e.contains("more than 32 deep"), "{e}");
        assert!(check_fields(&nest(100_000), &classify).is_err());
        let list = format!("status in {}a{}", "(".repeat(100_000), ")".repeat(100_000));
        assert!(check_fields(&list, &classify).is_err());
        let nots = format!("{}status = Open", "NOT ".repeat(100_000));
        assert!(check_fields(&nots, &classify).is_ok());
        // #843: the values' reading is bounded alike
        assert!(named_values(&nest(33)).is_err());
        assert!(named_values(&list).is_err());
    }

    /// #843: a lookup as the sidecar's on a Japanese display: オープン is 1, 進行中 is 3 and 4 (two
    /// issue types' workflows), 高 is 2; anything else is not a translated name.
    fn ja(kind: &'static str, v: &str) -> Option<Vec<String>> {
        let ids: &[&str] = match (kind, v) {
            ("status", "オープン") => &["1"],
            ("status", "進行中") => &["3", "4"],
            ("priority", "高") => &["2"],
            ("type", "タスク") => &["10001"],
            ("resolution", "修正済み") => &["10000"],
            _ => return None,
        };
        Some(ids.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn a_translated_value_is_sent_by_id() {
        for (given, sent) in [
            (r#"status = "オープン""#, "status = 1"),
            (r#"status != 'オープン'"#, "status != 1"),
            (
                r#"STATUS in ("オープン", "Done", 3)"#,
                r#"STATUS in (1, "Done", 3)"#,
            ),
            (r#"status not in ("進行中")"#, "status not in (3, 4)"),
            // more than one id: as a list
            (r#"status = "進行中""#, "status in (3, 4)"),
            (r#"status != "進行中""#, "status not in (3, 4)"),
            (r#"status was "進行中""#, "status was in (3, 4)"),
            (r#"status was not "進行中""#, "status was not in (3, 4)"),
            (r#"status was in "進行中""#, "status was in (3, 4)"),
            (r#"status was in ("オープン")"#, "status was in (1)"),
            (
                r#"status was not "オープン" before "2026-12-01" by "オープン""#,
                r#"status was not 1 before "2026-12-01" by "オープン""#,
            ),
            // CHANGED FROM / TO take one value: more than one id leaves it as written
            (
                r#"status changed from "オープン" to "進行中" by "オープン""#,
                r#"status changed from 1 to "進行中" by "オープン""#,
            ),
            (
                r#"'priority' = "高" AND type = "タスク" OR issuetype in ('タスク') AND resolution = "修正済み""#,
                "priority = 2 AND type = 10001 OR issuetype in (10001) AND resolution = 10000",
            ),
            (
                r#"(status = "オープン") ORDER BY status"#,
                "(status = 1) ORDER BY status",
            ),
            // #843 review: written without spaces, the ids are kept apart from the words beside
            (r#"status="進行中""#, "status in (3, 4)"),
            (r#"status!="進行中""#, "status not in (3, 4)"),
            (r#"status in"オープン""#, "status in 1"),
            (
                r#"status="オープン"AND priority=High"#,
                "status= 1 AND priority=High",
            ),
            (r#"status was"進行中""#, "status was in (3, 4)"),
            (r#"status in("オープン","進行中")"#, "status in(1,3, 4)"),
            // #843 review: in parentheses too, CHANGED FROM / TO take one id only
            (r#"status changed to ("オープン")"#, "status changed to (1)"),
            (
                r#"status changed to ("進行中")"#,
                r#"status changed to ("進行中")"#,
            ),
            (
                r#"status changed from("進行中")to"オープン""#,
                r#"status changed from("進行中")to 1"#,
            ),
            // left as written: a bare word, a name that is not a translated one, an id, an
            // escape, another field, another operator, a function's argument
            ("status = オープン", "status = オープン"),
            (r#"status = "Open""#, r#"status = "Open""#),
            ("status = 1", "status = 1"),
            (r#"status = "オープ\ン""#, r#"status = "オープ\ン""#),
            (r#"summary ~ "オープン""#, r#"summary ~ "オープン""#),
            (
                r#"statusCategory = "オープン""#,
                r#"statusCategory = "オープン""#,
            ),
            (r#"priority > "高""#, r#"priority > "高""#),
            (r#"status ~ "オープン""#, r#"status ~ "オープン""#),
            (
                r#"assignee in membersOf("オープン")"#,
                r#"assignee in membersOf("オープン")"#,
            ),
            (
                r#"status in (now("オープン"))"#,
                r#"status in (now("オープン"))"#,
            ),
            ("status is EMPTY", "status is EMPTY"),
        ] {
            let (out, _) = check_query(given, &classify, &ja).unwrap();
            assert_eq!(out, sent, "{given}");
        }
        let (_, by_id) = check_query(
            r#"type = "タスク" AND status = "進行中" AND status = "Open""#,
            &classify,
            &ja,
        )
        .unwrap();
        assert_eq!(
            by_id,
            [
                ById {
                    field: "issuetype",
                    given: "タスク".into(),
                    ids: vec!["10001".into()],
                },
                ById {
                    field: "status",
                    given: "進行中".into(),
                    ids: vec!["3".into(), "4".into()],
                },
            ]
        );
        // a field the check refuses is refused, whatever its values
        assert!(check_query(r#"cf[10306] = "オープン""#, &classify, &ja).is_err());
    }

    /// #843 review: a name of many entries grows the query; past four times the agent's limit it
    /// is refused, saying why.
    #[test]
    fn the_query_written_with_ids_is_bounded() {
        let many = |_: &'static str, _: &str| -> Option<Vec<String>> {
            Some((0..3000).map(|n| (10000 + n).to_string()).collect())
        };
        let one = r#"status = "x""#;
        let (sent, _) = check_query(one, &classify, &many).unwrap();
        assert!(
            sent.len() > MAX_LEN && sent.len() <= MAX_SENT,
            "{}",
            sent.len()
        );
        let two = r#"status = "x" OR status = "y""#;
        let e = check_query(two, &classify, &many).unwrap_err();
        assert!(e.contains(&format!("longer than {MAX_SENT} bytes")), "{e}");
        assert!(e.contains("write their ids"), "{e}");
        // as the agent wrote it, the same query is not refused
        assert!(check_fields(two, &classify).is_ok());
    }

    /// #843: the values that may go by id, each once, read without a lookup.
    #[test]
    fn the_named_values_are_found_without_a_lookup() {
        assert_eq!(
            named_values(
                r#"status in ("オープン", 'Done') AND priority = "高" AND status != "オープン" AND summary ~ "x" AND status changed to "完了" after "-1d" ORDER BY priority"#
            )
            .unwrap(),
            [
                ("status", "オープン".to_string()),
                ("status", "Done".into()),
                ("priority", "高".into()),
                ("status", "完了".into()),
            ]
        );
        assert!(named_values("status = Open AND summary ~ \"x\"")
            .unwrap()
            .is_empty());
        // read as the check reads it: refused alike
        assert!(named_values("status = \"a").is_err());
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
