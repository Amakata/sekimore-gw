//! #718: a built-in's calls to its service, paced.
//!
//! One token bucket per sidecar process (one process per configured built-in), counting every
//! upstream request a command makes. The rate is `relay.sidecars.<name>.rate` (default
//! [`DEFAULT`]), lowered by what the service says in its rate headers (Jira and Confluence Data
//! Center: `X-RateLimit-Limit`, `-Remaining`, `-FillRate`, `-Interval-Seconds`), never raised.
//! A request over the budget waits for its turn, up to [`MAX_WAIT`], or the command is refused
//! with the wait: a command of many requests goes on at the rate. A 429 (or a 503 with `Retry-After`) holds every call back until the
//! service's `Retry-After`, and is answered "rate limited by <service>; retry after N s".
//!
//! This is the one state a built-in keeps between calls. It is pacing, not data: lost when the
//! sidecar is recreated, and a fresh bucket is the right start then.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use hyper::StatusCode;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::forge::command::CommandReply;
use crate::forge::sidecar::WireError;

/// `relay.sidecars.<name>.rate` when not set: about 10 calls a second, 20 at once.
pub const DEFAULT: Rate = Rate {
    per_second: 10.0,
    burst: 20,
};
/// The longest a request waits for its turn. Beyond: refused with the wait
pub const MAX_WAIT: Duration = Duration::from_secs(2);
/// The same, once the command has written: it is not left half done for a short wait
pub const MAX_WAIT_AFTER_WRITE: Duration = Duration::from_secs(60);
/// No wait goes past this, from the command's start: the gateway gives up on the sidecar at
/// [`crate::forge::sidecar::CALL_TIMEOUT`] (120 s), and the command is better refused before
pub const COMMAND_DEADLINE: Duration = Duration::from_secs(100);
/// The slowest rate a service's headers are taken to say, as for `rate.per_second`
const SLOWEST: f64 = 0.1;
/// The longest a service's `Retry-After` holds the sidecar back: a value beyond it is taken as
/// this, so one odd header does not stop the sidecar until it is recreated
pub const MAX_BACKOFF: Duration = Duration::from_secs(3600);
/// How far back the repeated-429 warning looks, and how often the gateway's log gets it
pub const WINDOW: Duration = Duration::from_secs(600);
/// How many limited calls in [`WINDOW`] make the warning
pub const REPEATED: usize = 3;

/// `relay.sidecars.<name>.rate`
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    /// Calls a second, sustained
    pub per_second: f64,
    /// Calls at once, after a quiet spell
    pub burst: u32,
}

impl Rate {
    /// Checked when `config.yml` is loaded.
    pub fn check(&self) -> Result<(), String> {
        if !(self.per_second.is_finite() && (0.1..=1000.0).contains(&self.per_second)) {
            return Err(format!(
                "rate.per_second {} is not a number of calls a second from 0.1 to 1000",
                self.per_second
            ));
        }
        if !(1..=10_000).contains(&self.burst) {
            return Err(format!(
                "rate.burst {} is not a number of calls from 1 to 10000",
                self.burst
            ));
        }
        Ok(())
    }
}

/// The service's name as the agent reads it, for a kind.
pub fn service_name(kind: &str) -> String {
    match kind {
        "jira" => "Jira".into(),
        "confluence" => "Confluence".into(),
        "redmine" => "Redmine".into(),
        k => k.into(),
    }
}

/// Time, for the bucket: the system's, or a test's.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    /// For a `Retry-After` given as a date
    fn wall(&self) -> SystemTime;
    fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn wall(&self) -> SystemTime {
        SystemTime::now()
    }
    fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(tokio::time::sleep(d))
    }
}

/// What the service's headers say of its own limit.
#[derive(Default, Debug)]
struct Told {
    per_second: Option<f64>,
    burst: Option<f64>,
    /// When a header last said any of it: forgotten after [`WINDOW`] without one
    at: Option<Instant>,
}

struct State {
    rate: Rate,
    told: Told,
    /// May go below 0: calls admitted and waiting for their turn
    tokens: f64,
    /// Refilled up to here. Ahead of now while the service's `Retry-After` holds calls back
    at: Instant,
    /// When the service limited a call, within [`WINDOW`]
    limited: VecDeque<Instant>,
    /// When the gateway was last given the warning
    warned: Option<Instant>,
}

impl State {
    fn effective(&self) -> (f64, f64) {
        let mut per_second = self.rate.per_second;
        let mut burst = f64::from(self.rate.burst);
        if let Some(p) = self.told.per_second {
            per_second = per_second.min(p);
        }
        if let Some(b) = self.told.burst {
            burst = burst.min(b);
        }
        (per_second, burst)
    }

    fn refill(&mut self, now: Instant) {
        if self
            .told
            .at
            .is_some_and(|t| now.saturating_duration_since(t) > WINDOW)
        {
            self.told = Told::default();
        }
        let (per_second, burst) = self.effective();
        if now > self.at {
            self.tokens += (now - self.at).as_secs_f64() * per_second;
            self.at = now;
        }
        self.tokens = self.tokens.min(burst);
    }

    fn trim(&mut self, now: Instant) {
        while let Some(t) = self.limited.front() {
            if now.saturating_duration_since(*t) > WINDOW {
                self.limited.pop_front();
            } else {
                break;
            }
        }
    }
}

/// One sidecar's bucket. Held by the [`super::Server`], shared by every call's
/// [`super::Upstream`].
pub struct Pacer {
    /// The key under `relay.sidecars`
    name: String,
    service: String,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

/// Whole seconds, at least 1: what the agent is told to wait.
fn seconds(d: Duration) -> u64 {
    (d.as_secs_f64().ceil() as u64).max(1)
}

fn too_many(message: String) -> WireError {
    WireError {
        status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
        message,
    }
}

impl Pacer {
    pub fn new(name: &str, kind: &str) -> Self {
        Self::with_clock(name, kind, Arc::new(SystemClock))
    }

    pub fn with_clock(name: &str, kind: &str, clock: Arc<dyn Clock>) -> Self {
        let now = clock.now();
        Pacer {
            name: name.to_string(),
            service: service_name(kind),
            clock,
            state: Mutex::new(State {
                rate: DEFAULT,
                told: Told::default(),
                // a full bucket: the first refill brings it down to the burst
                tokens: f64::MAX,
                at: now,
                limited: VecDeque::new(),
                warned: None,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The rate the call carries (the gateway sends it with each); none: [`DEFAULT`].
    pub fn configure(&self, rate: Option<Rate>) {
        let rate = rate.unwrap_or(DEFAULT);
        let now = self.clock.now();
        let mut s = self.lock();
        if s.rate != rate {
            s.refill(now);
            s.rate = rate;
            s.refill(now);
        }
    }

    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Before a request: wait for its turn, up to `budget`, or the refusal. A hold the service
    /// sets while this one waits (a 429 to another call) holds it too: it waits on within the
    /// budget, or is refused.
    pub async fn turn(&self, budget: Duration) -> Result<(), WireError> {
        let mut wait = self.admit(budget)?;
        let mut left = budget;
        while !wait.is_zero() {
            self.clock.sleep(wait).await;
            left = left.saturating_sub(wait);
            let now = self.clock.now();
            let mut s = self.lock();
            wait = s.at.saturating_duration_since(now);
            if wait > left {
                // the turn it took is given back
                s.tokens += 1.0;
                return Err(self.held(wait));
            }
        }
        Ok(())
    }

    /// #739: how many requests may wait for their turns at once, at most `most`, so that none
    /// waits past [`MAX_WAIT`] at the rate in force and with the turns already taken (the
    /// agent's commands share the bucket): at a slow rate, or when it is spent, one at a time.
    pub fn at_once(&self, most: usize) -> usize {
        let now = self.clock.now();
        let mut s = self.lock();
        s.refill(now);
        let (per_second, _) = s.effective();
        let held = s.at.saturating_duration_since(now);
        // the k-th request now waits held + (k - tokens) / rate
        let room = MAX_WAIT.saturating_sub(held).as_secs_f64() * per_second;
        let n = (s.tokens + room).floor();
        if n.is_finite() && n >= 1.0 {
            (n as usize).clamp(1, most.max(1))
        } else {
            1
        }
    }

    fn held(&self, wait: Duration) -> WireError {
        too_many(format!(
            "rate limited by {}; retry after {} s",
            self.service,
            seconds(wait)
        ))
    }

    /// Take a turn for one request: how long to wait for it, if that is within `budget`; else
    /// the refusal, and no turn is taken.
    pub fn admit(&self, budget: Duration) -> Result<Duration, WireError> {
        let now = self.clock.now();
        let mut s = self.lock();
        s.refill(now);
        let (per_second, _) = s.effective();
        let held = s.at.saturating_duration_since(now);
        s.tokens -= 1.0;
        let debt = if s.tokens < 0.0 {
            Duration::from_secs_f64(-s.tokens / per_second)
        } else {
            Duration::ZERO
        };
        let wait = held + debt;
        if wait <= budget {
            return Ok(wait);
        }
        s.tokens += 1.0;
        if held > Duration::ZERO {
            return Err(self.held(held));
        }
        Err(too_many(format!(
            "too many calls to {} at once (the sidecar paces them to {}/s); retry after {} s",
            self.service,
            (per_second * 100.0).round() / 100.0,
            seconds(wait)
        )))
    }

    /// What the service said of its limit in an answer, taken in; for a 429, or a 503 with
    /// `Retry-After`, the agent's error and the audit's detail.
    pub fn observe(&self, status: u16, headers: &HeaderMap) -> Option<(WireError, String)> {
        let now = self.clock.now();
        let header = |n: &str| {
            headers
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
        };
        let number = |n: &str| {
            header(n)
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|x| x.is_finite() && *x >= 0.0)
        };
        let retry = header("retry-after").and_then(|v| {
            let reference = header("date")
                .and_then(http_date)
                .unwrap_or_else(|| self.clock.wall());
            retry_after(v, reference)
        });
        let mut s = self.lock();
        s.refill(now);
        if let Some(limit) = number("x-ratelimit-limit").filter(|x| *x >= 1.0) {
            s.told.burst = Some(limit);
            s.told.at = Some(now);
        }
        if let (Some(fill), Some(interval)) = (
            number("x-ratelimit-fillrate").filter(|x| *x > 0.0),
            number("x-ratelimit-interval-seconds").filter(|x| *x > 0.0),
        ) {
            // no slower than the slowest rate the configuration may set
            s.told.per_second = Some((fill / interval).max(SLOWEST));
            s.told.at = Some(now);
        }
        if let Some(remaining) = number("x-ratelimit-remaining") {
            s.tokens = s.tokens.min(remaining);
        }
        s.refill(now);
        let limited = status == 429 || (status == 503 && retry.is_some());
        if !limited {
            return None;
        }
        let (per_second, _) = s.effective();
        let wait = retry
            .unwrap_or_else(|| Duration::from_secs_f64(1.0 / per_second))
            .clamp(Duration::from_secs(1), MAX_BACKOFF);
        let until = now + wait;
        if until > s.at {
            s.at = until;
        }
        // calls already admitted keep their turns, after the wait
        s.tokens = s.tokens.min(1.0);
        s.limited.push_back(now);
        s.trim(now);
        let n = seconds(wait);
        let message = if status == 429 {
            format!("rate limited by {}; retry after {n} s", self.service)
        } else {
            format!("{} is unavailable (503); retry after {n} s", self.service)
        };
        let said: Vec<String> = [
            "retry-after",
            "x-ratelimit-limit",
            "x-ratelimit-remaining",
            "x-ratelimit-fillrate",
            "x-ratelimit-interval-seconds",
        ]
        .iter()
        .filter_map(|h| {
            header(h).map(|v| format!("{h}: {}", v.chars().take(40).collect::<String>()))
        })
        .collect();
        let detail = if said.is_empty() {
            format!("{status}; held back {n} s")
        } else {
            format!("{status}; held back {n} s ({})", said.join(", "))
        };
        Some((too_many(message), detail))
    }

    /// The warning, when the service limited calls [`REPEATED`] times within [`WINDOW`].
    fn summary(&self, s: &mut State, now: Instant) -> Option<String> {
        s.trim(now);
        (s.limited.len() >= REPEATED).then(|| {
            format!(
                "warning: {} rate limited {} calls in the last {} min; it is under load from the agents, or relay.sidecars.{}.rate is above what it allows",
                self.service,
                s.limited.len(),
                WINDOW.as_secs() / 60,
                self.name
            )
        })
    }

    /// After a call, for the reply: on `/verify` (`sgw check`) the warning goes with what it
    /// says; on a command the gateway is given it for its log, once a [`WINDOW`].
    pub fn finish(&self, verify: bool, reply: &mut CommandReply) {
        let now = self.clock.now();
        let mut s = self.lock();
        let Some(w) = self.summary(&mut s, now) else {
            return;
        };
        if verify {
            if let Some(e) = reply.error.as_mut() {
                e.message = format!("{}; {w}", e.message);
            } else {
                let m = reply.message.take().unwrap_or_default();
                reply.message = Some(if m.is_empty() { w } else { format!("{m}; {w}") });
            }
            return;
        }
        if s.warned
            .is_some_and(|t| now.saturating_duration_since(t) < WINDOW)
        {
            return;
        }
        s.warned = Some(now);
        reply.warning = Some(w);
    }
}

/// One command's side of the pace: when it started, and whether it has written.
pub struct Paced {
    pacer: Arc<Pacer>,
    started: Instant,
    wrote: std::sync::atomic::AtomicBool,
}

impl Paced {
    pub fn new(pacer: Arc<Pacer>) -> Self {
        Paced {
            started: pacer.now(),
            pacer,
            wrote: Default::default(),
        }
    }

    /// Before a request, `write` when it changes something: its turn. Up to [`MAX_WAIT`]; once
    /// the command has written, up to [`MAX_WAIT_AFTER_WRITE`], and never past
    /// [`COMMAND_DEADLINE`].
    pub async fn turn(&self, write: bool) -> Result<(), WireError> {
        use std::sync::atomic::Ordering;
        let budget = if self.wrote.load(Ordering::Relaxed) {
            let spent = self.pacer.now().saturating_duration_since(self.started);
            MAX_WAIT_AFTER_WRITE.min(COMMAND_DEADLINE.saturating_sub(spent))
        } else {
            MAX_WAIT
        };
        self.pacer.turn(budget).await?;
        if write {
            self.wrote.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    pub fn observe(&self, status: u16, headers: &HeaderMap) -> Option<(WireError, String)> {
        self.pacer.observe(status, headers)
    }

    /// #739: [`Pacer::at_once`]
    pub fn at_once(&self, most: usize) -> usize {
        self.pacer.at_once(most)
    }
}

/// The gateway's side, for a command sidecar's reply: a refusal as rate limited is audited
/// (sidecar, command, wait), and the sidecar's warning goes to the gateway's log.
pub fn on_reply(audit: &crate::audit::Audit, sidecar: &str, command: &str, reply: &CommandReply) {
    let clean = |m: &str| -> String { m.chars().filter(|c| !c.is_control()).take(500).collect() };
    if let Some(w) = &reply.warning {
        log::warn!("the {sidecar} sidecar: {}", clean(w));
    }
    let Some(e) = reply.error.as_ref().filter(|e| e.status == 429) else {
        return;
    };
    let message = clean(&e.message);
    let wait = wait_in(&message).map(|n| format!("{n}s"));
    let mut fields: Vec<(&str, &str)> = vec![("sidecar", sidecar), ("command", command)];
    if let Some(w) = &wait {
        fields.push(("wait", w));
    }
    fields.push(("message", &message));
    audit.log_edge(
        crate::paths::RELAY_SIDECAR,
        "rate_limited",
        crate::audit::Actor::System,
        &fields,
    );
}

/// An HTTP date (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn http_date(v: &str) -> Option<SystemTime> {
    let t = jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(v)
        .ok()?;
    let secs = u64::try_from(t.as_second()).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
}

/// `Retry-After`: seconds, or an HTTP date, against `now` (the answer's `Date` when it has one).
/// A date already past is no wait.
pub fn retry_after(v: &str, now: SystemTime) -> Option<Duration> {
    let v = v.trim();
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Duration::from_secs(v.parse::<u64>().unwrap_or(u64::MAX)));
    }
    let at = http_date(v)?;
    Some(at.duration_since(now).unwrap_or_default())
}

/// The wait in a message this module wrote ("retry after N s"), for the audit.
pub fn wait_in(message: &str) -> Option<u64> {
    let rest = message.rsplit_once("retry after ")?.1;
    rest.strip_suffix(" s")
        .or_else(|| rest.split_once(" s;").map(|(n, _)| n))?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::super::Upstream;
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Method, Request, Response};
    use hyper_util::rt::TokioIo;

    /// Time that moves only when told to, or when slept.
    struct Manual {
        start: Instant,
        wall: SystemTime,
        offset: Mutex<Duration>,
        slept: Mutex<Vec<Duration>>,
        /// What happens elsewhere while the next sleep lasts, before the time moves on
        meanwhile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Manual {
        fn new() -> Arc<Self> {
            Arc::new(Manual {
                start: Instant::now(),
                wall: SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
                offset: Mutex::default(),
                slept: Mutex::default(),
                meanwhile: Mutex::default(),
            })
        }
        fn advance(&self, d: Duration) {
            *self.offset.lock().unwrap() += d;
        }
        fn slept(&self) -> Vec<Duration> {
            std::mem::take(&mut *self.slept.lock().unwrap())
        }
    }

    impl Clock for Manual {
        fn now(&self) -> Instant {
            self.start + *self.offset.lock().unwrap()
        }
        fn wall(&self) -> SystemTime {
            self.wall + *self.offset.lock().unwrap()
        }
        fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.slept.lock().unwrap().push(d);
            let meanwhile = self.meanwhile.lock().unwrap().take();
            if let Some(f) = meanwhile {
                f();
            }
            self.advance(d);
            Box::pin(std::future::ready(()))
        }
    }

    fn pacer(clock: &Arc<Manual>, rate: Option<Rate>) -> Arc<Pacer> {
        let p = Arc::new(Pacer::with_clock("jira", "jira", clock.clone()));
        p.configure(rate);
        p
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// #739: as many requests at once as can each have their turn within [`MAX_WAIT`]: four at
    /// the default rate, fewer at a slow one, and fewer when the agent has taken the turns
    /// already; each count is one the bucket then admits, and one more it would refuse.
    #[test]
    fn verify_asks_only_as_many_at_once_as_the_bucket_allows() {
        let c = Manual::new();
        assert_eq!(pacer(&c, None).at_once(4), 4);
        let slow = |per_second: f64, burst: u32| pacer(&c, Some(Rate { per_second, burst }));
        // a fresh bucket of one at one a second: the token, then two that wait 1 s and 2 s
        assert_eq!(slow(1.0, 1).at_once(4), 3);
        assert_eq!(slow(0.5, 1).at_once(4), 2);
        assert_eq!(slow(0.1, 1).at_once(4), 1);
        let admits_exactly = |p: &Arc<Pacer>, n: usize| {
            for i in 0..n {
                assert!(p.admit(MAX_WAIT).is_ok(), "request {i} of {n}");
            }
            assert!(p.admit(MAX_WAIT).is_err(), "one past {n}");
        };
        let p = slow(1.0, 1);
        let n = p.at_once(4);
        admits_exactly(&p, n);
        // the agent's commands took the default bucket's twenty turns a moment ago
        let p = pacer(&c, None);
        for _ in 0..20 {
            p.admit(MAX_WAIT).unwrap();
        }
        let n = p.at_once(4);
        assert_eq!(n, 4, "two seconds at ten a second is room for twenty more");
        for _ in 0..16 {
            p.admit(MAX_WAIT).unwrap();
        }
        // four left within the budget, then three, … one
        let n = p.at_once(4);
        assert_eq!(n, 4);
        admits_exactly(&p, n);
        assert_eq!(p.at_once(4), 1, "spent: one at a time");
    }

    /// The default bucket: 20 at once, then a turn every 100 ms; a wait over the budget is
    /// refused with the wait, and takes no turn.
    #[test]
    fn a_burst_over_the_budget_waits_then_is_refused() {
        let c = Manual::new();
        let p = pacer(&c, None);
        for i in 0..20 {
            assert_eq!(p.admit(MAX_WAIT).unwrap(), Duration::ZERO, "call {i}");
        }
        // all at the same instant: each next one waits 100 ms longer
        for i in 1..=20u64 {
            let w = p.admit(MAX_WAIT).unwrap();
            assert!(w.abs_diff(ms(100 * i)) < ms(1), "{i}: {w:?}");
        }
        let e = p.admit(MAX_WAIT).unwrap_err();
        assert_eq!(e.status, 429);
        assert_eq!(
            e.message,
            "too many calls to Jira at once (the sidecar paces them to 10/s); retry after 3 s"
        );
        // the refused one took no turn
        assert!(p.admit(MAX_WAIT).is_err());
        c.advance(Duration::from_secs(5));
        assert_eq!(p.admit(MAX_WAIT).unwrap(), Duration::ZERO);
    }

    /// Calls at the configured rate never wait, however long they go on.
    #[test]
    fn a_steady_rate_passes() {
        let c = Manual::new();
        let p = pacer(
            &c,
            Some(Rate {
                per_second: 15.0,
                burst: 5,
            }),
        );
        for i in 0..1000 {
            assert_eq!(p.admit(Duration::ZERO).unwrap(), Duration::ZERO, "call {i}");
            c.advance(Duration::from_secs_f64(1.0 / 15.0));
        }
    }

    fn one_a_second(c: &Arc<Manual>) -> Arc<Pacer> {
        pacer(
            c,
            Some(Rate {
                per_second: 1.0,
                burst: 1,
            }),
        )
    }

    /// A command of many requests goes on at the rate, each waiting its turn.
    #[tokio::test]
    async fn a_long_command_goes_on_at_the_rate() {
        let c = Manual::new();
        let one = Paced::new(one_a_second(&c));
        for _ in 0..10 {
            one.turn(false).await.unwrap();
        }
        assert_eq!(c.slept(), vec![Duration::from_secs(1); 9]);
    }

    /// A command that has written waits longer rather than be refused half done; a read (a
    /// search sent as a POST is one) does not count as its write.
    #[tokio::test]
    async fn a_command_that_wrote_is_not_refused_for_a_short_wait() {
        let c = Manual::new();
        let p = one_a_second(&c);
        let reader = Paced::new(p.clone());
        let writer = Paced::new(p.clone());
        writer.turn(true).await.unwrap();
        reader.turn(false).await.unwrap();
        c.slept();
        // two waiting ahead: a wait of 3 s
        for _ in 0..2 {
            p.admit(MAX_WAIT).unwrap();
        }
        assert!(reader.turn(false).await.is_err());
        writer.turn(false).await.unwrap();
        assert_eq!(c.slept(), [Duration::from_secs(3)]);
    }

    /// After its write, a command's waits stop short of the gateway's timeout: each is held to
    /// what is left of the [`COMMAND_DEADLINE`] from the command's start.
    #[tokio::test]
    async fn a_command_s_waits_end_before_the_gateway_gives_up() {
        let c = Manual::new();
        let p = one_a_second(&c);
        let one = Paced::new(p.clone());
        one.turn(true).await.unwrap();
        c.advance(Duration::from_secs(90));
        for _ in 0..3 {
            p.admit(MAX_WAIT).unwrap();
        }
        // 3 s, with 10 left
        one.turn(false).await.unwrap();
        assert_eq!(c.slept(), [Duration::from_secs(3)]);
        // at 99 s: a wait of 2 s, with 1 left
        c.advance(Duration::from_secs(6));
        for _ in 0..2 {
            p.admit(MAX_WAIT).unwrap();
        }
        let e = one.turn(false).await.unwrap_err();
        assert_eq!(
            e.message,
            "too many calls to Jira at once (the sidecar paces them to 1/s); retry after 2 s"
        );
    }

    /// A call already waiting for its turn is held by a 429 another call gets meanwhile: it
    /// waits on within its budget, or is refused with the service's wait.
    #[tokio::test]
    async fn a_waiting_call_is_held_by_a_later_429() {
        for (wrote, held) in [(false, false), (true, true)] {
            let c = Manual::new();
            let p = one_a_second(&c);
            let one = Paced::new(p.clone());
            if wrote {
                one.turn(true).await.unwrap();
            } else {
                p.admit(MAX_WAIT).unwrap();
            }
            let other = p.clone();
            *c.meanwhile.lock().unwrap() = Some(Box::new(move || {
                other.observe(429, &headers(&[("retry-after", "3")]));
            }));
            let r = one.turn(false).await;
            if held {
                r.unwrap();
                assert_eq!(c.slept(), [Duration::from_secs(1), Duration::from_secs(2)]);
            } else {
                assert_eq!(
                    r.unwrap_err().message,
                    "rate limited by Jira; retry after 2 s"
                );
                // its turn is given back: after the wait, one turn ahead (the call the
                // service limited took it), not two
                c.advance(Duration::from_secs(2));
                assert_eq!(p.admit(MAX_WAIT).unwrap(), Duration::from_secs(1));
            }
        }
    }

    /// What the service's headers say is forgotten after a while without them, and a rate
    /// they say is not taken below the slowest the configuration may set.
    #[test]
    fn what_the_headers_said_is_forgotten_and_floored() {
        let c = Manual::new();
        let p = pacer(&c, None);
        p.observe(
            200,
            &headers(&[
                ("x-ratelimit-fillrate", "1"),
                ("x-ratelimit-interval-seconds", "3600"),
                ("x-ratelimit-remaining", "0"),
            ]),
        );
        assert_eq!(
            p.admit(Duration::from_secs(60)).unwrap(),
            ms(10_000),
            "0.1/s"
        );
        c.advance(WINDOW + Duration::from_secs(1));
        for _ in 0..20 {
            assert_eq!(p.admit(MAX_WAIT).unwrap(), Duration::ZERO);
        }
    }

    #[test]
    fn retry_after_is_seconds_or_an_http_date() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777); // Sun, 06 Nov 1994 08:49:37 GMT
        assert_eq!(retry_after("120", now), Some(Duration::from_secs(120)));
        assert_eq!(retry_after(" 0 ", now), Some(Duration::ZERO));
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:50:07 GMT", now),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:49:00 GMT", now),
            Some(Duration::ZERO),
            "past"
        );
        for bad in ["", "-5", "1.5", "soon", "Sun, 06 Nov 1994"] {
            assert_eq!(retry_after(bad, now), None, "{bad:?}");
        }
        assert_eq!(
            http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(now),
            "IMF-fixdate"
        );
    }

    #[test]
    fn the_wait_is_read_back_from_the_message() {
        assert_eq!(wait_in("rate limited by Jira; retry after 30 s"), Some(30));
        assert_eq!(
            wait_in("rate limited by Jira; retry after 30 s; warning: x"),
            Some(30)
        );
        assert_eq!(wait_in("Jira answered 500"), None);
    }

    #[test]
    fn a_rate_is_checked() {
        assert!(DEFAULT.check().is_ok());
        for bad in [
            (0.0, 1),
            (f64::NAN, 1),
            (2000.0, 1),
            (1.0, 0),
            (1.0, 20_000),
        ] {
            let r = Rate {
                per_second: bad.0,
                burst: bad.1,
            };
            assert!(r.check().is_err(), "{r:?}");
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    /// Lower rate headers than the configuration are kept to; higher ones change nothing.
    #[test]
    fn the_service_s_headers_lower_the_rate_never_raise_it() {
        let c = Manual::new();
        let p = pacer(&c, None);
        let told = headers(&[
            ("x-ratelimit-limit", "3"),
            ("x-ratelimit-remaining", "1"),
            ("x-ratelimit-fillrate", "2"),
            ("x-ratelimit-interval-seconds", "1"),
        ]);
        assert!(p.observe(200, &told).is_none());
        assert_eq!(p.admit(MAX_WAIT).unwrap(), Duration::ZERO);
        // none left: a turn every 500 ms, the service's 2/s
        let w = p.admit(MAX_WAIT).unwrap();
        assert!(w.abs_diff(ms(500)) < ms(1), "{w:?}");
        // a quiet spell fills only up to the service's 3
        c.advance(Duration::from_secs(60));
        for _ in 0..3 {
            assert_eq!(p.admit(MAX_WAIT).unwrap(), Duration::ZERO);
        }
        assert!(p.admit(MAX_WAIT).unwrap() > Duration::ZERO);

        let c = Manual::new();
        let p = pacer(&c, None);
        let generous = headers(&[
            ("x-ratelimit-limit", "500"),
            ("x-ratelimit-fillrate", "100"),
            ("x-ratelimit-interval-seconds", "1"),
            ("x-ratelimit-remaining", "nonsense"),
        ]);
        assert!(p.observe(200, &generous).is_none());
        for _ in 0..20 {
            assert_eq!(p.admit(MAX_WAIT).unwrap(), Duration::ZERO);
        }
        let w = p.admit(MAX_WAIT).unwrap();
        assert!(w.abs_diff(ms(100)) < ms(1), "the configured 10/s: {w:?}");
    }

    /// A 429 holds every call back until Retry-After; the first after it goes at once.
    #[test]
    fn a_429_holds_calls_back_until_retry_after() {
        let c = Manual::new();
        let p = pacer(&c, None);
        p.admit(MAX_WAIT).unwrap();
        let (e, detail) = p.observe(429, &headers(&[("retry-after", "30")])).unwrap();
        assert_eq!(
            (e.status, e.message.as_str()),
            (429, "rate limited by Jira; retry after 30 s")
        );
        assert_eq!(detail, "429; held back 30 s (retry-after: 30)");
        let e = p.admit(MAX_WAIT).unwrap_err();
        assert_eq!(e.message, "rate limited by Jira; retry after 30 s");
        c.advance(Duration::from_secs(29));
        assert_eq!(p.admit(MAX_WAIT).unwrap(), Duration::from_secs(1));
        c.advance(Duration::from_secs(1));
        // one waiting from before, then the rate
        let w = p.admit(MAX_WAIT).unwrap();
        assert!(w <= ms(101), "{w:?}");

        // no Retry-After: a second; a 503 with one is held back too, one without is not
        let c = Manual::new();
        let p = pacer(&c, None);
        let (e, _) = p.observe(429, &HeaderMap::new()).unwrap();
        assert_eq!(e.message, "rate limited by Jira; retry after 1 s");
        let (e, _) = p
            .observe(503, &headers(&[("retry-after", "99999999")]))
            .unwrap();
        assert_eq!(
            e.message,
            format!(
                "Jira is unavailable (503); retry after {} s",
                MAX_BACKOFF.as_secs()
            ),
            "held to the cap"
        );
        assert!(p.observe(503, &HeaderMap::new()).is_none());
    }

    /// Retry-After as a date is against the answer's own Date when it has one, else the clock.
    #[test]
    fn a_retry_after_date_is_read_against_the_answer_s_date() {
        let c = Manual::new();
        let p = pacer(&c, None);
        let (e, _) = p
            .observe(
                429,
                &headers(&[
                    ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
                    ("retry-after", "Sun, 06 Nov 1994 08:49:44 GMT"),
                ]),
            )
            .unwrap();
        assert_eq!(e.message, "rate limited by Jira; retry after 7 s");
        let secs = (c.wall() + Duration::from_secs(12))
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let at = jiff::Timestamp::from_second(secs as i64).unwrap();
        let date = jiff::fmt::rfc2822::DateTimePrinter::new()
            .timestamp_to_rfc9110_string(&at)
            .unwrap();
        let (e, _) = p.observe(429, &headers(&[("retry-after", &date)])).unwrap();
        assert_eq!(e.message, "rate limited by Jira; retry after 12 s");
    }

    /// Three limited calls within ten minutes: one warning for the gateway's log a window, and
    /// on every `/verify`; older ones are forgotten.
    #[test]
    fn repeated_429s_make_one_warning() {
        let c = Manual::new();
        let p = pacer(&c, None);
        let limited = headers(&[("retry-after", "1")]);
        let mut reply = CommandReply::default();
        for _ in 0..2 {
            p.observe(429, &limited);
            c.advance(Duration::from_secs(60));
        }
        p.finish(false, &mut reply);
        assert_eq!(reply.warning, None);
        p.observe(429, &limited);
        p.finish(false, &mut reply);
        assert_eq!(
            reply.warning.as_deref(),
            Some("warning: Jira rate limited 3 calls in the last 10 min; it is under load from the agents, or relay.sidecars.jira.rate is above what it allows")
        );
        let mut again = CommandReply::default();
        p.observe(429, &limited);
        p.finish(false, &mut again);
        assert_eq!(again.warning, None, "once a window");
        let mut check = CommandReply {
            message: Some("signed in as bot".into()),
            ..CommandReply::default()
        };
        p.finish(true, &mut check);
        assert!(
            check
                .message
                .as_deref()
                .unwrap()
                .starts_with("signed in as bot; warning: Jira rate limited 4 calls"),
            "{:?}",
            check.message
        );
        c.advance(WINDOW + Duration::from_secs(1));
        let mut later = CommandReply::default();
        p.finish(true, &mut later);
        assert_eq!(later.message, None, "forgotten");
    }

    /// A local service that answers 200 with Jira Data Center's rate headers until `burst`
    /// requests, then 429 with Retry-After.
    async fn limited_service(
        burst: usize,
        retry_after: &'static str,
    ) -> (String, Arc<Mutex<usize>>) {
        let seen: Arc<Mutex<usize>> = Arc::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let counter = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let counter = counter.clone();
                tokio::spawn(async move {
                    let svc =
                        hyper::service::service_fn(move |_req: Request<hyper::body::Incoming>| {
                            let counter = counter.clone();
                            async move {
                                let n = {
                                    let mut c = counter.lock().unwrap();
                                    *c += 1;
                                    *c
                                };
                                let left = burst.saturating_sub(n);
                                let mut r = Response::builder()
                                    .header("x-ratelimit-limit", burst.to_string())
                                    .header("x-ratelimit-remaining", left.to_string())
                                    .header("x-ratelimit-fillrate", "4")
                                    .header("x-ratelimit-interval-seconds", "1");
                                let body = if n > burst {
                                    r = r.status(429).header("retry-after", retry_after);
                                    "<html>slow down</html>"
                                } else {
                                    "{}"
                                };
                                Ok::<_, std::convert::Infallible>(
                                    r.body(Full::new(Bytes::from_static(body.as_bytes())))
                                        .unwrap(),
                                )
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, seen)
    }

    /// Through the upstream client: once a command has written, its next request waits its turn
    /// where a command that has not would be refused.
    #[tokio::test]
    async fn the_upstream_client_waits_after_a_write() {
        let (addr, _) = limited_service(1000, "1").await;
        let c = Manual::new();
        let p = pacer(
            &c,
            Some(Rate {
                per_second: 1.0,
                burst: 1,
            }),
        );
        let call = || async {
            Upstream::new(Some("svc.example"), None, Some(&addr))
                .await
                .unwrap()
                .plain_http()
                .paced(p.clone())
        };
        let writer = call().await;
        writer.send(Method::PUT, "/x", &[], None).await.unwrap();
        // a search sent as a POST reads
        let reader = call().await;
        c.advance(Duration::from_secs(1));
        reader
            .send_read(Method::POST, "/search", &[], None)
            .await
            .unwrap();
        // two waiting ahead: 3 s
        for _ in 0..2 {
            p.admit(MAX_WAIT).unwrap();
        }
        let e = reader.send(Method::GET, "/x", &[], None).await.unwrap_err();
        assert_eq!(
            e.message,
            "too many calls to Jira at once (the sidecar paces them to 1/s); retry after 3 s"
        );
        assert!(c.slept().is_empty());
        writer.send(Method::GET, "/x", &[], None).await.unwrap();
        assert_eq!(c.slept(), [Duration::from_secs(3)]);
    }

    /// The rate in a refusal is rounded: a header-derived rate is any fraction.
    #[test]
    fn a_refusal_rounds_the_rate() {
        let c = Manual::new();
        let p = pacer(&c, None);
        p.observe(
            200,
            &headers(&[
                ("x-ratelimit-fillrate", "10"),
                ("x-ratelimit-interval-seconds", "60"),
                ("x-ratelimit-remaining", "0"),
            ]),
        );
        let e = p.admit(MAX_WAIT).unwrap_err();
        assert_eq!(
            e.message,
            "too many calls to Jira at once (the sidecar paces them to 0.17/s); retry after 6 s"
        );
    }

    /// Through the upstream client: a service that 429s after a burst. Its headers slow the
    /// sidecar down before the 429; the 429 is the agent's error with the wait, recorded with
    /// what the service said; and nothing more is sent until the wait is over.
    #[tokio::test]
    async fn the_upstream_client_is_paced_and_says_the_wait() {
        let (addr, seen) = limited_service(3, "8").await;
        let c = Manual::new();
        let p = pacer(&c, None);
        let call = || async {
            Upstream::new(Some("svc.example"), None, Some(&addr))
                .await
                .unwrap()
                .plain_http()
                .paced(p.clone())
        };
        let u = call().await;
        for _ in 0..3 {
            let (status, _) = u.send(Method::GET, "/x", &[], None).await.unwrap();
            assert_eq!(status, 200);
        }
        assert!(c.slept().is_empty());
        let e = u.send(Method::GET, "/x", &[], None).await.unwrap_err();
        // the service's 4/s, once it said none was left
        assert_eq!(c.slept(), [ms(250)]);
        assert_eq!(
            (e.status, e.message.as_str()),
            (429, "rate limited by Jira; retry after 8 s")
        );
        let last = u.calls().pop().unwrap();
        assert_eq!(last.status, 429);
        assert!(
            last.detail
                .as_deref()
                .unwrap()
                .starts_with("429; held back 8 s (retry-after: 8"),
            "{:?}",
            last.detail
        );
        assert_eq!(*seen.lock().unwrap(), 4);
        // the next command is refused without asking the service
        let u = call().await;
        let e = u.send(Method::GET, "/x", &[], None).await.unwrap_err();
        assert_eq!(e.message, "rate limited by Jira; retry after 8 s");
        assert!(u.calls().is_empty(), "nothing was sent");
        assert_eq!(*seen.lock().unwrap(), 4);
        c.advance(Duration::from_secs(8));
        let e = u.send(Method::GET, "/x", &[], None).await.unwrap_err();
        assert_eq!(e.status, 429, "asked again once the wait is over");
        assert_eq!(*seen.lock().unwrap(), 5);
    }
}
