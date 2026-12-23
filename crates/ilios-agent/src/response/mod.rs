//! Host actions of the privileged helper: `isolate_host`, `release_host` and
//! `stop_process`, ordered by the server with a signed document
//! (docs/security/SECURITY.md, section 13).
//!
//! Switched off unless `[response]` in `agent.toml` says otherwise. The main
//! process only passes orders on: everything they are checked against is in
//! the configuration or in the helper's own directory:
//!
//! ```text
//! <helper dir>/update.pub               key of the server ([`crate::trust`])
//! <helper dir>/server.json              id of this agent, address of the server,
//!                                       and what an administrator's lookup of it found
//! <helper dir>/response/orders.json     orders seen; an id is used once
//! <helper dir>/response/isolation.json  isolation in force, with its end
//! <helper dir>/response/release         an administrator asked to end it
//! <helper dir>/response/recheck         an administrator asks what is possible
//! <helper dir>/response/status.json     what the helper found possible
//! ```

pub mod cli;
pub mod firewall;
pub mod network;
pub mod process;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use ilios_core::response::{
    IsolationState, MAX_ORDER_BYTES, OrderReport, OrderState, ResponseAction, ResponseKind, ResponseOrder, ResponseSettings, ResponseState,
};
use ilios_core::{Event, Severity};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::config::{AgentConfig, ResponseConfig};
use crate::runtime::agent_event;
use firewall::{Allowed, Firewall};
use network::Network;
use process::Processes;

/// The server has to answer within this time after isolating.
pub const CHECK_TIME: Duration = Duration::from_secs(120);
/// How much longer than [`CHECK_TIME`] the operating system keeps an isolation
/// that nobody confirms.
const CHECK_MARGIN: Duration = Duration::from_secs(60);
/// How often [`Responder::tick`] is called.
pub const TICK: Duration = Duration::from_secs(5);
/// How often it is looked at whether the allowed actions are possible.
const SETTINGS_INTERVAL: Duration = Duration::from_secs(600);
/// The same while one of them is not: the network may only be starting.
const UNAVAILABLE_INTERVAL: Duration = Duration::from_secs(60);
/// Rules that something else removed are set up again for this long before the
/// isolation is given up: what keeps them may only be restarting.
const RESTORE_TIME: Duration = Duration::from_secs(120);
/// Used ids are kept this long after the order expired.
const KEEP_DAYS: i64 = 90;
const MAX_ORDERS: usize = 5000;
/// Orders named in a heartbeat.
const REPORTED: usize = 10;
/// Events about orders that nobody has signed, at most one in this time: the
/// main process could send them without end.
const UNSIGNED_INTERVAL: Duration = Duration::from_secs(60);
/// A clock that was set back by more than this ends an isolation.
const CLOCK_TOLERANCE_MINUTES: i64 = 5;

/// Wall clock and a clock that is never set.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    pub utc: DateTime<Utc>,
    pub mono: Instant,
}

impl Now {
    pub fn get() -> Now {
        Now { utc: Utc::now(), mono: Instant::now() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    id: Uuid,
    kind: ResponseKind,
    state: OrderState,
    detail: String,
    at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

/// `isolation.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Isolation {
    order_id: Uuid,
    since: DateTime<Utc>,
    until: DateTime<Utc>,
    confirmed: bool,
    servers: Vec<IpAddr>,
    port: u16,
    /// The confirmed isolation that this one replaces once it is confirmed
    /// itself. If it fails, the earlier one goes on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<Box<Isolation>>,
    /// The start of the computer in which its rules were set up
    /// ([`Firewall::boot_id`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot: Option<String>,
}

impl Isolation {
    fn allowed(&self) -> Allowed {
        Allowed { servers: self.servers.clone(), port: self.port }
    }

    /// What is left of a record that could not be deleted.
    fn is_ended(&self) -> bool {
        self.until <= self.since
    }

    /// The longest time for which its rules or those of the previous one last.
    fn rules_left(&self, now: Now) -> Duration {
        self.previous.as_ref().map_or(Duration::ZERO, |p| p.time_left(now)).max(self.time_left(now))
    }

    fn time_left(&self, now: Now) -> Duration {
        if clock_went_back(self, now) {
            return Duration::ZERO;
        }
        (self.until - now.utc).to_std().unwrap_or_default().min(max_time())
    }
}

/// `status.json`: what the helper itself found, for `ilios-agent response
/// check`, which runs outside of its sandbox and would find something else.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Status {
    at: DateTime<Utc>,
    /// The content of `recheck` that this answers.
    asked: Option<Uuid>,
    actions: Vec<Finding>,
}

/// Whether an allowed action would work, and how or why not.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Finding {
    action: ResponseKind,
    possible: bool,
    text: String,
}

#[derive(Debug, Clone)]
struct Active {
    saved: Isolation,
    ends: Instant,
    /// Not confirmed yet: when it is given up.
    check_by: Option<Instant>,
    /// Since when its rules are missing.
    gone: Option<Instant>,
    /// Its rules are known not to exist.
    absent: bool,
    /// When rules that cannot be removed have run out by themselves: the
    /// kernel was told the time (Linux; on Windows they can always be removed).
    expired: Instant,
    /// Why it has to end, while its rules cannot be removed.
    ending: Option<String>,
}

impl Active {
    /// This one, or the one that goes on when this one fails.
    fn confirmed(&self) -> Option<Isolation> {
        if self.check_by.is_none() { Some(self.saved.clone()) } else { self.saved.previous.as_deref().cloned() }
    }

    fn new(saved: Isolation, ends: Instant, check_by: Option<Instant>) -> Active {
        let expired = check_by.map_or(ends, |c| c + CHECK_MARGIN);
        Active { saved, ends, check_by, gone: None, absent: false, expired, ending: None }
    }
}

#[derive(Default)]
struct Inner {
    orders: Vec<Entry>,
    /// The list of used ids cannot be read: no order is accepted.
    unreadable: Option<String>,
    active: Option<Active>,
    unsigned_reported: Option<Instant>,
    settings_checked: Option<Instant>,
}

/// What the helper tells the main process.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub settings: ResponseSettings,
    pub state: ResponseState,
}

/// The parts that change something on the computer.
#[derive(Clone)]
pub struct Tools {
    pub firewall: Arc<dyn Firewall>,
    pub processes: Arc<dyn Processes>,
    pub network: Arc<dyn Network>,
}

impl Tools {
    /// Those of the operating system.
    pub fn system() -> Tools {
        Tools { firewall: firewall::system(), processes: process::system(), network: network::system() }
    }
}

/// Carries out orders. All methods that take [`Now`] may block (they start
/// programs and resolve names): call them on a blocking thread. They return
/// the events to report.
pub struct Responder {
    cfg: ResponseConfig,
    /// From `agent.toml`; otherwise the pinned one counts.
    server_url: Option<String>,
    helper_dir: PathBuf,
    dir: PathBuf,
    tools: Tools,
    inner: Mutex<Inner>,
    report: watch::Sender<Report>,
}

impl Responder {
    /// `helper_dir` must have been prepared.
    pub fn new(cfg: &AgentConfig, helper_dir: &Path, tools: Tools) -> Responder {
        let settings =
            ResponseSettings { enabled: cfg.response.enabled, actions: names(&cfg.response.allowed()), unavailable: Default::default() };
        Responder {
            cfg: cfg.response.clone(),
            server_url: cfg.server_url.clone(),
            helper_dir: helper_dir.to_path_buf(),
            dir: helper_dir.join("response"),
            tools,
            inner: Mutex::default(),
            report: watch::Sender::new(Report { settings, ..Default::default() }),
        }
    }

    /// Follow what is reported.
    pub fn subscribe(&self) -> watch::Receiver<Report> {
        self.report.subscribe()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether there is anything to look after: without `[response]` and
    /// without a trace of an earlier one the helper does nothing here.
    pub fn is_idle(&self) -> bool {
        !self.cfg.enabled && !self.dir.exists()
    }

    /// Take up what an earlier process left.
    pub fn start(&self, now: Now) -> Vec<Event> {
        if self.is_idle() {
            return Vec::new();
        }
        let mut events = Vec::new();
        let mut st = self.lock();
        if let Err(e) = crate::trust::prepare(&self.dir) {
            st.unreadable = Some(format!("{e:#}"));
        } else {
            match read_json::<Vec<Entry>>(&self.dir.join("orders.json")) {
                Ok(o) => st.orders = o.unwrap_or_default(),
                Err(e) => st.unreadable = Some(format!("{e:#}")),
            }
        }
        if let Some(e) = &st.unreadable {
            tracing::error!(error = %e, "the list of used orders cannot be read; no host action is accepted");
        }
        self.resume(&mut st, now, &mut events);
        // What is still open was interrupted.
        let open: Vec<Uuid> = st.orders.iter().filter(|o| o.state == OrderState::Running).map(|o| o.id).collect();
        for id in open {
            let (state, detail) = match &st.active {
                Some(a) if a.saved.order_id == id && a.saved.confirmed => (OrderState::Executed, until(&a.saved)),
                _ => (OrderState::Failed, "the agent was stopped before it was done".to_string()),
            };
            events.push(self.finish(&mut st, id, state, &detail, now));
        }
        self.check_settings(&mut st, now);
        self.publish(&st);
        events
    }

    /// Put an isolation back in force for the time that is left, or end it.
    fn resume(&self, st: &mut Inner, now: Now, events: &mut Vec<Event>) {
        let saved = match read_json::<Isolation>(&self.dir.join("isolation.json")) {
            Ok(Some(s)) if !s.is_ended() => s,
            other => {
                if let Err(e) = other {
                    tracing::error!(error = %format!("{e:#}"), "the state of the isolation cannot be read; it is lifted");
                }
                // Rules without a record: a stop between two steps.
                if self.tools.firewall.in_force().unwrap_or(false) {
                    self.undo();
                }
                self.forget();
                return;
            }
        };
        let left = saved.time_left(now);
        let confirmed = saved.confirmed;
        // With a clock that cannot be trusted the kernel may keep the rules for the longest time there is.
        let expired = now.mono + if clock_went_back(&saved, now) { max_time() } else { saved.rules_left(now) };
        let absent = saved.boot.is_some() && saved.boot != self.tools.firewall.boot_id();
        let active = Active::new(saved, now.mono + left, (!confirmed).then_some(now.mono));
        st.active = Some(Active { expired, absent, ..active });
        if !self.cfg.allows(ResponseKind::IsolateHost) {
            events.extend(self.end(st, "host actions were switched off on this computer", now));
        } else if self.release_asked() || (confirmed && left.is_zero()) {
            self.end_if_due(st, now, events);
        } else if !confirmed {
            events.extend(self.give_up(st, "the agent was stopped before the server had answered", now));
        } else {
            tracing::warn!("this computer was isolated when the helper stopped; the isolation continues");
            events.extend(self.set_up_again(st, now));
        }
    }

    /// Check and carry out an order that the main process passed on.
    pub fn order(&self, document: &[u8], signature: &str, now: Now) -> Vec<Event> {
        let mut st = self.lock();
        let events = self.handle(&mut st, document, signature, now);
        self.publish(&st);
        events
    }

    fn handle(&self, st: &mut Inner, document: &[u8], signature: &str, now: Now) -> Vec<Event> {
        let order = match self.verify(document, signature) {
            Ok(o) => o,
            Err(refusal) => {
                tracing::error!(reason = %refusal.why, "order refused");
                if st.unsigned_reported.is_some_and(|t| now.mono.duration_since(t) < UNSIGNED_INTERVAL) {
                    return Vec::new();
                }
                st.unsigned_reported = Some(now.mono);
                // Only a claim, for the server to find its order; nothing is stored about it.
                let id = serde_json::from_slice::<serde_json::Value>(document).ok().and_then(|v| v["id"].as_str()?.parse::<Uuid>().ok());
                let severity = if refusal.forged { Severity::High } else { Severity::Medium };
                let mut ev = agent_event("response_refused", severity, format!("order for a host action refused: {}", refusal.why))
                    .field("state", "refused")
                    .field("detail", refusal.why);
                if let Some(id) = id {
                    ev = ev.field("order_id", id.to_string());
                }
                return vec![ev];
            }
        };
        // The server repeats an order until it knows the result.
        if st.orders.iter().any(|o| o.id == order.id) {
            return Vec::new();
        }
        let kind = order.action.kind();
        // It must work when nothing can be stored, for example on a full disk. All that a second
        // use of the order could do is to end an isolation, in the few minutes before it expires.
        let ends_isolation = kind == ResponseKind::ReleaseHost;
        let refused = if !self.cfg.allows(kind) {
            Err(format!("{kind} is not allowed in agent.toml"))
        } else if let Some(e) = st.unreadable.as_ref().filter(|_| !ends_isolation) {
            Err(format!("the list of used orders cannot be read ({e})"))
        } else {
            order.check_time(now.utc)
        };
        st.orders.retain(|o| o.expires_at > now.utc - chrono::Duration::days(KEEP_DAYS));
        if st.orders.len() >= MAX_ORDERS && !ends_isolation {
            return vec![refusal_event(&order, "too many orders are remembered already")];
        }
        st.orders.push(Entry {
            id: order.id,
            kind,
            state: OrderState::Running,
            detail: String::new(),
            at: now.utc,
            expires_at: order.expires_at,
        });
        if let Err(why) = refused {
            return vec![self.finish(st, order.id, OrderState::Refused, &why, now)];
        }
        // Before anything is done: an order must not be carried out twice.
        if let Err(e) = self.save_orders(st)
            && !ends_isolation
        {
            st.orders.pop();
            return vec![refusal_event(&order, &format!("its id cannot be stored ({e:#})"))];
        }
        tracing::warn!(order = %order.id, action = ?order.action, "carrying out an order of the server");
        match &order.action {
            ResponseAction::IsolateHost { hours } => self.isolate(st, &order, *hours, now),
            ResponseAction::ReleaseHost {} => self.release(st, &order, now),
            ResponseAction::StopProcess { pid, start_time, exe } => {
                let target = process::Target { pid: *pid, start_time: *start_time, exe: exe.clone() };
                let (state, detail) = match process::stop(&*self.tools.processes, &target) {
                    Ok(d) => (OrderState::Executed, d),
                    Err(process::StopError::Refused(why)) => (OrderState::Refused, why),
                    Err(process::StopError::Failed(e)) => (OrderState::Failed, format!("{e:#}")),
                };
                let ev = self.finish(st, order.id, state, &detail, now).field("pid", *pid).field("exe", exe.clone());
                vec![ev]
            }
        }
    }

    /// Everything that does not depend on earlier orders.
    fn verify(&self, document: &[u8], signature: &str) -> Result<ResponseOrder, Refusal> {
        let no = |why: &str| Refusal { why: why.into(), forged: false };
        if !self.cfg.enabled {
            return Err(no("host actions are not enabled in agent.toml"));
        }
        if document.len() > MAX_ORDER_BYTES {
            return Err(no("the order is too large"));
        }
        let key = crate::trust::pinned_key(&self.helper_dir)
            .map_err(|e| no(&format!("{e:#}")))?
            .ok_or_else(|| no("no key of the server is pinned; run `ilios-agent pin-update-key` as administrator"))?;
        ilios_pki::signing::verify_order(&key, document, signature)
            .map_err(|_| Refusal { why: "it is not signed by the server of this agent".into(), forged: true })?;
        let order = ResponseOrder::parse(document).map_err(|e| no(&e))?;
        let me = crate::trust::pinned_server(&self.helper_dir)
            .map_err(|e| no(&format!("{e:#}")))?
            .ok_or_else(|| no("the id of this agent is not pinned; run `ilios-agent pin-update-key` as administrator"))?;
        if order.agent_id != me.agent_id {
            return Err(no(
                "it is for another agent than the one pinned here (after a new enrollment run `ilios-agent pin-update-key` as administrator)",
            ));
        }
        Ok(order)
    }

    fn isolate(&self, st: &mut Inner, order: &ResponseOrder, hours: u8, now: Now) -> Vec<Event> {
        // First whether it can be done at all: without the network of the host the rest is not known either.
        let allowed = match self.tools.firewall.check().and_then(|_| self.server()) {
            Ok((a, _)) => a,
            Err(e) => return vec![self.finish(st, order.id, OrderState::Refused, &format!("{e:#}"), now)],
        };
        let time = Duration::from_secs(u64::from(hours) * 3600);
        // One that is to end does not come back when this one fails.
        let ending = st.active.as_ref().and_then(|a| if self.release_requested() { Some(BY_ADMIN.to_string()) } else { a.ending.clone() });
        let before = st.active.take();
        let saved = Isolation {
            order_id: order.id,
            since: now.utc,
            until: now.utc + chrono::Duration::hours(i64::from(hours)),
            confirmed: false,
            servers: allowed.servers.clone(),
            port: allowed.port,
            previous: before.as_ref().filter(|_| ending.is_none()).and_then(Active::confirmed).map(Box::new),
            boot: None,
        };
        // A request to end an earlier isolation does not concern this one.
        let _ = std::fs::remove_file(self.dir.join("release"));
        // The record first: whatever happens next, it is ended by it.
        let done = self.save_isolation(&saved).and_then(|()| self.tools.firewall.isolate(&allowed, CHECK_TIME + CHECK_MARGIN));
        let mut active = Active::new(saved, now.mono + time, Some(now.mono + CHECK_TIME));
        if let (Err(_), Some(b)) = (&done, &before) {
            // Its rules are still the ones from before.
            (active.expired, active.absent) = (active.expired.max(b.expired), b.absent);
        }
        st.active = Some(active);
        let mut events = Vec::new();
        if let Some(b) = before {
            if let (Some(why), Some(p)) = (&ending, b.confirmed()) {
                events.push(released(&p, why));
            }
            if b.check_by.is_some() {
                events.push(self.finish(st, b.saved.order_id, OrderState::Failed, REPLACED, now));
            }
        }
        if let Err(e) = done {
            events.extend(self.give_up(st, &format!("the isolation could not be set up and was undone: {e:#}"), now));
            return events;
        }
        tracing::warn!(servers = ?allowed.servers, port = allowed.port, "this computer is isolated; waiting for an answer of the server");
        // The result follows when the server has answered, or has not.
        events
    }

    /// The server has answered a request sent after the isolation `order`.
    pub fn answered(&self, order: Uuid, now: Now) -> Vec<Event> {
        let mut st = self.lock();
        let Some(a) = st.active.clone().filter(|a| a.check_by.is_some() && a.ending.is_none() && a.saved.order_id == order) else {
            return Vec::new();
        };
        let previous = a.saved.previous.clone();
        let saved = Isolation { confirmed: true, previous: None, ..a.saved };
        let left = a.ends.saturating_duration_since(now.mono);
        if let Some(active) = &mut st.active {
            active.expired = a.ends;
        }
        let fw = &self.tools.firewall;
        let done = self.save_isolation(&saved).and_then(|()| fw.extend(left).or_else(|_| fw.isolate(&saved.allowed(), left)));
        let events = match done {
            Ok(()) => {
                let detail = until(&saved);
                st.active = Some(Active::new(saved, a.ends, None));
                let mut events: Vec<Event> = previous.iter().map(|p| released(p, REPLACED)).collect();
                events.push(self.finish(&mut st, order, OrderState::Executed, &detail, now));
                events
            }
            Err(e) => self.give_up(&mut st, &format!("the isolation could not be kept and was undone: {e:#}"), now),
        };
        self.publish(&st);
        events
    }

    fn release(&self, st: &mut Inner, order: &ResponseOrder, now: Now) -> Vec<Event> {
        let Some(a) = st.active.clone() else {
            return vec![self.finish(st, order.id, OrderState::Executed, "this computer was not isolated", now)];
        };
        let why = if a.check_by.is_some() { "released before the server had answered" } else { "released by an order of the server" };
        let mut events = self.end(st, why, now);
        events.push(if st.active.is_some() {
            self.finish(st, order.id, OrderState::Failed, "the rules cannot be removed now; it is tried again", now)
        } else {
            self.finish(st, order.id, OrderState::Executed, "the isolation was ended", now)
        });
        events
    }

    /// Called every [`TICK`].
    pub fn tick(&self, now: Now) -> Vec<Event> {
        let mut st = self.lock();
        let mut events = Vec::new();
        if st.active.is_some() {
            self.end_if_due(&mut st, now, &mut events);
        }
        if st.active.is_none() && self.dir.join("isolation.json").exists() {
            // It could not be deleted.
            self.forget();
        }
        let mut again = false;
        if let Some(a) = &mut st.active {
            if let Ok(yes) = self.tools.firewall.in_force() {
                a.absent = !yes;
            }
            // Also while that cannot be found out, when setting them up has failed before.
            again = a.ending.is_none() && (a.absent || a.gone.is_some());
        }
        if again {
            // For example `nft flush ruleset` by another service, or a restart of the Base Filtering Engine.
            tracing::warn!("the rules of the isolation are gone; setting them up again");
            events.extend(self.set_up_again(&mut st, now));
        }
        let interval = if self.report.borrow().settings.unavailable.is_empty() { SETTINGS_INTERVAL } else { UNAVAILABLE_INTERVAL };
        let due = self.cfg.enabled && st.settings_checked.is_none_or(|t| now.mono.duration_since(t) >= interval);
        if due || self.dir.join("recheck").exists() {
            self.check_settings(&mut st, now);
        }
        self.publish(&st);
        events
    }

    fn end_if_due(&self, st: &mut Inner, now: Now, events: &mut Vec<Event>) {
        let Some(a) = st.active.clone() else { return };
        let given_up = a.check_by.is_some_and(|t| now.mono >= t);
        let why = if self.release_requested() {
            BY_ADMIN
        } else if let Some(why) = &a.ending {
            why.as_str()
        } else if given_up {
            let why = "the server could not be reached within 2 minutes after isolating; the isolation was lifted";
            events.extend(self.give_up(st, why, now));
            return;
        } else if clock_went_back(&a.saved, now) {
            "the clock was set back"
        } else if now.mono >= a.ends || now.utc >= a.saved.until {
            "the time is over"
        } else {
            return;
        };
        events.extend(self.end(st, why, now));
    }

    /// The isolation that is not confirmed yet has failed: go on with the one
    /// from before, if there was one, or end it.
    fn give_up(&self, st: &mut Inner, why: &str, now: Now) -> Vec<Event> {
        let Some(a) = st.active.clone() else { return Vec::new() };
        if let Some(p) = a.saved.previous.filter(|p| !p.time_left(now).is_zero()) {
            let left = p.time_left(now);
            match self.save_isolation(&p).and_then(|()| self.tools.firewall.isolate(&p.allowed(), left)) {
                Ok(()) => {
                    let detail = format!("{why}; the isolation from before goes on ({})", until(&p));
                    st.active = Some(Active::new(*p, now.mono + left, None));
                    return vec![self.finish(st, a.saved.order_id, OrderState::Failed, &detail, now)];
                }
                Err(e) => tracing::error!(error = %format!("{e:#}"), "the isolation from before cannot be continued"),
            }
        }
        self.end(st, why, now)
    }

    /// Put the rules of the isolation back in force. As long as that fails it
    /// is tried again with every tick, for a while.
    fn set_up_again(&self, st: &mut Inner, now: Now) -> Vec<Event> {
        let Some(a) = &mut st.active else { return Vec::new() };
        let until = a.check_by.map_or(a.ends, |c| c + CHECK_MARGIN);
        let Err(e) = self.tools.firewall.isolate(&a.saved.allowed(), until.saturating_duration_since(now.mono)) else {
            (a.gone, a.absent, a.expired) = (None, false, until);
            if a.saved.boot != self.tools.firewall.boot_id()
                && let Err(e) = self.save_isolation(&a.saved)
            {
                tracing::error!(error = %format!("{e:#}"), "the record of the isolation cannot be renewed");
            }
            return Vec::new();
        };
        let gone = *a.gone.get_or_insert(now.mono);
        let unconfirmed = a.check_by.is_some();
        tracing::error!(error = %format!("{e:#}"), "the rules of the isolation cannot be set up again");
        a.absent |= self.undo();
        if now.mono.duration_since(gone) < RESTORE_TIME {
            return Vec::new();
        }
        let why = format!("its rules were removed by something else and could not be set up again: {e:#}");
        if unconfirmed { self.give_up(st, &why, now) } else { self.end(st, &why, now) }
    }

    /// End the isolation and report it. When there may be rules that cannot be
    /// removed it is tried again with the next tick, and nothing is returned.
    fn end(&self, st: &mut Inner, why: &str, now: Now) -> Vec<Event> {
        let lifted = self.undo();
        if let Some(a) = st.active.as_mut().filter(|a| !lifted && !a.absent && now.mono < a.expired) {
            a.ending = Some(why.to_string());
            return Vec::new();
        }
        self.forget();
        let Some(a) = st.active.take() else { return Vec::new() };
        tracing::warn!(reason = why, "this computer is not isolated any more");
        if a.check_by.is_none() {
            return vec![released(&a.saved, why)];
        }
        let mut events = vec![self.finish(st, a.saved.order_id, OrderState::Failed, why, now)];
        events.extend(a.saved.previous.map(|p| released(&p, why)));
        events
    }

    fn undo(&self) -> bool {
        match self.tools.firewall.lift() {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "the rules of the isolation cannot be removed");
                false
            }
        }
    }

    /// Delete the record. One that stays would isolate the computer again after
    /// a restart, so it is at least marked as ended.
    fn forget(&self) {
        let _ = std::fs::remove_file(self.dir.join("release"));
        let record = self.dir.join("isolation.json");
        let Err(e) = std::fs::remove_file(&record) else { return };
        if e.kind() == std::io::ErrorKind::NotFound {
            return;
        }
        let ended = match read_json::<Isolation>(&record) {
            Ok(Some(i)) if i.is_ended() => return,
            Ok(Some(i)) => serde_json::to_vec(&Isolation { until: i.since, previous: None, ..i }).unwrap_or_default(),
            _ => Vec::new(),
        };
        // In place: what prevents deleting often prevents replacing as well.
        let marked = crate::fsutil::write_atomic(&record, &ended).or_else(|_| std::fs::write(&record, &ended));
        match marked {
            Ok(()) => tracing::warn!(error = %e, "the record of the ended isolation cannot be deleted; it is marked as ended"),
            Err(w) => tracing::error!(
                "the record {} of the ended isolation can be neither deleted ({e}) nor changed ({w}); delete it, or this computer \
                 is isolated again when the helper starts",
                record.display()
            ),
        }
    }

    fn release_requested(&self) -> bool {
        self.release_asked() || !self.dir.join("isolation.json").exists()
    }

    fn release_asked(&self) -> bool {
        self.dir.join("release").exists()
    }

    /// Store the result of an order and describe it.
    fn finish(&self, st: &mut Inner, id: Uuid, state: OrderState, detail: &str, now: Now) -> Event {
        let mut kind = None;
        if let Some(o) = st.orders.iter_mut().find(|o| o.id == id) {
            (o.state, o.detail, o.at) = (state, detail.to_string(), now.utc);
            kind = Some(o.kind);
        }
        if let Err(e) = self.save_orders(st) {
            tracing::error!(error = %format!("{e:#}"), "the result of an order cannot be stored");
        }
        result_event(id, kind, state, detail)
    }

    fn save_orders(&self, st: &Inner) -> Result<()> {
        if st.unreadable.is_some() {
            bail!("the list is not usable");
        }
        crate::fsutil::write_atomic(&self.dir.join("orders.json"), &serde_json::to_vec(&st.orders)?)
    }

    fn save_isolation(&self, i: &Isolation) -> Result<()> {
        let i = Isolation { boot: self.tools.firewall.boot_id(), ..i.clone() };
        let there = read_json::<Isolation>(&self.dir.join("isolation.json"));
        // On a full disk the record that is there already is enough.
        if there.is_ok_and(|r| r.as_ref() == Some(&i)) {
            return Ok(());
        }
        crate::fsutil::write_atomic(&self.dir.join("isolation.json"), &serde_json::to_vec(&i)?)
    }

    fn publish(&self, st: &Inner) {
        let state = ResponseState {
            isolation: st.active.as_ref().map(|a| IsolationState {
                order_id: a.saved.order_id,
                since: a.saved.since,
                until: a.saved.until,
                confirmed: a.saved.confirmed,
            }),
            orders: st.orders[st.orders.len().saturating_sub(REPORTED)..]
                .iter()
                .map(|o| OrderReport { id: o.id, state: o.state, detail: o.detail.clone(), at: o.at })
                .collect(),
        };
        self.report.send_if_modified(|r| std::mem::replace(&mut r.state, state.clone()) != state);
    }

    fn check_settings(&self, st: &mut Inner, now: Now) {
        st.settings_checked = Some(now.mono);
        let recheck = self.dir.join("recheck");
        let asked = std::fs::read_to_string(&recheck).ok().and_then(|s| s.parse().ok());
        let _ = std::fs::remove_file(&recheck);
        let actions = self.possible();
        let unavailable = actions.iter().filter(|f| !f.possible).map(|f| (f.action.as_str().to_string(), f.text.clone())).collect();
        let status = serde_json::to_vec(&Status { at: now.utc, asked, actions }).map_err(anyhow::Error::from);
        if let Err(e) = status.and_then(|s| crate::fsutil::write_atomic(&self.dir.join("status.json"), &s)) {
            tracing::error!(error = %format!("{e:#}"), "what is possible on this computer cannot be stored for `response check`");
        }
        self.report.send_if_modified(|r| {
            let changed = r.settings.unavailable != unavailable;
            r.settings.unavailable = unavailable;
            changed
        });
    }

    /// For every allowed action whether it would work, without changing
    /// anything.
    fn possible(&self) -> Vec<Finding> {
        let ready = || -> Result<()> {
            if crate::platform::privilege() != ilios_core::PrivilegeLevel::Full {
                bail!("the agent helper does not run as root / LocalSystem");
            }
            self.identified()
        };
        let one = |k: ResponseKind| -> Result<String> {
            ready()?;
            match k {
                ResponseKind::IsolateHost => {
                    let how = self.tools.firewall.check()?;
                    let (a, source) = self.server()?;
                    let list: Vec<String> = a.servers.iter().map(IpAddr::to_string).collect();
                    Ok(format!("{how}; the server stays reachable at {}, port {} ({source})", list.join(", "), a.port))
                }
                ResponseKind::ReleaseHost | ResponseKind::StopProcess => Ok("possible".into()),
            }
        };
        let finding = |action| match one(action) {
            Ok(text) => Finding { action, possible: true, text },
            Err(e) => Finding { action, possible: false, text: format!("{e:#}") },
        };
        self.cfg.allowed().into_iter().map(finding).collect()
    }

    fn identified(&self) -> Result<()> {
        if crate::trust::pinned_key(&self.helper_dir)?.is_none() || crate::trust::pinned_server(&self.helper_dir)?.is_none() {
            bail!("key and address of the server are not pinned; run `ilios-agent pin-update-key` as administrator");
        }
        Ok(())
    }

    fn target(&self) -> Result<crate::transport::conn::Target> {
        let url = match &self.server_url {
            Some(u) => u.clone(),
            None => crate::trust::pinned_server(&self.helper_dir)?.context("the address of the server is not pinned")?.server_url,
        };
        crate::transport::conn::parse_url(&url)
    }

    /// Where the ILIOS server is, and how that is known. The main process is
    /// not asked: it could name any address to keep a way out.
    fn server(&self) -> Result<(Allowed, String)> {
        let t = self.target()?;
        let (known, source) = self.known_addresses(&t.host)?;
        let named = usable(self.cfg.server_addresses.clone());
        // Also where the name leads: `server_addresses` may hide that it is this computer.
        self.refuse_own_server(named.iter().chain(&known))?;
        let (servers, source) = if named.is_empty() { (known, source) } else { (named, "server_addresses in agent.toml".into()) };
        if servers.is_empty() {
            return Err(anyhow!(
                "the address of the server {:?} cannot be found out; run `ilios-agent response check` as administrator, which stores it, \
                 or name it in agent.toml: [response] server_addresses = [\"…\"]",
                t.host
            ));
        }
        Ok((Allowed { servers, port: t.port }, source))
    }

    /// Without `server_addresses`: a literal address, the helper's own lookup,
    /// or what an administrator's command found.
    fn known_addresses(&self, host: &str) -> Result<(Vec<IpAddr>, String)> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok((usable(vec![ip]), "from the address of the server".into()));
        }
        let own = usable(self.tools.network.lookup(host));
        if !own.is_empty() {
            return Ok((own, format!("looked up for {host}")));
        }
        let stored = crate::trust::pinned_server(&self.helper_dir)?.and_then(|p| p.found).filter(|f| f.host.eq_ignore_ascii_case(host));
        Ok(stored.map_or_else(Default::default, |f| {
            (usable(f.addresses), format!("stored for {host} by an administrator's command on {}", f.at.format("%Y-%m-%d %H:%M UTC")))
        }))
    }

    /// Look the server up with the rights of an administrator's command and
    /// store what is found for the helper. Returns the name and the addresses;
    /// `None` when the server is configured by address.
    fn store_addresses(&self) -> Result<Option<(String, Vec<IpAddr>)>> {
        let host = self.target()?.host;
        if host.parse::<IpAddr>().is_ok() {
            return Ok(None);
        }
        let addresses = usable(self.tools.network.lookup(&host));
        // Without an answer the earlier ones stay.
        if !addresses.is_empty() {
            let found = crate::trust::FoundAddresses { host: host.clone(), addresses: addresses.clone(), at: Utc::now() };
            crate::trust::remember_addresses(&self.helper_dir, found)?;
        }
        Ok(Some((host, addresses)))
    }

    /// Isolating the computer of the ILIOS server would cut off the console
    /// and all other agents, while its own agent still reaches it and confirms
    /// the isolation. Without the addresses of this computer it is refused:
    /// an isolation that does not happen is reported and can be done by hand.
    fn refuse_own_server<'a>(&self, servers: impl Iterator<Item = &'a IpAddr>) -> Result<()> {
        let own = usable(self.tools.network.own());
        for s in servers {
            if s.is_loopback() || own.contains(s) {
                bail!("the ILIOS server runs on this computer ({s}); isolating it would cut off the console and all other agents");
            }
        }
        if own.is_empty() {
            bail!("the addresses of this computer cannot be found out, so the ILIOS server may be running on it");
        }
        Ok(())
    }
}

fn usable(mut addresses: Vec<IpAddr>) -> Vec<IpAddr> {
    addresses.iter_mut().for_each(|a| *a = a.to_canonical());
    addresses.retain(|a| !a.is_unspecified() && !a.is_multicast());
    addresses.sort();
    addresses.dedup();
    addresses
}

const BY_ADMIN: &str = "ended by an administrator of the computer";
const REPLACED: &str = "replaced by a newer order to isolate";

struct Refusal {
    why: String,
    /// The signature is wrong: somebody tried it.
    forged: bool,
}

fn names(kinds: &[ResponseKind]) -> Vec<String> {
    kinds.iter().map(|k| k.as_str().to_string()).collect()
}

fn until(i: &Isolation) -> String {
    format!("isolated until {}", i.until.format("%Y-%m-%d %H:%M UTC"))
}

fn max_time() -> Duration {
    Duration::from_secs(u64::from(ilios_core::response::MAX_ISOLATION_HOURS) * 3600)
}

fn clock_went_back(i: &Isolation, now: Now) -> bool {
    now.utc < i.since - chrono::Duration::minutes(CLOCK_TOLERANCE_MINUTES)
}

fn result_event(id: Uuid, kind: Option<ResponseKind>, state: OrderState, detail: &str) -> Event {
    let what = kind.map_or("host action", ResponseKind::as_str);
    let (action, severity, text) = match state {
        OrderState::Executed => (
            match kind {
                Some(ResponseKind::IsolateHost) => "response_isolated",
                Some(ResponseKind::StopProcess) => "response_process_stopped",
                _ => "response_executed",
            },
            Severity::Medium,
            "carried out",
        ),
        OrderState::Refused => ("response_refused", Severity::Medium, "refused"),
        _ => ("response_failed", Severity::High, "failed"),
    };
    agent_event(action, severity, format!("{what} ordered by the server {text}: {detail}"))
        .field("order_id", id.to_string())
        .field("action", what)
        .field("state", serde_json::to_value(state).unwrap_or_default())
        .field("detail", detail)
}

fn refusal_event(order: &ResponseOrder, why: &str) -> Event {
    result_event(order.id, Some(order.action.kind()), OrderState::Refused, why)
}

/// An isolation that had worked has ended.
fn released(i: &Isolation, why: &str) -> Event {
    agent_event("response_released", Severity::Medium, format!("this computer is not isolated any more: {why}"))
        .field("isolation_order_id", i.order_id.to_string())
        .field("since", i.since.to_rfc3339())
        .field("reason", why)
}

fn read_json<T: serde::de::DeserializeOwned>(p: &Path) -> Result<Option<T>> {
    match std::fs::read(p) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).with_context(|| format!("{} is damaged", p.display()))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", p.display())),
    }
}

/// Whether there is a record of an isolation that has not ended.
fn is_recorded(record: &Path) -> bool {
    record.exists() && !matches!(read_json::<Isolation>(record), Ok(Some(i)) if i.is_ended())
}

#[cfg(test)]
pub(crate) mod tests;
