use std::collections::HashMap;

use super::*;
use process::{Facts, Opened};

/// Remembers instead of doing.
#[derive(Default)]
pub struct FakeFirewall {
    /// Allowed servers and the time given, while isolated.
    pub active: Mutex<Option<(Allowed, Duration)>>,
    pub broken: Mutex<bool>,
    pub cannot_lift: Mutex<bool>,
    /// The program that sets and shows the rules is missing.
    pub missing: Mutex<bool>,
    pub boot: Mutex<u32>,
}

impl FakeFirewall {
    fn get(&self) -> Option<(Allowed, Duration)> {
        self.active.lock().unwrap().clone()
    }

    fn works(&self) -> Result<()> {
        if *self.broken.lock().unwrap() || *self.missing.lock().unwrap() { bail!("broken") } else { Ok(()) }
    }
}

impl Firewall for FakeFirewall {
    fn check(&self) -> Result<String> {
        Ok("fake".into())
    }
    fn isolate(&self, allowed: &Allowed, time: Duration) -> Result<()> {
        if *self.missing.lock().unwrap() {
            bail!("nft is missing");
        }
        // Half-way: something is set up already when it fails.
        *self.active.lock().unwrap() = Some((allowed.clone(), time));
        self.works()
    }
    fn extend(&self, time: Duration) -> Result<()> {
        self.works()?;
        self.active.lock().unwrap().as_mut().context("nothing to extend")?.1 = time;
        Ok(())
    }
    fn lift(&self) -> Result<()> {
        if *self.cannot_lift.lock().unwrap() || *self.missing.lock().unwrap() {
            bail!("cannot lift");
        }
        *self.active.lock().unwrap() = None;
        Ok(())
    }
    fn in_force(&self) -> Result<bool> {
        if *self.missing.lock().unwrap() {
            bail!("nft is missing");
        }
        Ok(self.get().is_some())
    }
    fn boot_id(&self) -> Option<String> {
        Some(self.boot.lock().unwrap().to_string())
    }
}

#[derive(Default)]
struct FakeProcesses {
    running: HashMap<u32, Facts>,
    ended: Arc<Mutex<Vec<u32>>>,
}

struct FakeProcess(u32, Facts, Arc<Mutex<Vec<u32>>>);

impl Opened for FakeProcess {
    fn facts(&self) -> Result<Facts> {
        Ok(self.1.clone())
    }
    fn end(&self) -> Result<()> {
        self.2.lock().unwrap().push(self.0);
        Ok(())
    }
}

impl Processes for FakeProcesses {
    fn open(&self, pid: u32) -> Result<Option<Box<dyn Opened>>> {
        Ok(self.running.get(&pid).map(|f| Box::new(FakeProcess(pid, f.clone(), self.ended.clone())) as Box<dyn Opened>))
    }
}

pub struct FakeNetwork {
    names: Mutex<HashMap<String, Vec<IpAddr>>>,
    own: Mutex<Vec<IpAddr>>,
}

impl Network for FakeNetwork {
    fn lookup(&self, host: &str) -> Vec<IpAddr> {
        self.names.lock().unwrap().get(host).cloned().unwrap_or_default()
    }
    fn own(&self) -> Vec<IpAddr> {
        self.own.lock().unwrap().clone()
    }
}

/// A computer with an enrolled agent whose configuration allows everything.
pub struct Computer {
    dir: tempfile::TempDir,
    cfg: AgentConfig,
    agent_id: Uuid,
    secret: String,
    fw: Arc<FakeFirewall>,
    processes: Arc<FakeProcesses>,
    net: Arc<FakeNetwork>,
    now: Now,
}

impl Computer {
    pub fn new() -> Computer {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = AgentConfig { helper_state_dir: Some(dir.path().join("helper")), ..Default::default() };
        cfg.response = ResponseConfig { enabled: true, actions: ResponseKind::ALL.to_vec(), server_addresses: vec![] };
        let (secret, public) = ilios_pki::signing::generate_keypair();
        let now = Utc::now();
        let ident = crate::identity::Identity {
            agent_id: Uuid::new_v4(),
            system_id: Uuid::new_v4(),
            server_url: "https://10.9.9.9:8444".into(),
            update_public_key: public,
            ca_fingerprint: "00".into(),
            enrolled_at: now,
            cert_not_before: now,
            cert_not_after: now,
            agent_name: None,
        };
        crate::trust::pin(&cfg.helper_dir(), &ident).unwrap();
        Computer {
            dir,
            cfg,
            agent_id: ident.agent_id,
            secret: secret.to_string(),
            fw: Arc::default(),
            processes: Arc::default(),
            net: Arc::new(FakeNetwork { names: Mutex::default(), own: Mutex::new(vec![ip("10.9.9.1"), ip("2001:db8::1")]) }),
            now: Now { utc: now, mono: Instant::now() },
        }
    }

    /// (Re)start the helper.
    pub fn start(&self) -> (Responder, Vec<Event>) {
        let tools = Tools { firewall: self.fw.clone(), processes: self.processes.clone(), network: self.net.clone() };
        let r = Responder::new(&self.cfg, &self.cfg.helper_dir(), tools);
        let events = r.start(self.now);
        (r, events)
    }

    fn pass(&mut self, secs: u64) {
        self.now.utc += chrono::Duration::seconds(secs as i64);
        self.now.mono += Duration::from_secs(secs);
    }

    fn order(&self, action: ResponseAction) -> ResponseOrder {
        ResponseOrder::new(Uuid::now_v7(), self.agent_id, action, self.now.utc)
    }

    fn give(&self, r: &Responder, o: &ResponseOrder) -> Vec<Event> {
        let doc = serde_json::to_vec(o).unwrap();
        r.order(&doc, &ilios_pki::signing::sign_order(&self.secret, &doc).unwrap(), self.now)
    }

    /// Id, document and signature of an order.
    pub fn signed_isolation(&self, hours: u8) -> (Uuid, String, String) {
        let o = self.order(ResponseAction::IsolateHost { hours });
        let doc = serde_json::to_string(&o).unwrap();
        let sig = ilios_pki::signing::sign_order(&self.secret, doc.as_bytes()).unwrap();
        (o.id, doc, sig)
    }

    fn isolate(&self, r: &Responder, hours: u8) -> Uuid {
        let o = self.order(ResponseAction::IsolateHost { hours });
        assert!(self.give(r, &o).is_empty(), "the result comes later");
        assert!(self.fw.get().is_some());
        o.id
    }

    /// The rules are gone, and from now on `nft` as well if `missing`.
    fn reboot(&self, missing: bool) {
        *self.fw.active.lock().unwrap() = None;
        *self.fw.boot.lock().unwrap() += 1;
        *self.fw.missing.lock().unwrap() = missing;
    }

    fn file(&self, name: &str) -> PathBuf {
        self.cfg.helper_dir().join("response").join(name)
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn actions(events: &[Event]) -> Vec<&str> {
    events.iter().map(|e| e.action.as_str()).collect()
}

fn state_of(r: &Responder, id: Uuid) -> OrderState {
    r.subscribe().borrow().state.orders.iter().find(|o| o.id == id).expect("reported").state
}

#[test]
fn an_isolation_is_confirmed_kept_and_ends_by_itself() {
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 1);
    let (allowed, time) = c.fw.get().unwrap();
    assert_eq!(allowed, Allowed { servers: vec!["10.9.9.9".parse().unwrap()], port: 8444 });
    assert!(time <= Duration::from_secs(180), "short until the server has answered: {time:?}");
    assert_eq!(state_of(&r, id), OrderState::Running);

    assert!(r.answered(Uuid::now_v7(), c.now).is_empty(), "for another isolation");
    c.pass(30);
    let ev = r.answered(id, c.now);
    assert_eq!(actions(&ev), ["response_isolated"]);
    assert_eq!(ev[0].fields["order_id"], id.to_string());
    assert_eq!(c.fw.get().unwrap().1, Duration::from_secs(3570));
    assert!(r.subscribe().borrow().state.isolation.as_ref().is_some_and(|i| i.confirmed));

    c.pass(3560);
    assert!(r.tick(c.now).is_empty() && c.fw.get().is_some());
    c.pass(20);
    assert_eq!(actions(&r.tick(c.now)), ["response_released"]);
    assert!(c.fw.get().is_none() && !c.file("isolation.json").exists());
    assert_eq!(r.subscribe().borrow().state.isolation, None);
}

#[test]
fn an_isolation_without_an_answer_is_lifted_after_two_minutes() {
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 72);
    c.pass(110);
    assert!(r.tick(c.now).is_empty());
    c.pass(10);
    let ev = r.tick(c.now);
    assert_eq!(actions(&ev), ["response_failed"]);
    assert!(ev[0].message.contains("2 minutes"), "{}", ev[0].message);
    assert!(c.fw.get().is_none());
    assert_eq!(state_of(&r, id), OrderState::Failed);
    assert!(r.answered(id, c.now).is_empty(), "too late");
}

#[test]
fn a_failed_set_up_is_undone() {
    let c = Computer::new();
    let (r, _) = c.start();
    *c.fw.broken.lock().unwrap() = true;
    let o = c.order(ResponseAction::IsolateHost { hours: 4 });
    assert_eq!(actions(&c.give(&r, &o)), ["response_failed"]);
    assert!(c.fw.get().is_none() && !c.file("isolation.json").exists());

    // The same when it cannot be extended.
    *c.fw.broken.lock().unwrap() = false;
    let id = c.isolate(&r, 4);
    *c.fw.broken.lock().unwrap() = true;
    assert_eq!(actions(&r.answered(id, c.now)), ["response_failed"]);
    assert!(c.fw.get().is_none());
}

#[test]
fn a_newer_isolation_takes_the_place_of_the_older_one() {
    let mut c = Computer::new();
    let (r, _) = c.start();
    let first = c.isolate(&r, 1);
    r.answered(first, c.now);
    // The first one is over only when the second has worked.
    let second = c.isolate(&r, 3);
    let ev = r.answered(second, c.now);
    assert_eq!(actions(&ev), ["response_released", "response_isolated"]);
    assert_eq!(ev[0].fields["isolation_order_id"], first.to_string());
    c.pass(2 * 3600);
    assert!(r.tick(c.now).is_empty() && c.fw.get().is_some(), "the end of the first one does not count any more");
}

#[test]
fn a_newer_isolation_that_fails_leaves_the_older_one() {
    type Fail = fn(&mut Computer, Responder, Uuid) -> (Responder, Vec<Event>);
    let ways: [(&str, Fail); 3] = [
        ("no answer", |c, r, _| {
            c.pass(121);
            let ev = r.tick(c.now);
            (r, ev)
        }),
        ("a restart", |c, r, _| {
            drop(r);
            c.start()
        }),
        // Replaced by a third one before it was confirmed.
        ("a third one", |c, r, second| {
            let o = c.order(ResponseAction::IsolateHost { hours: 5 });
            let ev = c.give(&r, &o);
            assert_eq!((actions(&ev), ev[0].fields["order_id"] == second.to_string()), (vec!["response_failed"], true));
            c.pass(121);
            let ev = r.tick(c.now);
            (r, ev)
        }),
    ];
    for (what, fail) in ways {
        let mut c = Computer::new();
        let (r, _) = c.start();
        let first = c.isolate(&r, 2);
        r.answered(first, c.now);
        c.pass(600);
        let second = c.isolate(&r, 4);
        let (r, ev) = fail(&mut c, r, second);
        assert_eq!(actions(&ev), ["response_failed"], "{what}");
        assert!(ev[0].message.contains("goes on"), "{what}: {}", ev[0].message);
        let left = c.fw.get().expect("isolated").1;
        assert!((6000..=6600).contains(&left.as_secs()), "{what}: {left:?}");
        let state = r.subscribe().borrow().state.clone();
        assert!(state.isolation.is_some_and(|i| i.order_id == first && i.confirmed), "{what}");
        c.pass(6601);
        assert_eq!(actions(&r.tick(c.now)), ["response_released"], "{what}");
        assert!(c.fw.get().is_none() && !c.file("isolation.json").exists(), "{what}");
    }

    // Whoever releases means both, and a time that is over does not begin again.
    let mut c = Computer::new();
    let (r, _) = c.start();
    let first = c.isolate(&r, 1);
    r.answered(first, c.now);
    c.isolate(&r, 4);
    let o = c.order(ResponseAction::ReleaseHost {});
    assert_eq!(actions(&c.give(&r, &o)), ["response_failed", "response_released", "response_executed"]);
    assert!(c.fw.get().is_none());
    let first = c.isolate(&r, 1);
    r.answered(first, c.now);
    c.pass(3500);
    c.isolate(&r, 4);
    c.pass(121);
    assert_eq!(actions(&r.tick(c.now)), ["response_failed", "response_released"]);
    assert!(c.fw.get().is_none());
}

/// Something that cannot be replaced has the name of the list, as if the disk were full.
#[test]
fn a_release_needs_no_room_on_the_disk() {
    let c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 1);
    r.answered(id, c.now);
    std::fs::remove_file(c.file("orders.json")).unwrap();
    std::fs::create_dir_all(c.file("orders.json").join("x")).unwrap();
    let o = c.order(ResponseAction::IsolateHost { hours: 1 });
    assert_eq!(actions(&c.give(&r, &o)), ["response_refused"]);
    let o = c.order(ResponseAction::ReleaseHost {});
    assert_eq!(actions(&c.give(&r, &o)), ["response_released", "response_executed"]);
    assert!(c.fw.get().is_none());
    assert!(c.give(&r, &o).is_empty(), "still only once");

    // Nor a list that can be read.
    *c.fw.active.lock().unwrap() = Some((Allowed { servers: vec![], port: 1 }, Duration::from_secs(1)));
    let (r, _) = c.start();
    let o = c.order(ResponseAction::ReleaseHost {});
    assert_eq!(actions(&c.give(&r, &o)), ["response_executed"]);
    assert!(c.fw.get().is_none());
}

/// The Base Filtering Engine of Windows takes a moment to restart.
#[test]
fn rules_that_are_gone_are_set_up_again_for_a_while() {
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 1);
    r.answered(id, c.now);
    let lose = |c: &Computer, broken: bool| {
        *c.fw.active.lock().unwrap() = None;
        *c.fw.broken.lock().unwrap() = broken;
    };
    lose(&c, true);
    for _ in 0..20 {
        assert!(r.tick(c.now).is_empty() && c.fw.get().is_none(), "nothing half-way stays");
        c.pass(5);
    }
    *c.fw.broken.lock().unwrap() = false;
    assert!(r.tick(c.now).is_empty() && c.fw.get().is_some());
    // The next time counts anew, and it does not go on for ever.
    lose(&c, true);
    for _ in 0..24 {
        assert!(r.tick(c.now).is_empty());
        c.pass(5);
    }
    assert_eq!(actions(&r.tick(c.now)), ["response_released"]);
}

#[test]
fn after_a_restart_of_the_computer_without_nft() {
    let isolated = |r: &Responder| r.subscribe().borrow().state.isolation.is_some();
    // It is back in time.
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 2);
    r.answered(id, c.now);
    c.reboot(true);
    let (r, _) = c.start();
    c.pass(60);
    assert!(r.tick(c.now).is_empty() && isolated(&r));
    *c.fw.missing.lock().unwrap() = false;
    c.pass(5);
    assert!(r.tick(c.now).is_empty() && isolated(&r));
    assert_eq!(c.fw.get().expect("set up again").1.as_secs(), 2 * 3600 - 65);

    // It never is: without rules there is no isolation, even if nothing can be removed.
    c.reboot(true);
    let (r, _) = c.start();
    c.pass(119);
    assert!(r.tick(c.now).is_empty() && isolated(&r));
    c.pass(1);
    let ev = r.tick(c.now);
    assert_eq!(actions(&ev), ["response_released"]);
    assert!(!isolated(&r) && !c.file("isolation.json").exists());

    // Only the helper has started again: the rules may be there until the kernel ends them.
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 1);
    r.answered(id, c.now);
    c.pass(600);
    *c.fw.missing.lock().unwrap() = true;
    let (r, _) = c.start();
    c.pass(600);
    assert!(r.tick(c.now).is_empty() && isolated(&r));
    c.pass(2399);
    assert!(r.tick(c.now).is_empty() && isolated(&r));
    c.pass(1);
    assert_eq!(actions(&r.tick(c.now)), ["response_released"]);
    assert!(!isolated(&r) && !c.file("isolation.json").exists());
}

#[test]
fn an_isolation_that_is_to_end_does_not_come_back() {
    // An administrator has asked, and no tick has seen it yet.
    let mut c = Computer::new();
    let (r, _) = c.start();
    let first = c.isolate(&r, 4);
    r.answered(first, c.now);
    let ask = |c: &Computer| std::fs::write(c.file("release"), b"").unwrap();
    // The rules cannot be removed at the moment.
    let stuck = |c: &Computer| {
        *c.fw.cannot_lift.lock().unwrap() = true;
        let o = c.order(ResponseAction::ReleaseHost {});
        assert_eq!(actions(&c.give(&r, &o)), ["response_failed"]);
        *c.fw.cannot_lift.lock().unwrap() = false;
    };
    for end in [&ask as &dyn Fn(&Computer), &stuck] {
        end(&c);
        let o = c.order(ResponseAction::IsolateHost { hours: 1 });
        assert_eq!(actions(&c.give(&r, &o)), ["response_released"], "the older one");
        c.pass(121);
        assert_eq!(actions(&r.tick(c.now)), ["response_failed"]);
        assert!(c.fw.get().is_none() && !c.file("isolation.json").exists());
        let next = c.isolate(&r, 4);
        r.answered(next, c.now);
    }
}

/// Another program holds the file open.
#[cfg(windows)]
#[test]
fn a_record_that_cannot_be_deleted_isolates_nothing() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 4);
    r.answered(id, c.now);
    // Readable and writable for others, not deletable.
    let open = std::fs::OpenOptions::new().read(true).share_mode(3).open(c.file("isolation.json")).unwrap();
    let o = c.order(ResponseAction::ReleaseHost {});
    assert_eq!(actions(&c.give(&r, &o)), ["response_released", "response_executed"]);
    assert!(c.file("isolation.json").exists() && !is_recorded(&c.file("isolation.json")));
    let (r, ev) = c.start();
    assert!(ev.is_empty() && c.fw.get().is_none());
    drop(open);
    c.pass(5);
    r.tick(c.now);
    assert!(!c.file("isolation.json").exists());
}

#[test]
fn rules_that_cannot_be_removed_are_tried_again() {
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 1);
    r.answered(id, c.now);
    *c.fw.cannot_lift.lock().unwrap() = true;
    // Before the time is over: after that the kernel has ended them.
    c.pass(100);
    std::fs::write(c.file("release"), b"").unwrap();
    assert!(r.tick(c.now).is_empty() && r.tick(c.now).is_empty());
    *c.fw.cannot_lift.lock().unwrap() = false;
    assert_eq!(actions(&r.tick(c.now)), ["response_released"]);
}

#[test]
fn an_isolation_survives_a_restart_only_for_the_time_left() {
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 2);
    r.answered(id, c.now);
    drop(r);
    // Reboot: the rules are gone, the monotonic clock begins anew.
    *c.fw.active.lock().unwrap() = None;
    c.now.utc += chrono::Duration::hours(1);
    let (r, ev) = c.start();
    assert!(ev.is_empty());
    assert_eq!(c.fw.get().unwrap().1, Duration::from_secs(3600));
    drop(r);
    c.now.utc += chrono::Duration::hours(1);
    let (_r, ev) = c.start();
    assert_eq!(actions(&ev), ["response_released"]);
    assert!(c.fw.get().is_none());
}

#[test]
fn a_restart_ends_what_must_not_continue() {
    // Not confirmed before the stop.
    let c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 2);
    drop(r);
    let (r, ev) = c.start();
    assert_eq!(actions(&ev), ["response_failed"]);
    assert!(c.fw.get().is_none());
    assert_eq!(state_of(&r, id), OrderState::Failed);

    // Switched off in agent.toml, clock set back, asked for on the computer, damaged record.
    type Change = fn(&mut Computer);
    let changes: [(Change, usize); 4] = [
        (|c| c.cfg.response = ResponseConfig::default(), 1),
        (|c| c.now.utc -= chrono::Duration::hours(1), 1),
        (|c| std::fs::write(c.file("release"), b"").unwrap(), 1),
        (|c| std::fs::write(c.file("isolation.json"), b"{").unwrap(), 0),
    ];
    for (i, (change, events)) in changes.into_iter().enumerate() {
        let mut c = Computer::new();
        let (r, _) = c.start();
        let id = c.isolate(&r, 2);
        r.answered(id, c.now);
        drop(r);
        change(&mut c);
        let (_r, ev) = c.start();
        assert_eq!(ev.len(), events, "{i}: {ev:?}");
        assert!(c.fw.get().is_none() && !c.file("isolation.json").exists() && !c.file("release").exists(), "{i}");
    }
}

#[test]
fn rules_removed_by_others_are_set_up_again() {
    let mut c = Computer::new();
    let (r, _) = c.start();
    let id = c.isolate(&r, 1);
    r.answered(id, c.now);
    *c.fw.active.lock().unwrap() = None;
    c.pass(600);
    assert!(r.tick(c.now).is_empty());
    assert_eq!(c.fw.get().unwrap().1, Duration::from_secs(3000));
}

#[test]
fn release_by_order_and_on_the_computer() {
    let c = Computer::new();
    let (r, _) = c.start();
    let o = c.order(ResponseAction::ReleaseHost {});
    assert!(c.give(&r, &o)[0].message.contains("was not isolated"));
    let id = c.isolate(&r, 1);
    r.answered(id, c.now);
    let o = c.order(ResponseAction::ReleaseHost {});
    assert_eq!(actions(&c.give(&r, &o)), ["response_released", "response_executed"]);
    assert!(c.fw.get().is_none());

    // `ilios-agent response release` leaves a request; one left over does not end the next isolation.
    std::fs::write(c.file("release"), b"").unwrap();
    c.isolate(&r, 1);
    assert!(r.tick(c.now).is_empty() && c.fw.get().is_some());
    std::fs::write(c.file("release"), b"").unwrap();
    let ev = r.tick(c.now);
    assert!(ev.len() == 1 && ev[0].message.contains("administrator of the computer"), "{ev:?}");
    assert!(c.fw.get().is_none());
}

#[test]
fn an_order_is_carried_out_once_even_after_a_restart() {
    let mut c = Computer::new();
    let start = c.now.utc;
    let exe = c.dir.path().join("evil").display().to_string();
    let facts = Facts { start_time: Some(start), exe: Some(exe.clone()), critical: false };
    c.processes = Arc::new(FakeProcesses { running: HashMap::from([(4711, facts)]), ended: Arc::default() });
    let (r, _) = c.start();
    let o = c.order(ResponseAction::StopProcess { pid: 4711, start_time: start, exe: exe.clone() });
    let ev = c.give(&r, &o);
    assert_eq!(actions(&ev), ["response_process_stopped"]);
    assert_eq!(ev[0].fields["pid"], 4711);
    assert!(c.give(&r, &o).is_empty());
    drop(r);
    let (r, _) = c.start();
    assert!(c.give(&r, &o).is_empty());
    assert_eq!(*c.processes.ended.lock().unwrap(), [4711], "once");
    assert_eq!(state_of(&r, o.id), OrderState::Executed);

    let other = c.order(ResponseAction::StopProcess { pid: 4711, start_time: start - chrono::Duration::hours(1), exe });
    assert_eq!(actions(&c.give(&r, &other)), ["response_refused"]);
    // Without a readable list of used orders nothing is done.
    drop(r);
    std::fs::write(c.file("orders.json"), b"[").unwrap();
    let (r, _) = c.start();
    let o = c.order(ResponseAction::IsolateHost { hours: 1 });
    assert_eq!(actions(&c.give(&r, &o)), ["response_refused"]);
    assert!(c.fw.get().is_none());
    assert_eq!(std::fs::read(c.file("orders.json")).unwrap(), b"[", "kept for an administrator");
}

/// What a compromised main process, or a stolen order, can try.
#[test]
fn only_valid_orders_for_this_computer_count() {
    let c = Computer::new();
    let (r, _) = c.start();
    let good = c.order(ResponseAction::IsolateHost { hours: 1 });
    let doc = serde_json::to_vec(&good).unwrap();
    let sig = ilios_pki::signing::sign_order(&c.secret, &doc).unwrap();

    let (attacker, _) = ilios_pki::signing::generate_keypair();
    let forged = ilios_pki::signing::sign_order(&attacker, &doc).unwrap();
    let ev = r.order(&doc, &forged, c.now);
    assert!(actions(&ev) == ["response_refused"] && ev[0].severity == Severity::High, "{ev:?}");
    assert_eq!(ev[0].fields["order_id"], good.id.to_string());
    // Repeated without end, it does not flood the server.
    assert!(r.order(&doc, &forged, c.now).is_empty());

    let changed = String::from_utf8(doc.clone()).unwrap().replace("\"hours\":1", "\"hours\":9");
    r.order(changed.as_bytes(), &sig, c.now);
    // A signature for something else.
    r.order(&doc, &ilios_pki::signing::sign_digest(&c.secret, ilios_pki::signing::Context::PluginPackage, &[0; 32]).unwrap(), c.now);
    c.give(&r, &ResponseOrder { agent_id: Uuid::new_v4(), ..good.clone() });
    assert!(c.fw.get().is_none());

    let late = ResponseOrder { id: Uuid::now_v7(), issued_at: c.now.utc - chrono::Duration::minutes(16), ..good.clone() };
    let late = ResponseOrder { expires_at: c.now.utc - chrono::Duration::minutes(1), ..late };
    assert!(c.give(&r, &late)[0].message.contains("expired"));
    let long = ResponseOrder { id: Uuid::now_v7(), expires_at: c.now.utc + chrono::Duration::days(1), ..good.clone() };
    assert_eq!(actions(&c.give(&r, &long)), ["response_refused"]);
    assert!(c.fw.get().is_none());

    // The refusals above have not used up the genuine one.
    assert!(r.order(&doc, &sig, c.now).is_empty() && c.fw.get().is_some());
}

#[test]
fn the_configuration_and_the_pinned_key_decide() {
    let mut c = Computer::new();
    c.cfg.response.actions = vec![ResponseKind::StopProcess];
    let (r, _) = c.start();
    assert_eq!(r.subscribe().borrow().settings.actions, ["stop_process"]);
    let o = c.order(ResponseAction::IsolateHost { hours: 1 });
    assert!(c.give(&r, &o)[0].message.contains("not allowed in agent.toml"));

    c.cfg.response = ResponseConfig { enabled: false, ..Computer::new().cfg.response };
    let (r, _) = c.start();
    let o = c.order(ResponseAction::IsolateHost { hours: 1 });
    assert!(c.give(&r, &o)[0].message.contains("not enabled"));
    assert!(!r.subscribe().borrow().settings.enabled && r.subscribe().borrow().settings.actions.is_empty());

    for missing in ["update.pub", "server.json"] {
        let c = Computer::new();
        std::fs::remove_file(c.cfg.helper_dir().join(missing)).unwrap();
        let (r, _) = c.start();
        let o = c.order(ResponseAction::IsolateHost { hours: 1 });
        assert!(c.give(&r, &o)[0].message.contains("pinned"), "{missing}");
        assert!(c.fw.get().is_none());
    }
}

#[test]
fn a_computer_without_host_actions_has_no_trace_of_them() {
    let mut c = Computer::new();
    c.cfg.response = ResponseConfig::default();
    let (r, ev) = c.start();
    assert!(r.is_idle() && ev.is_empty() && !c.cfg.helper_dir().join("response").exists());
}

#[test]
fn the_server_stays_reachable_at_its_pinned_address() {
    let mut c = Computer::new();
    let addresses = |c: &Computer| c.start().0.server().map(|(a, _)| (a.servers, a.port));
    assert_eq!(addresses(&c).unwrap(), (vec!["10.9.9.9".parse().unwrap()], 8444));
    // An administrator can name another one, nobody else.
    c.cfg.server_url = Some("https://[2001:db8::9]:9000".into());
    assert_eq!(addresses(&c).unwrap(), (vec![ip("2001:db8::9")], 9000));
    c.cfg.response.server_addresses = vec!["192.0.2.7".parse().unwrap(), "0.0.0.0".parse().unwrap()];
    assert_eq!(addresses(&c).unwrap(), (vec!["192.0.2.7".parse().unwrap()], 9000));
    c.cfg.response.server_addresses.clear();
    c.cfg.server_url = Some("https://no-such-host.invalid:1".into());
    assert!(format!("{:#}", addresses(&c).unwrap_err()).contains("server_addresses"));
    let (r, _) = c.start();
    let o = c.order(ResponseAction::IsolateHost { hours: 1 });
    assert_eq!(actions(&c.give(&r, &o)), ["response_refused"], "rather not than without the server");
}

#[test]
fn a_name_is_looked_up_by_the_helper_or_by_an_administrator() {
    let mut c = Computer::new();
    c.cfg.server_url = Some("https://ilios.example:8444".into());
    let servers = |r: &Responder| r.server().map(|(a, _)| a.servers);
    let set = |a: &[&str]| c.net.names.lock().unwrap().insert("ilios.example".into(), a.iter().map(|a| ip(a)).collect());
    let (helper, _) = c.start();
    assert!(servers(&helper).unwrap_err().to_string().contains("response check"));

    // The command is outside of the sandbox, the helper is not.
    set(&["192.0.2.7", "0.0.0.0"]);
    let (command, _) = c.start();
    assert_eq!(command.store_addresses().unwrap(), Some(("ilios.example".into(), vec![ip("192.0.2.7")])));
    set(&[]);
    assert_eq!(servers(&helper).unwrap(), [ip("192.0.2.7")]);
    // A failed lookup later takes nothing away; the helper's own one comes first.
    assert_eq!(command.store_addresses().unwrap(), Some(("ilios.example".into(), vec![])));
    assert_eq!(servers(&helper).unwrap(), [ip("192.0.2.7")]);
    set(&["192.0.2.8"]);
    assert_eq!(servers(&helper).unwrap(), [ip("192.0.2.8")]);
    set(&[]);

    // Not for another name.
    c.cfg.server_url = Some("https://other.example:8444".into());
    let (other, _) = c.start();
    assert!(servers(&other).is_err());
}

#[test]
fn what_is_possible_is_looked_at_again_when_asked_or_missing() {
    let mut c = Computer::new();
    let (r, _) = c.start();
    let at = |c: &Computer| read_json::<Status>(&c.file("status.json")).unwrap().unwrap().at;
    let started = at(&c);
    c.pass(5);
    r.tick(c.now);
    assert_eq!(at(&c), started);
    std::fs::write(c.file("recheck"), b"").unwrap();
    r.tick(c.now);
    assert!(at(&c) == c.now.utc && !c.file("recheck").exists());
    let asked = at(&c);
    r.report.send_modify(|r| r.settings.unavailable = Default::default());
    c.pass(61);
    r.tick(c.now);
    assert_eq!(at(&c), asked);
    r.report.send_modify(|r| _ = r.settings.unavailable.insert("isolate_host".into(), "no address".into()));
    r.tick(c.now);
    assert_eq!(at(&c), c.now.utc);
}

#[test]
fn the_computer_of_the_server_is_not_isolated() {
    let mut c = Computer::new();
    let refused = |c: &Computer| {
        let (r, _) = c.start();
        let ev = c.give(&r, &c.order(ResponseAction::IsolateHost { hours: 1 }));
        assert!(c.fw.get().is_none());
        assert_eq!(actions(&ev), ["response_refused"]);
        // The other actions stay possible.
        assert_eq!(actions(&c.give(&r, &c.order(ResponseAction::ReleaseHost {}))), ["response_executed"]);
        ev[0].fields["detail"].as_str().unwrap().to_string()
    };
    for own in [
        "https://127.0.0.1:8444",
        "https://[::1]:8444",
        "https://10.9.9.1:8444",
        "https://[2001:db8::1]:8444",
        "https://[::ffff:10.9.9.1]:1",
    ] {
        c.cfg.server_url = Some(own.into());
        assert!(refused(&c).starts_with("the ILIOS server runs on this computer"), "{own}");
    }
    // As Debian writes the own name into /etc/hosts; one of several addresses is enough.
    c.cfg.server_url = Some("https://here:8444".into());
    c.net.names.lock().unwrap().insert("here".into(), vec![ip("192.0.2.7"), ip("127.0.1.1")]);
    assert!(refused(&c).contains("127.0.1.1"));
    // server_addresses does not hide it, and is looked at as well.
    c.cfg.response.server_addresses = vec![ip("192.0.2.7")];
    assert!(refused(&c).contains("127.0.1.1"));
    c.net.names.lock().unwrap().clear();
    c.cfg.response.server_addresses = vec![ip("192.0.2.7"), ip("10.9.9.1")];
    assert!(refused(&c).contains("10.9.9.1"));

    c.cfg.response.server_addresses.pop();
    c.net.own.lock().unwrap().clear();
    assert!(refused(&c).contains("cannot be found out"), "rather not when it is not known");
    *c.net.own.lock().unwrap() = vec![ip("10.9.9.1")];
    let (r, _) = c.start();
    c.isolate(&r, 1);
}
