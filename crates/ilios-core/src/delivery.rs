//! Read positions that never get ahead of what has been stored.
//!
//! A collector that saved its position (journal cursor, bookmark, file offset)
//! as soon as it had handed the events to the [`EventSink`] would skip for ever
//! what was still on the way when the agent crashed. Therefore
//!
//! * the process that takes the events out of the channel owns a
//!   [`DeliveryTracker`] and tells it which events are [`stored`] and which it
//!   had to give up ([`abandoned`]),
//! * the sink numbers the events a collector emits; a [`Mark`] is covered when
//!   every event up to it is finished,
//! * the collector gives each position it has reached to a [`CursorKeeper`],
//!   which writes it once the mark taken at that moment is covered.
//!
//! After a crash the records behind the saved position are read again, so events
//! can arrive twice. [`record_event_id`] gives them the same id each time where
//! the source identifies its records; buffer and server ignore known ids.
//!
//! [`stored`]: DeliveryTracker::stored
//! [`abandoned`]: DeliveryTracker::abandoned

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::platform::{EventSink, HostInfo};

/// How long an abandoned event holds back the position of its collector.
const HOLD: Duration = Duration::from_secs(3600);
/// How long a stopping collector waits for the confirmation of its last events.
/// Well below the time the runtime gives a module to stop.
const FINISH_WAIT: Duration = Duration::from_secs(2);
const FINISH_POLL: Duration = Duration::from_millis(20);
/// Positions reached within this time share one entry of a [`CursorKeeper`].
const STEP: Duration = Duration::from_millis(250);
const MAX_PENDING: usize = 64;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The unfinished events of one sink.
#[derive(Debug, Default)]
pub(crate) struct Progress(Mutex<Open>);

#[derive(Debug, Default)]
struct Open {
    last: u64,
    /// By number; with the end of the hold when the event was abandoned.
    events: BTreeMap<u64, Option<Instant>>,
}

impl Progress {
    fn covers(&self, mark: Mark) -> bool {
        let mut o = lock(&self.0);
        while let Some(first) = o.events.first_entry() {
            if *first.key() > mark.0 {
                break;
            }
            match first.get() {
                Some(until) if *until <= Instant::now() => drop(first.remove()),
                _ => return false,
            }
        }
        true
    }
}

type OpenEvent = (Arc<Progress>, u64);

#[derive(Debug, Default)]
struct Tracked {
    /// The same id can be open more than once: a record that is read again
    /// while its first event is still on the way.
    open: Mutex<HashMap<Uuid, Vec<OpenEvent>>>,
    closed: AtomicBool,
}

/// Knows which emitted events are not stored yet. Cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct DeliveryTracker(Arc<Tracked>);

impl DeliveryTracker {
    /// Before the event is put into the channel: its receiver may be faster.
    pub(crate) fn accept(&self, progress: &Arc<Progress>, id: Uuid) {
        let mut open = lock(&self.0.open);
        let mut o = lock(&progress.0);
        o.last += 1;
        let n = o.last;
        o.events.insert(n, None);
        open.entry(id).or_default().push((progress.clone(), n));
    }

    /// These events are in durable storage, or can never be stored (refused for
    /// their size): reading them again would not change anything.
    pub fn stored(&self, ids: impl IntoIterator<Item = Uuid>) {
        self.finish(ids, None);
    }

    /// These events were given up although they could be stored another time.
    /// They hold the position back for an hour: a restart in that time (the
    /// usual cure for a full disk or a stuck service) reads them again, while
    /// no restart is triggered by it and the position cannot get stuck, so
    /// there is neither a loop nor an unlimited amount to read again.
    pub fn abandoned(&self, ids: impl IntoIterator<Item = Uuid>) {
        self.finish(ids, Some(Instant::now() + HOLD));
    }

    fn finish(&self, ids: impl IntoIterator<Item = Uuid>, hold: Option<Instant>) {
        let mut open = lock(&self.0.open);
        for id in ids {
            for (progress, n) in open.remove(&id).unwrap_or_default() {
                let mut o = lock(&progress.0);
                match hold {
                    None => drop(o.events.remove(&n)),
                    Some(_) => drop(o.events.insert(n, hold)),
                }
            }
        }
    }

    /// Nobody will report anything any more: stopping collectors need not wait.
    pub fn close(&self) {
        self.0.closed.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Relaxed)
    }

    /// Events that are neither stored nor abandoned.
    pub fn unfinished(&self) -> usize {
        lock(&self.0.open).values().map(Vec::len).sum()
    }
}

/// Everything a sink had accepted at some moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark(u64);

impl EventSink {
    /// The number of the event accepted last.
    pub fn mark(&self) -> Mark {
        Mark(lock(&self.progress().0).last)
    }

    /// Whether every event up to `mark` is finished. Always the case for a sink
    /// without a [`DeliveryTracker`].
    pub fn covers(&self, mark: Mark) -> bool {
        self.progress().covers(mark)
    }
}

struct Pending<T> {
    mark: Mark,
    since: Instant,
    cursor: T,
}

/// Saves the read position of a collector, never ahead of what is stored.
///
/// Use: load the old position, emit the events of a record, [`push`] the
/// position behind it (also when the record produced no event), call [`tick`]
/// regularly, also while the source is quiet, and [`finish`] at an orderly stop.
///
/// [`push`]: CursorKeeper::push
/// [`tick`]: CursorKeeper::tick
/// [`finish`]: CursorKeeper::finish
pub struct CursorKeeper<T> {
    sink: EventSink,
    save: Box<dyn FnMut(&T) -> bool + Send>,
    every: Duration,
    saved_at: Option<Instant>,
    /// The position pushed last.
    last: Option<T>,
    pending: VecDeque<Pending<T>>,
    /// Covered, but not saved yet.
    ready: Option<T>,
}

impl<T: Clone + PartialEq> CursorKeeper<T> {
    /// `save` writes a position and returns whether it succeeded (it reports
    /// the error itself); it is called at most once per `every`.
    pub fn new(sink: &EventSink, every: Duration, save: impl FnMut(&T) -> bool + Send + 'static) -> Self {
        CursorKeeper { sink: sink.clone(), save: Box::new(save), every, saved_at: None, last: None, pending: VecDeque::new(), ready: None }
    }

    /// Everything before `cursor` has been read and its events are emitted.
    pub fn push(&mut self, cursor: T) {
        if self.last.as_ref() == Some(&cursor) {
            return;
        }
        self.last = Some(cursor.clone());
        let mark = self.sink.mark();
        let full = self.pending.len() >= MAX_PENDING;
        match self.pending.back_mut() {
            Some(p) if p.mark == mark || full || p.since.elapsed() < STEP => (p.mark, p.cursor) = (mark, cursor),
            _ => self.pending.push_back(Pending { mark, since: Instant::now(), cursor }),
        }
    }

    /// The position pushed last, for continuing within the same run.
    pub fn last(&self) -> Option<&T> {
        self.last.as_ref()
    }

    /// Save the newest covered position when it is time to.
    pub fn tick(&mut self) {
        if self.saved_at.is_none_or(|t| t.elapsed() >= self.every) {
            self.save_now();
        }
    }

    /// Save the newest covered position.
    pub fn save_now(&mut self) {
        while self.pending.front().is_some_and(|p| self.sink.covers(p.mark)) {
            self.ready = self.pending.pop_front().map(|p| p.cursor);
        }
        if let Some(c) = &self.ready {
            self.saved_at = Some(Instant::now());
            if (self.save)(c) {
                self.ready = None;
            }
        }
    }

    fn waiting(&mut self, until: Instant) -> bool {
        self.save_now();
        !self.pending.is_empty() && !self.sink.is_abandoned() && Instant::now() < until
    }

    /// Orderly stop: wait briefly until the last events are stored, then save.
    /// What is not confirmed in time is read again after the restart.
    pub async fn finish(mut self) {
        let until = Instant::now() + FINISH_WAIT;
        while self.waiting(until) {
            tokio::time::sleep(FINISH_POLL).await;
        }
    }

    /// [`CursorKeeper::finish`] for collectors on their own thread.
    pub fn finish_blocking(mut self) {
        let until = Instant::now() + FINISH_WAIT;
        while self.waiting(until) {
            std::thread::sleep(FINISH_POLL);
        }
    }
}

/// The same id each time the record `record` is read, so that a record read
/// twice is stored once. `None` without a machine id: without one, two hosts
/// could produce the same id, and the server would ignore one of the events.
///
/// `record` must identify the record on this machine for ever, also after the
/// log was cleared, so a plain record number is not enough. The host name is
/// included for cloned machines that kept their machine id.
pub fn record_event_id(host: &HostInfo, module: &str, record: &str, action: &str, index: usize) -> Option<Uuid> {
    let machine = host.machine_id.as_deref().filter(|m| !m.is_empty())?;
    let mut h = Sha256::new();
    for part in ["ilios-record", machine, &host.hostname, module, record, action, &index.to_string()] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&h.finalize()[..16]);
    Some(uuid::Builder::from_custom_bytes(id).into_uuid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Event, EventCategory};
    use crate::platform::HealthHandle;
    use tokio::sync::mpsc;

    fn event() -> Event {
        Event::new("m.x", EventCategory::Log, "log_record")
    }

    fn tracked() -> (EventSink, mpsc::Receiver<Event>, DeliveryTracker) {
        let (tx, rx) = mpsc::channel(16);
        let t = DeliveryTracker::default();
        (EventSink::new(tx, "m.x", "h", HealthHandle::new()).tracked(t.clone()), rx, t)
    }

    type Saved = Arc<Mutex<Vec<u32>>>;

    fn keeper(sink: &EventSink, every: Duration) -> (CursorKeeper<u32>, Saved) {
        let saved = Saved::default();
        let s = saved.clone();
        let k = CursorKeeper::new(sink, every, move |c: &u32| {
            lock(&s).push(*c);
            true
        });
        (k, saved)
    }

    #[tokio::test]
    async fn a_mark_is_covered_when_everything_before_it_is_finished() {
        let (sink, _rx, t) = tracked();
        assert!(sink.covers(sink.mark()), "nothing emitted");
        let (a, b, c) = (event(), event(), event());
        let ids = [a.id, b.id, c.id];
        sink.emit(a).await.unwrap();
        let first = sink.mark();
        assert!(sink.try_emit(b));
        let second = sink.mark();
        sink.emit(c).await.unwrap();
        t.stored([ids[1]]);
        assert!(!sink.covers(first) && !sink.covers(second), "a gap");
        t.stored([ids[0]]);
        assert!(sink.covers(second) && !sink.covers(sink.mark()));
        t.stored([ids[2], Uuid::now_v7()]);
        assert!(sink.covers(sink.mark()));
        assert_eq!(t.unfinished(), 0);
    }

    #[tokio::test]
    async fn an_event_that_was_not_accepted_does_not_block() {
        let (tx, _rx) = mpsc::channel(1);
        let t = DeliveryTracker::default();
        let sink = EventSink::new(tx, "m.x", "h", HealthHandle::new()).tracked(t.clone());
        let a = event();
        let id = a.id;
        sink.emit(a).await.unwrap();
        assert!(!sink.try_emit(event()), "full");
        assert!(tokio::time::timeout(Duration::from_millis(20), sink.emit(event())).await.is_err(), "cancelled while waiting");
        t.stored([id]);
        assert!(sink.covers(sink.mark()));
    }

    #[tokio::test]
    async fn an_abandoned_event_holds_the_position_only_for_a_while() {
        let (sink, _rx, t) = tracked();
        let (a, b) = (event(), event());
        let ids = [a.id, b.id];
        sink.emit(a).await.unwrap();
        sink.emit(b).await.unwrap();
        t.abandoned([ids[0]]);
        t.stored([ids[1]]);
        assert!(!sink.covers(sink.mark()));
        t.0.open.lock().unwrap().insert(ids[0], vec![(sink.progress().clone(), 1)]);
        t.finish([ids[0]], Some(Instant::now()));
        assert!(sink.covers(sink.mark()), "the hold is over");
    }

    #[tokio::test]
    async fn the_same_id_can_be_open_twice() {
        let (sink, _rx, t) = tracked();
        let a = event();
        sink.emit(a.clone()).await.unwrap();
        sink.emit(a.clone()).await.unwrap();
        t.stored([a.id]);
        assert!(sink.covers(sink.mark()));
    }

    #[tokio::test]
    async fn only_covered_cursors_are_saved() {
        let (sink, _rx, t) = tracked();
        let (mut k, saved) = keeper(&sink, Duration::ZERO);
        k.push(1);
        k.tick();
        assert_eq!(*lock(&saved), [1], "nothing was emitted: covered at once");
        let a = event();
        let id = a.id;
        sink.emit(a).await.unwrap();
        k.push(2);
        // filtered records: no event, but the position moves on
        k.push(3);
        k.tick();
        assert_eq!(*lock(&saved), [1]);
        t.stored([id]);
        k.tick();
        k.tick();
        assert_eq!(*lock(&saved), [1, 3]);
        k.push(3);
        k.tick();
        assert_eq!(*lock(&saved), [1, 3], "an unchanged position is not written again");
    }

    #[tokio::test]
    async fn an_older_covered_cursor_is_saved_while_newer_events_are_open() {
        let (sink, _rx, t) = tracked();
        let (mut k, saved) = keeper(&sink, Duration::ZERO);
        let (a, b) = (event(), event());
        let ids = [a.id, b.id];
        sink.emit(a).await.unwrap();
        k.push(1);
        tokio::time::sleep(STEP + Duration::from_millis(20)).await;
        sink.emit(b).await.unwrap();
        k.push(2);
        t.stored([ids[0]]);
        k.tick();
        assert_eq!(*lock(&saved), [1]);
        t.stored([ids[1]]);
        k.tick();
        assert_eq!(*lock(&saved), [1, 2]);
    }

    #[tokio::test]
    async fn saves_are_spaced_and_failed_ones_repeated() {
        let (sink, _rx, _t) = tracked();
        let (mut k, saved) = keeper(&sink, Duration::from_secs(60));
        for n in 0..5 {
            k.push(n);
            k.tick();
        }
        assert_eq!(*lock(&saved), [0]);
        k.finish().await;
        assert_eq!(*lock(&saved), [0, 4]);

        let tries = Arc::new(Mutex::new(0));
        let n = tries.clone();
        let mut k = CursorKeeper::new(&sink, Duration::ZERO, move |_: &u32| {
            *lock(&n) += 1;
            *lock(&n) == 2
        });
        k.push(1);
        k.tick();
        k.tick();
        k.tick();
        assert_eq!(*lock(&tries), 2);
    }

    #[tokio::test]
    async fn a_stop_waits_for_the_last_events_but_not_for_ever() {
        let (sink, _rx, t) = tracked();
        let (mut k, saved) = keeper(&sink, Duration::from_secs(60));
        let a = event();
        let id = a.id;
        sink.emit(a).await.unwrap();
        k.push(7);
        let t2 = t.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            t2.stored([id]);
        });
        k.finish().await;
        assert_eq!(*lock(&saved), [7]);

        let (mut k, saved) = keeper(&sink, Duration::from_secs(60));
        sink.emit(event()).await.unwrap();
        k.push(8);
        t.close();
        tokio::time::timeout(Duration::from_secs(1), k.finish()).await.expect("nobody confirms any more");
        assert!(lock(&saved).is_empty(), "read again after the restart");
    }

    #[tokio::test]
    async fn without_a_tracker_accepted_is_enough() {
        let (tx, _rx) = mpsc::channel(4);
        let sink = EventSink::new(tx, "m.x", "h", HealthHandle::new());
        let (mut k, saved) = keeper(&sink, Duration::ZERO);
        sink.emit(event()).await.unwrap();
        k.push(1);
        k.tick();
        assert_eq!(*lock(&saved), [1]);
    }

    #[test]
    fn record_ids_are_stable_and_distinct() {
        let host = |m: &str, n: &str| HostInfo { machine_id: Some(m.into()), hostname: n.into(), ..Default::default() };
        let h = host("m1", "a");
        let id = record_event_id(&h, "m.x", "r1", "log", 0).unwrap();
        assert_eq!(id, record_event_id(&h, "m.x", "r1", "log", 0).unwrap());
        assert_eq!(id.get_version_num(), 8);
        let others = [
            record_event_id(&host("m2", "a"), "m.x", "r1", "log", 0),
            record_event_id(&host("m1", "b"), "m.x", "r1", "log", 0),
            record_event_id(&h, "m.y", "r1", "log", 0),
            record_event_id(&h, "m.x", "r2", "log", 0),
            record_event_id(&h, "m.x", "r1", "logon", 0),
            record_event_id(&h, "m.x", "r1", "log", 1),
            record_event_id(&h, "m.xr", "1", "log", 0),
        ];
        assert!(others.iter().all(|o| o.is_some_and(|o| o != id)));
        assert_eq!(record_event_id(&HostInfo::default(), "m.x", "r1", "log", 0), None);
    }
}
