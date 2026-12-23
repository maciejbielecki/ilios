//! Return to the previous executable when an update does not work.
//!
//! Whoever replaces the executable (the privileged helper, or the agent itself
//! when it runs in one process) first keeps a copy of the old one and writes a
//! marker:
//!
//! ```text
//! <dir>/rollback/previous      the executable before the update
//! <dir>/rollback/pending.json  the update that is not confirmed yet
//! <dir>/rollback/refused.json  updates that were undone; not installed again
//! ```
//!
//! `<dir>` is the helper's directory, which only administrators can change:
//! the unprivileged agent cannot plant an executable there. The files name no
//! paths; what is restored is always `previous`, and only if it still has the
//! recorded hash. What the agent can do is to bring a rollback about, by
//! reporting for half an hour that the server does not answer or by not
//! reporting at all, but only while the update is not confirmed, and only to
//! the version that ran before.
//!
//! The new version is confirmed when both processes have run for a minute and
//! the server has answered a Hello. It is undone, once, when
//!
//! * the process fails to start several times in a row,
//! * the main process does not report to the helper at all, or
//! * the server could be reached for half an hour but never answered. Without
//!   a network nothing is decided: a notebook that leaves the office is not a
//!   broken update. (The old version was connected shortly before the update:
//!   it came over that connection.)
//!
//! What this cannot catch is an executable that the system does not start at
//! all; for that the new file has to print its version before it is installed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use ilios_core::{Event, Severity};
use ilios_pki::{secure_fs, signing};
use serde::{Deserialize, Serialize};

use crate::runtime::agent_event;

/// Starts without reaching [`STABLE_TICKS`] after which the update is undone.
const MAX_FAILED_STARTS: u32 = 3;
/// [`Watch::tick`] is called in this interval. Time is counted in ticks, not
/// by the clock, so that a computer that slept has not waited.
pub const TICK: Duration = Duration::from_secs(10);
const CONFIRM_TICKS: u32 = 6;
const STABLE_TICKS: u32 = 12;
const SILENT_TICKS: u32 = 60;
/// How often the main process reports, and how many reports in a row may say
/// that the server is there but does not answer.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(30);
const UNANSWERED_REPORTS: u32 = 60;
/// One tick less than [`REPORT_INTERVAL`]: reports and ticks do not run in step.
const REPORT_TICKS: u32 = (REPORT_INTERVAL.as_secs() / TICK.as_secs()) as u32 - 1;
/// Undone updates remembered.
const MAX_REFUSED: usize = 20;

/// `version:sha256`, the identity of an update.
pub fn update_key(version: &str, sha256: &str) -> String {
    format!("{version}:{}", sha256.trim().to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Pending {
    version: String,
    sha256: String,
    previous_version: String,
    previous_sha256: String,
    applied_at: DateTime<Utc>,
    /// Starts of the new version that did not (yet) turn out stable.
    starts: u32,
}

/// An update that was undone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Undone {
    version: String,
    sha256: String,
    restored_version: String,
    reason: String,
    at: DateTime<Utc>,
    reported: bool,
}

/// What a start of the process means for a pending update.
#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    Normal,
    /// The previous executable is back in place: exit, to be started again.
    RolledBack,
}

/// The files of one owner (see the module documentation).
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

fn hash_file(p: &Path) -> Result<String> {
    let f = std::fs::File::open(p).with_context(|| format!("cannot open {}", p.display()))?;
    Ok(hex::encode(signing::sha256_reader(std::io::BufReader::new(f))?))
}

impl Store {
    /// `owner_dir`: the helper's directory, or the state directory of an agent
    /// that runs in one process.
    pub fn new(owner_dir: &Path) -> Store {
        Store { dir: owner_dir.join("rollback") }
    }

    fn previous(&self) -> PathBuf {
        self.dir.join("previous")
    }

    fn read<T: serde::de::DeserializeOwned>(&self, name: &str) -> Option<T> {
        serde_json::from_slice(&std::fs::read(self.dir.join(name)).ok()?).ok()
    }

    fn write(&self, name: &str, value: &impl Serialize) -> Result<()> {
        secure_fs::write_admin_file(&self.dir.join(name), &serde_json::to_vec_pretty(value)?)
            .with_context(|| format!("cannot write {}", self.dir.join(name).display()))
    }

    fn pending(&self) -> Option<Pending> {
        self.read("pending.json")
    }

    pub fn is_pending(&self) -> bool {
        self.pending().is_some()
    }

    fn undone(&self) -> Vec<Undone> {
        self.read("refused.json").unwrap_or_default()
    }

    /// Keys of the updates that must not be installed again.
    pub fn refused(&self) -> Vec<String> {
        self.undone().iter().map(|u| update_key(&u.version, &u.sha256)).collect()
    }

    /// Keep a copy of `target` and mark the update as not confirmed.
    pub fn begin(&self, target: &Path, version: &str, sha256: &str) -> Result<()> {
        if self.refused().contains(&update_key(version, sha256)) {
            bail!("update {version} was undone on this computer and is not installed again automatically");
        }
        if self.is_pending() {
            bail!("the previous update is not confirmed yet");
        }
        crate::trust::prepare(&self.dir)?;
        let previous = self.previous();
        let _ = std::fs::remove_file(&previous);
        std::fs::copy(target, &previous).with_context(|| format!("cannot keep a copy of {}", target.display()))?;
        std::fs::OpenOptions::new().write(true).open(&previous)?.sync_all()?;
        self.write(
            "pending.json",
            &Pending {
                version: version.into(),
                sha256: sha256.into(),
                previous_version: crate::VERSION.into(),
                previous_sha256: hash_file(&previous)?,
                applied_at: Utc::now(),
                starts: 0,
            },
        )
    }

    /// The update works (or was never put in place): forget the way back.
    pub fn confirm(&self) {
        let _ = std::fs::remove_file(self.dir.join("pending.json"));
        let _ = std::fs::remove_file(self.previous());
    }

    /// Put the previous executable back at `target`.
    pub fn roll_back(&self, target: &Path, reason: &str) -> Result<()> {
        let p = self.pending().ok_or_else(|| anyhow!("no update is pending"))?;
        let previous = self.previous();
        if hash_file(&previous)? != p.previous_sha256 {
            bail!("the copy of the previous executable is damaged");
        }
        // Before the replacement: if the power fails in between, the old version must know what not to install.
        let mut undone = self.undone();
        undone.retain(|u| (&u.version, &u.sha256) != (&p.version, &p.sha256));
        undone.push(Undone {
            version: p.version,
            sha256: p.sha256,
            restored_version: p.previous_version,
            reason: reason.into(),
            at: Utc::now(),
            reported: false,
        });
        let excess = undone.len().saturating_sub(MAX_REFUSED);
        undone.drain(..excess);
        self.write("refused.json", &undone)?;
        crate::update::replace_executable(&previous, target)?;
        self.confirm();
        Ok(())
    }

    /// To be called first thing when the process starts, before anything that
    /// a broken version could fail at.
    pub fn at_start(&self, target: &Path) -> Result<Start> {
        self.at_start_as(target, crate::VERSION)
    }

    fn at_start_as(&self, target: &Path, running: &str) -> Result<Start> {
        if !self.dir.exists() {
            return Ok(Start::Normal);
        }
        // Do not act on files that somebody else prepared.
        if let Some(owner) = self.dir.parent() {
            // Of an agent in one process it is the state directory, which its user keeps.
            secure_fs::create_admin_dir(owner).with_context(|| format!("{} cannot be trusted", owner.display()))?;
        }
        crate::trust::prepare(&self.dir)?;
        let Some(mut p) = self.pending() else { return Ok(Start::Normal) };
        if ilios_core::version::compare_versions(&p.version, running) != std::cmp::Ordering::Equal {
            // Interrupted before the replacement, or an administrator installed another version since.
            self.confirm();
            return Ok(Start::Normal);
        }
        if p.starts >= MAX_FAILED_STARTS {
            self.roll_back(target, &format!("version {} did not start properly {} times in a row", p.version, p.starts))?;
            return Ok(Start::RolledBack);
        }
        p.starts += 1;
        self.write("pending.json", &p)?;
        Ok(Start::Normal)
    }

    /// The process runs properly, or was stopped in order: earlier starts do not count.
    pub fn reset_starts(&self) {
        if let Some(mut p) = self.pending()
            && p.starts > 0
        {
            p.starts = 0;
            if let Err(e) = self.write("pending.json", &p) {
                tracing::warn!(error = %format!("{e:#}"), "cannot update the state of the pending update");
            }
        }
    }

    /// Events about rollbacks that have not been reported.
    pub fn take_reports(&self) -> Vec<Event> {
        let mut undone = self.undone();
        let events: Vec<Event> = undone
            .iter()
            .filter(|u| !u.reported)
            .map(|u| {
                agent_event(
                    "update_rolled_back",
                    Severity::High,
                    format!("update {} was undone, version {} is running again: {}", u.version, u.restored_version, u.reason),
                )
                .field("version", u.version.clone())
                .field("restored_version", u.restored_version.clone())
                .field("reason", u.reason.clone())
                .field("rolled_back_at", u.at.to_rfc3339())
            })
            .collect();
        if !events.is_empty() {
            undone.iter_mut().for_each(|u| u.reported = true);
            if let Err(e) = self.write("refused.json", &undone) {
                tracing::warn!(error = %format!("{e:#}"), "cannot note that the rollback was reported");
            }
        }
        events
    }
}

/// What the main process knows about the server since it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Contact {
    /// No connection at all: says nothing about this version.
    Unreachable,
    /// The server accepts connections, but no Hello has succeeded.
    Unanswered,
    /// The server has answered a Hello.
    Answered,
}

/// Shared, sticky once [`Contact::Answered`].
#[derive(Default)]
pub struct ServerContact(AtomicU8);

impl ServerContact {
    pub fn get(&self) -> Contact {
        match self.0.load(Ordering::Relaxed) {
            2 => Contact::Answered,
            1 => Contact::Unanswered,
            _ => Contact::Unreachable,
        }
    }

    pub fn set(&self, c: Contact) {
        if self.get() != Contact::Answered {
            self.0.store(c as u8, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Wait,
    /// Running for a while: earlier failed starts do not count any more.
    Stable,
    Confirm,
    RollBack(String),
}

/// Decides about a pending update while the new version runs.
#[derive(Debug)]
pub struct Watch {
    ticks: u32,
    /// Ticks since the main process was last heard of; `None` while it is
    /// stopped on purpose, or when there is no other process to wait for.
    silent: Option<u32>,
    answered: bool,
    unanswered: u32,
    /// Ticks since the last report that was counted in `unanswered`.
    counted: u32,
    settled: bool,
}

impl Watch {
    /// `separate_main`: the main process is another one that has to report.
    pub fn new(pending: bool, separate_main: bool) -> Watch {
        Watch { ticks: 0, silent: separate_main.then_some(0), answered: false, unanswered: 0, counted: REPORT_TICKS, settled: !pending }
    }

    pub fn report(&mut self, c: Contact) {
        if self.silent.is_some() {
            self.silent = Some(0);
        }
        match c {
            Contact::Answered => self.answered = true,
            // At most one per interval: many at once are not half an hour.
            Contact::Unanswered if self.counted < REPORT_TICKS => {}
            Contact::Unanswered => {
                self.unanswered += 1;
                self.counted = 0;
            }
            Contact::Unreachable => self.unanswered = 0,
        }
    }

    pub fn main_connected(&mut self) {
        self.silent.get_or_insert(0);
    }

    /// Whether the main process has not been heard of for long.
    pub fn main_silent(&self) -> bool {
        self.silent.is_some_and(|s| s >= SILENT_TICKS)
    }

    /// The main process stopped in order.
    pub fn main_stopped(&mut self) {
        self.silent = None;
    }

    pub fn tick(&mut self) -> Verdict {
        if self.settled {
            return Verdict::Wait;
        }
        self.ticks += 1;
        self.counted = self.counted.saturating_add(1);
        if let Some(s) = &mut self.silent {
            *s += 1;
        }
        if self.answered && self.ticks >= CONFIRM_TICKS {
            self.settled = true;
            return Verdict::Confirm;
        }
        let failed = if self.main_silent() {
            "the agent process did not come up"
        } else if self.unanswered >= UNANSWERED_REPORTS {
            "the server could be reached, but the agent could not establish a session"
        } else if self.ticks == STABLE_TICKS {
            return Verdict::Stable;
        } else {
            return Verdict::Wait;
        };
        self.settled = true;
        Verdict::RollBack(failed.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        _dir: tempfile::TempDir,
        target: PathBuf,
        store: Store,
    }

    /// "old" was replaced by "new", announced as 9.0.0.
    fn updated() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(if cfg!(windows) { "agent.exe" } else { "agent" });
        std::fs::write(&target, b"old").unwrap();
        let new = dir.path().join("new");
        std::fs::write(&new, b"new").unwrap();
        let store = Store::new(&dir.path().join("helper"));
        store.begin(&target, "9.0.0", "AB").unwrap();
        crate::update::replace_executable(&new, &target).unwrap();
        Fixture { _dir: dir, target, store }
    }

    #[test]
    fn repeated_failed_starts_restore_the_previous_executable() {
        let f = updated();
        for _ in 0..MAX_FAILED_STARTS {
            assert_eq!(f.store.at_start_as(&f.target, "9.0.0").unwrap(), Start::Normal);
        }
        assert_eq!(std::fs::read(&f.target).unwrap(), b"new");
        assert_eq!(f.store.at_start_as(&f.target, "9.0.0").unwrap(), Start::RolledBack);
        assert_eq!(std::fs::read(&f.target).unwrap(), b"old");
        // The old version starts: nothing pending, one report, and the update stays refused.
        assert_eq!(f.store.at_start(&f.target).unwrap(), Start::Normal);
        let reports = f.store.take_reports();
        assert_eq!(reports.len(), 1);
        assert_eq!((reports[0].action.as_str(), reports[0].severity), ("update_rolled_back", Severity::High));
        assert!(f.store.take_reports().is_empty());
        assert_eq!(f.store.refused(), ["9.0.0:ab"]);
        assert!(f.store.begin(&f.target, "9.0.0", "ab").unwrap_err().to_string().contains("not installed again"));
        f.store.begin(&f.target, "9.0.0", "cd").unwrap(); // another build of it is a new attempt
    }

    #[test]
    fn a_confirmed_or_stable_version_is_kept() {
        let f = updated();
        for _ in 0..10 {
            assert_eq!(f.store.at_start_as(&f.target, "9.0.0").unwrap(), Start::Normal);
            f.store.reset_starts();
        }
        f.store.confirm();
        for _ in 0..10 {
            assert_eq!(f.store.at_start_as(&f.target, "9.0.0").unwrap(), Start::Normal);
        }
        assert_eq!(std::fs::read(&f.target).unwrap(), b"new");
        assert!(f.store.refused().is_empty() && f.store.take_reports().is_empty());
    }

    #[test]
    fn marker_of_another_version_is_dropped() {
        let f = updated();
        for _ in 0..10 {
            assert_eq!(f.store.at_start(&f.target).unwrap(), Start::Normal);
        }
        assert!(!f.store.is_pending());
    }

    #[test]
    fn a_changed_copy_is_not_restored() {
        let f = updated();
        std::fs::write(f.store.previous(), b"evil").unwrap();
        assert!(f.store.roll_back(&f.target, "x").is_err());
        assert_eq!(std::fs::read(&f.target).unwrap(), b"new");
    }

    fn run(w: &mut Watch, ticks: u32, report: Option<Contact>) -> Vec<Verdict> {
        let mut out = Vec::new();
        for i in 0..ticks {
            if let Some(c) = report
                && i % 3 == 0
            {
                w.report(c);
            }
            let v = w.tick();
            if v != Verdict::Wait {
                out.push(v);
            }
        }
        out
    }

    #[test]
    fn server_answer_confirms_after_a_minute() {
        let mut w = Watch::new(true, true);
        assert_eq!(run(&mut w, CONFIRM_TICKS - 1, Some(Contact::Answered)), []);
        assert_eq!(run(&mut w, 10_000, None), [Verdict::Confirm]);
    }

    #[test]
    fn silent_main_process_undoes_the_update_once() {
        let mut w = Watch::new(true, true);
        let v = run(&mut w, 10_000, None);
        assert!(matches!(v.as_slice(), [Verdict::Stable, Verdict::RollBack(_)]), "{v:?}");
        // ... but not when an administrator stopped it.
        let mut w = Watch::new(true, true);
        w.main_stopped();
        assert_eq!(run(&mut w, 10_000, None), [Verdict::Stable]);
        w.main_connected();
        assert!(matches!(run(&mut w, 10_000, None).as_slice(), [Verdict::RollBack(_)]));
    }

    #[test]
    fn an_offline_server_decides_nothing() {
        let mut w = Watch::new(true, true);
        assert_eq!(run(&mut w, 100_000, Some(Contact::Unreachable)), [Verdict::Stable]);
        assert!(matches!(run(&mut w, 100_000, Some(Contact::Unanswered)).as_slice(), [Verdict::RollBack(_)]));
        // Without a pending update nothing ever happens.
        assert_eq!(run(&mut Watch::new(false, true), 100_000, None), []);
    }

    #[test]
    fn many_reports_at_once_undo_nothing() {
        let mut w = Watch::new(true, true);
        (0..10_000).for_each(|_| w.report(Contact::Unanswered));
        assert_eq!(w.tick(), Verdict::Wait);
        assert_eq!(w.unanswered, 1);
        // Reports in the usual interval do, after about half an hour.
        let mut ticks = 1;
        while w.tick() == Verdict::Wait || ticks + 1 == STABLE_TICKS {
            ticks += 1;
            if ticks % 3 == 0 {
                w.report(Contact::Unanswered);
            }
            assert!(ticks < 200, "never");
        }
        assert!((170..190).contains(&ticks), "{ticks}");
    }

    #[test]
    fn contact_is_sticky() {
        let c = ServerContact::default();
        assert_eq!(c.get(), Contact::Unreachable);
        c.set(Contact::Unanswered);
        assert_eq!(c.get(), Contact::Unanswered);
        c.set(Contact::Answered);
        c.set(Contact::Unreachable);
        assert_eq!(c.get(), Contact::Answered);
    }
}
