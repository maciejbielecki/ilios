//! Crashes between the moment a collector has handed over an event and the
//! moment the event is stored: the record must be read again, and only then.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_agent::agent::{self, AgentOptions};
use ilios_agent::buffer::{Buffer, MAX_EVENT_BYTES};
use ilios_agent::config::AgentConfig;
use ilios_agent::helper::{HelperEnv, serve_session};
use ilios_agent::helper_link::{HelperBatch, HelperLink, Outputs};
use ilios_agent::ipc::transport::IpcListener;
use ilios_agent::outbox::Outbox;
use ilios_agent::runtime::Registry;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, CursorKeeper, Event, EventCategory, ModuleKind, ModuleManifest, PrivacyPolicy,
    ProbeEnv,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const ID: &str = "test.reader";

/// A log in memory and a collector that reads it from a saved position.
/// `-` is a record that is filtered out, `#` one too large to be stored.
#[derive(Clone, Default)]
struct Reader {
    log: Arc<Mutex<Vec<String>>>,
    /// Records of which the events have been handed over, over all runs.
    read: Arc<Mutex<Vec<String>>>,
}

impl Reader {
    fn write(&self, records: &[&str]) {
        self.log.lock().unwrap().extend(records.iter().map(|r| r.to_string()));
    }
    fn read(&self) -> Vec<String> {
        self.read.lock().unwrap().clone()
    }
    fn registry(&self) -> Registry {
        Registry::build(vec![Arc::new(self.clone()) as Arc<dyn Collector>])
    }
}

#[async_trait]
impl Collector for Reader {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new(ID, "reader", "0.1.0", ModuleKind::Agent, "test");
        m.enabled_by_default = true;
        m
    }
    async fn probe(&self, _: &ProbeEnv) -> Vec<Capability> {
        vec![]
    }
    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let file = ctx.state_dir.join("cursor");
        let mut at: usize = std::fs::read_to_string(&file).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        let mut keeper =
            CursorKeeper::new(&ctx.sink, Duration::from_millis(50), move |n: &usize| std::fs::write(&file, n.to_string()).is_ok());
        loop {
            let stop = ctx.cancel.is_cancelled();
            let new = self.log.lock().unwrap()[at..].to_vec();
            for r in new {
                if r != "-" {
                    let text = if r == "#" { "x".repeat(MAX_EVENT_BYTES + 1) } else { r.clone() };
                    ctx.sink.emit(Event::new("", EventCategory::Log, "record").message(text)).await?;
                }
                self.read.lock().unwrap().push(r);
                at += 1;
                keeper.push(at);
            }
            keeper.push(at);
            keeper.tick();
            if stop {
                keeper.finish().await;
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn cursor(modules: &Path) -> Option<usize> {
    std::fs::read_to_string(modules.join(ID).join("cursor")).ok()?.parse().ok()
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(20), "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// An agent in its own runtime, so that it can be killed.
struct Agent {
    rt: tokio::runtime::Runtime,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<anyhow::Result<i32>>,
}

impl Agent {
    fn start(state: &Path, reader: &Reader) -> Agent {
        let cfg = AgentConfig { state_dir: state.to_path_buf(), shutdown_timeout_secs: 5, ..Default::default() };
        let opts = AgentOptions { registry: Some(reader.registry()), ..AgentOptions::new(cfg) };
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let cancel = CancellationToken::new();
        let task = rt.spawn(agent::run(opts, cancel.clone()));
        Agent { rt, cancel, task }
    }
    fn stop(self) {
        self.cancel.cancel();
        assert_eq!(self.rt.block_on(self.task).unwrap().unwrap(), 0);
    }
    fn kill(self) {
        self.rt.shutdown_background();
    }
}

fn stored(state: &Path) -> Vec<String> {
    let b = Buffer::open(&state.join("buffer.db"), 1 << 30).unwrap();
    let mut all: Vec<String> = b
        .peek_blocking(10_000, 1 << 30)
        .unwrap()
        .iter()
        .map(|e| serde_json::from_slice::<Event>(&e.json).unwrap())
        .filter(|e| e.action == "record")
        .map(|e| e.message)
        .collect();
    all.sort();
    all
}

#[test]
fn what_the_buffer_had_not_stored_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let modules = state.join("modules");
    let reader = Reader::default();

    let a = Agent::start(&state, &reader);
    reader.write(&["a", "b"]);
    wait_for("a and b are stored", || cursor(&modules) == Some(2));
    // From now on the buffer cannot be written.
    let blocker = rusqlite::Connection::open(state.join("buffer.db")).unwrap();
    blocker.busy_timeout(Duration::from_secs(10)).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    reader.write(&["c", "-", "d"]);
    wait_for("c and d are handed over", || reader.read().len() == 5);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(cursor(&modules), Some(2), "not ahead of the buffer");
    a.kill();
    // The thread of the killed agent that is writing cannot be killed. It gives
    // up after 5 s, a little later on Windows, where short sleeps take longer.
    std::thread::sleep(Duration::from_secs(10));
    blocker.execute_batch("ROLLBACK").unwrap();
    drop(blocker);
    assert_eq!(stored(&state), ["a", "b"]);

    let b = Agent::start(&state, &reader);
    wait_for("the rest is read again", || cursor(&modules) == Some(5));
    b.stop();
    assert_eq!(stored(&state), ["a", "b", "c", "d"]);

    // Stopped in order: everything written before the stop is confirmed, even the last record.
    let c = Agent::start(&state, &reader);
    wait_for("the reader runs", || modules.join(ID).exists() && reader.read().len() == 8);
    reader.write(&["e"]);
    wait_for("e is handed over", || reader.read().len() == 9);
    c.stop();
    assert_eq!(cursor(&modules), Some(6));
    assert_eq!(stored(&state), ["a", "b", "c", "d", "e"]);
}

/// Main side of a helper session that answers every batch with `answer`
/// (`None`: not at all) and collects the messages.
struct Main {
    link: HelperLink,
    cancel: CancellationToken,
    got: Arc<Mutex<Vec<String>>>,
}

impl Main {
    fn connect(ep: &str, answer: Option<bool>) -> Main {
        let (events, _) = mpsc::channel(100);
        let (batches, mut rx) = mpsc::channel::<HelperBatch>(4);
        let got: Arc<Mutex<Vec<String>>> = Arc::default();
        let g = got.clone();
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Some(b) = rx.recv().await {
                g.lock().unwrap().extend(b.events.into_iter().map(|e| e.message));
                match answer {
                    Some(stored) => drop(b.done.send(stored)),
                    None => open.push(b.done),
                }
            }
        });
        let out = Outputs { events, batches, restart: CancellationToken::new(), contact: Arc::default(), response: Arc::default() };
        let cancel = CancellationToken::new();
        let link = HelperLink::spawn(ep.to_string(), vec![ID.into()], out, Duration::from_secs(8), cancel.clone());
        link.configure(Default::default(), PrivacyPolicy::default());
        Main { link, cancel, got }
    }
    fn got(&self) -> Vec<String> {
        self.got.lock().unwrap().clone()
    }
    async fn stop(&self) {
        self.cancel.cancel();
        self.link.ended().await;
    }
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(30), "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A new helper process: its outbox is empty.
async fn helper(ep: &str, dir: PathBuf, reader: &Reader) -> tokio::task::JoinHandle<()> {
    let mut l = IpcListener::bind(ep, "no-such-user-ilios").await.unwrap();
    let reader = reader.clone();
    let outbox = Arc::<Outbox>::default();
    tokio::spawn(async move {
        loop {
            let s = l.accept().await.unwrap();
            let env = HelperEnv {
                outbox: outbox.clone(),
                ..HelperEnv::new(reader.registry(), dir.clone(), Default::default(), Duration::from_secs(5))
            };
            let _ = serve_session(s, env, CancellationToken::new()).await;
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_main_process_had_not_stored_is_read_again_after_a_helper_crash() {
    let dir = tempfile::tempdir().unwrap();
    let ep = if cfg!(windows) {
        format!(r"\\.\pipe\ilios-agent-test-{}", uuid::Uuid::new_v4())
    } else {
        dir.path().join("h.sock").to_string_lossy().into_owned()
    };
    let modules = dir.path().join("modules");
    let reader = Reader::default();
    reader.write(&["a", "-", "#", "b"]);

    // Batches that arrive but are never confirmed, or confirmed as given up.
    for answer in [None, Some(false)] {
        let server = helper(&ep, dir.path().into(), &reader).await;
        let main = Main::connect(&ep, answer);
        until("a and b arrive", || main.got() == ["a", "b"]).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(cursor(&modules).is_none_or(|c| c == 0), "{answer:?}: {:?}", cursor(&modules));
        server.abort();
        let _ = server.await;
        main.stop().await;
        #[cfg(unix)]
        let _ = std::fs::remove_file(&ep);
    }

    let server = helper(&ep, dir.path().into(), &reader).await;
    let main = Main::connect(&ep, Some(true));
    until("read again", || main.got() == ["a", "b"]).await;
    until("filtered and oversized records do not hold the cursor", || cursor(&modules) == Some(4)).await;
    // An orderly stop confirms what is still on the way.
    reader.write(&["c", "-"]);
    until("c is handed over", || reader.read().iter().filter(|r| *r == "c").count() == 1).await;
    main.stop().await;
    until("the last cursor", || cursor(&modules) == Some(6)).await;
    assert_eq!(main.got(), ["a", "b", "c"]);

    // Nothing is read twice after that.
    let main = Main::connect(&ep, Some(true));
    reader.write(&["d"]);
    until("d arrives", || !main.got().is_empty()).await;
    main.stop().await;
    assert_eq!(main.got(), ["d"]);
    server.abort();
}
