//! A thread for work that blocks but must not wait for others. Tokio's
//! blocking pool is shared with the collectors, and a few of them that hang
//! (WMI, COM) can use it up.

use anyhow::{Context, Result, anyhow};

type Job = Box<dyn FnOnce() + Send>;

/// Runs one job after the other. The thread ends with the last handle.
#[derive(Debug, Clone)]
pub struct Worker(std::sync::mpsc::Sender<Job>);

impl Worker {
    pub fn start(name: &str) -> Result<Worker> {
        let (tx, jobs) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                for job in jobs {
                    // The caller sees its answer missing; the thread must survive for the others.
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                }
            })
            .with_context(|| format!("cannot start the thread {name}"))?;
        Ok(Worker(tx))
    }

    pub async fn run<R: Send + 'static>(&self, f: impl FnOnce() -> R + Send + 'static) -> Result<R> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.0
            .send(Box::new(move || {
                let _ = tx.send(f());
            }))
            .map_err(|_| anyhow!("the thread has ended"))?;
        rx.await.context("the task was interrupted")
    }
}
