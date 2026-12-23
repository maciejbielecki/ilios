//! Local IPC between the unprivileged main process and the privileged
//! collector helper (architecture §5, privilege separation).
//!
//! Wire format: length-delimited JSON frames — a 4-byte big-endian payload
//! length followed by one UTF-8 JSON document ([`ToHelper`] or
//! [`FromHelper`]). Frames above [`MAX_FRAME_BYTES`] are refused by both
//! sides (the connection is dropped).
//!
//! Endpoints: a Unix domain socket (mode 0600, owned by the agent account,
//! peer uid checked with `SO_PEERCRED`) on Linux; a named pipe whose DACL
//! admits only LocalSystem, Administrators and the agent account, with the
//! client's token user checked as well, on Windows. See [`transport`].

pub mod transport;

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use ilios_core::{Capability, Event, ModuleHealth, ModuleManifest, ModuleSettings, PrivacyPolicy, PrivilegeLevel};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// IPC protocol version.
pub const IPC_VERSION: u32 = 3;

/// Largest accepted frame (16 MiB, same as the gRPC message limit).
pub const MAX_FRAME_BYTES: usize = ilios_proto::MAX_MESSAGE_BYTES;

/// Main → helper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToHelper {
    Hello {
        version: u32,
    },
    /// Desired settings of the helper-hosted modules + privacy policy.
    Configure {
        modules: BTreeMap<String, ModuleSettings>,
        privacy: PrivacyPolicy,
    },
    /// Re-run `probe()` and send `Capabilities`.
    Probe,
    /// Install a verified OS package (deb/rpm/msi). The helper re-verifies
    /// everything itself (against the update key in its own directory, on its
    /// own copy of the file) before executing anything.
    InstallPackage {
        path: String,
        version: String,
        kind: String,
        sha256: String,
        signature: String,
    },
    /// The main process is done with the batch: it is in the durable buffer, or
    /// (`stored` = false) was given up after many attempts.
    Ack {
        seq: u64,
        stored: bool,
    },
    /// Sent while the main process runs: what it knows about the server.
    Contact {
        contact: crate::rollback::Contact,
    },
    /// An order of the server for a host action, unchanged
    /// ([`crate::response`]).
    Order {
        document: String,
        signature: String,
    },
    /// The server has answered a request sent after the isolation by this
    /// order was reported.
    Answered {
        order: uuid::Uuid,
    },
    /// Stop all modules, deliver what they still emit and close the session.
    Stop,
}

/// Helper → main.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromHelper {
    Hello {
        version: u32,
        pid: u32,
        privilege: PrivilegeLevel,
        manifests: Vec<ModuleManifest>,
        /// Updates that were undone (see [`crate::rollback`]); not worth a download.
        #[serde(default)]
        refused_updates: Vec<String>,
    },
    Capabilities {
        modules: BTreeMap<String, Vec<Capability>>,
    },
    /// Kept by the helper, and sent again to the next session, until `Ack`.
    Events {
        seq: u64,
        events: Vec<Event>,
    },
    Health {
        modules: BTreeMap<String, ModuleHealth>,
    },
    /// Host actions: what is allowed and what is going on. Sent after `Hello`
    /// and after every change.
    Response {
        settings: ilios_core::response::ResponseSettings,
        state: ilios_core::response::ResponseState,
    },
    InstallResult {
        ok: bool,
        message: String,
    },
    Error {
        message: String,
    },
    /// The executable was replaced: the main process has to start again too.
    Restart,
}

/// Write one frame.
pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body = serde_json::to_vec(msg).context("cannot encode IPC frame")?;
    if body.len() > MAX_FRAME_BYTES {
        bail!("IPC frame of {} bytes exceeds the {} byte limit", body.len(), MAX_FRAME_BYTES);
    }
    w.write_all(&(body.len() as u32).to_be_bytes()).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

/// Cancel-safe frame source: frames are read by a dedicated task and handed
/// over a channel, so `recv()` can be used inside `tokio::select!` without
/// losing partially read bytes when another branch wins (a plain
/// [`read_frame`] future dropped mid-frame desynchronises the stream).
pub struct FrameReader<T> {
    rx: tokio::sync::mpsc::Receiver<Result<Option<T>>>,
    _task: crate::runtime::AbortOnDrop<()>,
}

impl<T: serde::de::DeserializeOwned + Send + 'static> FrameReader<T> {
    /// Start reading frames from `r`.
    pub fn spawn<R: AsyncRead + Unpin + Send + 'static>(mut r: R) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let task = tokio::spawn(async move {
            loop {
                let f = read_frame::<_, T>(&mut r).await;
                let end = !matches!(f, Ok(Some(_)));
                if tx.send(f).await.is_err() || end {
                    break;
                }
            }
        });
        FrameReader { rx, _task: crate::runtime::AbortOnDrop(task) }
    }

    /// Next frame; `Ok(None)` on end of stream. Cancel-safe.
    pub async fn recv(&mut self) -> Result<Option<T>> {
        self.rx.recv().await.unwrap_or(Ok(None))
    }
}

/// Read one frame. `Ok(None)` on a clean end of stream between frames.
/// Not cancel-safe: use [`FrameReader`] inside `select!`.
pub async fn read_frame<R, T>(r: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_BYTES {
        bail!("IPC frame of {len} bytes exceeds the {MAX_FRAME_BYTES} byte limit");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.context("truncated IPC frame")?;
    let msg = serde_json::from_slice(&body).context("invalid IPC frame")?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::EventCategory;

    #[tokio::test]
    async fn framing_roundtrip_and_large_frames() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let big = "x".repeat(10 * 1024 * 1024);
        let ev = Event::new("m.x", EventCategory::Log, "log").message(big.clone());
        let writer = tokio::spawn(async move {
            write_frame(&mut a, &ToHelper::Hello { version: IPC_VERSION }).await.unwrap();
            write_frame(&mut a, &FromHelper::Events { seq: 1, events: vec![ev] }).await.unwrap();
            write_frame(&mut a, &ToHelper::Stop).await.unwrap();
        });
        let m: ToHelper = read_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(m, ToHelper::Hello { version: IPC_VERSION });
        let m: FromHelper = read_frame(&mut b).await.unwrap().unwrap();
        match m {
            FromHelper::Events { events, .. } => assert_eq!(events[0].message.len(), big.len()),
            other => panic!("{other:?}"),
        }
        let m: ToHelper = read_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(m, ToHelper::Stop);
        writer.await.unwrap();
        // clean EOF
        assert!(read_frame::<_, ToHelper>(&mut b).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn oversized_and_garbage_frames_are_refused() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes()).await.unwrap();
        assert!(read_frame::<_, ToHelper>(&mut b).await.is_err());

        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&5u32.to_be_bytes()).await.unwrap();
        a.write_all(b"nope!").await.unwrap();
        assert!(read_frame::<_, ToHelper>(&mut b).await.is_err());

        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&50u32.to_be_bytes()).await.unwrap();
        a.write_all(b"{\"type\"").await.unwrap();
        drop(a);
        assert!(read_frame::<_, ToHelper>(&mut b).await.is_err(), "truncated frame is an error, not EOF");

        let too_big = FromHelper::Error { message: "y".repeat(MAX_FRAME_BYTES) };
        let (mut a, _b) = tokio::io::duplex(1024);
        assert!(write_frame(&mut a, &too_big).await.is_err());
    }

    /// Regression: frames trickling in slowly while another `select!` branch
    /// fires constantly must arrive intact (a dropped `read_frame` future
    /// used to lose the length prefix and desynchronise the stream).
    #[tokio::test]
    async fn frame_reader_is_cancel_safe_in_select() {
        let (mut a, b) = tokio::io::duplex(16);
        let writer = tokio::spawn(async move {
            for i in 0..50u32 {
                let body = serde_json::to_vec(&FromHelper::Error { message: format!("m{i}-{}", "z".repeat(40)) }).unwrap();
                let mut buf = (body.len() as u32).to_be_bytes().to_vec();
                buf.extend(body);
                for chunk in buf.chunks(3) {
                    a.write_all(chunk).await.unwrap();
                    tokio::task::yield_now().await;
                }
            }
        });
        let mut rd = FrameReader::<FromHelper>::spawn(b);
        let mut tick = tokio::time::interval(std::time::Duration::from_micros(10));
        let mut got = 0u32;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                f = rd.recv() => match f.unwrap() {
                    Some(FromHelper::Error { message }) => {
                        assert!(message.starts_with(&format!("m{got}-")));
                        got += 1;
                    }
                    Some(other) => panic!("{other:?}"),
                    None => break,
                }
            }
        }
        writer.await.unwrap();
        assert_eq!(got, 50);
    }
}
