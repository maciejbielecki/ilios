//! OS-specific IPC endpoints with peer verification.
//!
//! * Linux: Unix domain socket. The helper binds it, sets mode 0600 and (when
//!   running as root) hands ownership to the agent account. Every accepted
//!   connection's peer uid (`SO_PEERCRED`) must be root, the helper's own uid
//!   or the agent account's uid. The main process checks that the helper's
//!   uid is root or its own uid.
//! * Windows: named pipe created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, remote
//!   clients rejected, and a protected DACL granting access only to
//!   LocalSystem, the agent account (`NT SERVICE\<agent_user>` or the given
//!   account) and the helper's own account. The connecting client's token
//!   user SID is checked against the same set. The main process checks who
//!   owns the pipe: whoever created its first instance. An ordinary user who
//!   takes the name while the helper is down can only be the owner under
//!   their own SID.

use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Context as _, Result, bail};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A connected, verified IPC stream.
pub struct IpcStream {
    inner: Box<dyn Io>,
    /// Human-readable peer description (uid / SID, pid).
    pub peer: String,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl IpcStream {
    fn new<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io: T, peer: String) -> Self {
        IpcStream { inner: Box::new(io), peer }
    }
}

impl AsyncRead for IpcStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Whether a peer identity is in the allowed set.
pub fn peer_allowed<T: PartialEq>(peer: &T, allowed: &[T]) -> bool {
    allowed.iter().any(|a| a == peer)
}

// ---------------------------------------------------------------------------
// Unix
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use tokio::net::{UnixListener, UnixStream};

    fn own_uid() -> u32 {
        #[cfg(target_os = "linux")]
        {
            crate::platform::effective_uid().unwrap_or(u32::MAX)
        }
        #[cfg(not(target_os = "linux"))]
        {
            u32::MAX
        }
    }

    /// Listening side (helper).
    pub struct IpcListener {
        listener: UnixListener,
        path: PathBuf,
        allowed: Vec<u32>,
    }

    impl IpcListener {
        pub async fn bind(endpoint: &str, agent_user: &str) -> Result<IpcListener> {
            let path = PathBuf::from(endpoint);
            if let Some(dir) = path.parent()
                && !dir.exists()
            {
                std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
            }
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_socket() => {
                    std::fs::remove_file(&path).with_context(|| format!("cannot remove stale socket {}", path.display()))?
                }
                Ok(_) => bail!("{} exists and is not a socket; refusing to replace it", path.display()),
                Err(_) => {}
            }
            let listener = UnixListener::bind(&path).with_context(|| format!("cannot bind IPC socket {}", path.display()))?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            let me = own_uid();
            let mut allowed = vec![0, me];
            match crate::platform::lookup_user(agent_user) {
                Some((uid, gid)) => {
                    allowed.push(uid);
                    if me == 0 {
                        std::os::unix::fs::chown(&path, Some(uid), Some(gid))
                            .with_context(|| format!("cannot hand {} to {agent_user}", path.display()))?;
                    }
                }
                None => tracing::warn!(user = %agent_user, "agent account not found; only root and uid {me} may connect"),
            }
            allowed.dedup();
            tracing::info!(socket = %path.display(), allowed_uids = ?allowed, "helper IPC socket listening");
            Ok(IpcListener { listener, path, allowed })
        }

        /// Accept the next *authorised* connection (others are logged and dropped).
        pub async fn accept(&mut self) -> Result<IpcStream> {
            loop {
                let (stream, _) = self.listener.accept().await?;
                let cred = match stream.peer_cred() {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "cannot read IPC peer credentials, connection dropped");
                        continue;
                    }
                };
                if !peer_allowed(&cred.uid(), &self.allowed) {
                    tracing::warn!(uid = cred.uid(), pid = ?cred.pid(), "IPC connection from unauthorised uid refused");
                    continue;
                }
                let peer = format!("uid={} pid={}", cred.uid(), cred.pid().unwrap_or(-1));
                return Ok(IpcStream::new(stream, peer));
            }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for IpcListener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// Connecting side (main). Verifies the helper runs as root or as us.
    pub async fn connect(endpoint: &str) -> Result<IpcStream> {
        let s = UnixStream::connect(endpoint).await.with_context(|| format!("cannot connect to helper at {endpoint}"))?;
        let cred = s.peer_cred().context("cannot read helper credentials")?;
        let me = own_uid();
        if !peer_allowed(&cred.uid(), &[0, me]) {
            bail!("IPC endpoint {endpoint} is served by uid {} (expected root or {me}); refusing", cred.uid());
        }
        Ok(IpcStream::new(s, format!("uid={} pid={}", cred.uid(), cred.pid().unwrap_or(-1))))
    }
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::winsec::{self, ADMINISTRATORS_SID, SYSTEM_SID, SecurityAttributes};
    use std::os::windows::io::AsRawHandle;
    use std::time::Duration;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
    use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

    const ERROR_PIPE_BUSY: i32 = 231;

    /// Listening side (helper).
    pub struct IpcListener {
        name: String,
        next: Option<NamedPipeServer>,
        sa: SecurityAttributes,
        allowed: Vec<String>,
    }

    fn agent_account_sid(agent_user: &str) -> Option<String> {
        let candidates = if agent_user.contains('\\') {
            vec![agent_user.to_string()]
        } else {
            vec![format!("NT SERVICE\\{agent_user}"), agent_user.to_string()]
        };
        candidates.iter().find_map(|c| winsec::lookup_account_sid(c).ok())
    }

    fn create(name: &str, sa: &SecurityAttributes, first: bool) -> Result<NamedPipeServer> {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first).reject_remote_clients(true).max_instances(4);
        // SAFETY: `sa` outlives the call and points to a valid SECURITY_ATTRIBUTES.
        let s = unsafe { opts.create_with_security_attributes_raw(name, sa.as_ptr()) }
            .with_context(|| format!("cannot create named pipe {name}"))?;
        Ok(s)
    }

    impl IpcListener {
        pub async fn bind(endpoint: &str, agent_user: &str) -> Result<IpcListener> {
            let me = winsec::current_user_sid().context("cannot determine own SID")?;
            let mut allowed = vec![SYSTEM_SID.to_string(), me.clone()];
            match agent_account_sid(agent_user) {
                Some(sid) => allowed.push(sid),
                None => tracing::warn!(user = %agent_user, "agent account not found; only SYSTEM and {me} may connect"),
            }
            allowed.sort();
            allowed.dedup();
            let sddl = format!("D:P{}", allowed.iter().map(|s| format!("(A;;GA;;;{s})")).collect::<String>());
            let sa = SecurityAttributes::from_sddl(&sddl)?;
            let first = create(endpoint, &sa, true)?;
            tracing::info!(pipe = %endpoint, allowed_sids = ?allowed, "helper IPC pipe listening");
            Ok(IpcListener { name: endpoint.to_string(), next: Some(first), sa, allowed })
        }

        pub async fn accept(&mut self) -> Result<IpcStream> {
            loop {
                let server = match self.next.take() {
                    Some(s) => s,
                    None => create(&self.name, &self.sa, false)?,
                };
                server.connect().await?;
                // Keep an instance alive so nobody else can claim the name.
                self.next = Some(create(&self.name, &self.sa, false)?);
                let mut pid = 0u32;
                // SAFETY: valid pipe handle owned by `server`; `pid` is a valid out pointer.
                let ok = unsafe { GetNamedPipeClientProcessId(server.as_raw_handle() as _, &mut pid) };
                let sid = if ok != 0 { winsec::process_user_sid(pid) } else { None };
                match sid {
                    Some(sid) if peer_allowed(&sid, &self.allowed) => {
                        return Ok(IpcStream::new(server, format!("sid={sid} pid={pid}")));
                    }
                    other => {
                        tracing::warn!(pid, sid = ?other, "IPC connection from unauthorised client refused");
                        let _ = server.disconnect();
                    }
                }
            }
        }
    }

    /// Whether the owner of the pipe shows that the helper serves it: LocalSystem
    /// (its objects belong to Administrators by default), an elevated
    /// administrator, or our own account (both processes started by hand).
    pub(super) fn owner_trusted(owner: &str, me: Option<&str>) -> bool {
        owner == SYSTEM_SID || owner == ADMINISTRATORS_SID || me == Some(owner)
    }

    /// Connecting side (main). Refuses a pipe that somebody else created.
    ///
    /// The token of the serving process would be the obvious thing to ask, but
    /// the agent's service account may not open a LocalSystem process.
    pub async fn connect(endpoint: &str) -> Result<IpcStream> {
        let client = loop {
            match ClientOptions::new().open(endpoint) {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => return Err(e).with_context(|| format!("cannot connect to helper at {endpoint}")),
            }
        };
        let mut pid = 0u32;
        // SAFETY: valid pipe handle owned by `client`; `pid` is a valid out pointer.
        let ok = unsafe { GetNamedPipeServerProcessId(client.as_raw_handle() as _, &mut pid) };
        let me = winsec::current_user_sid();
        let owner = winsec::object_owner_sid(&client).with_context(|| format!("cannot verify who serves {endpoint}; refusing"))?;
        if !owner_trusted(&owner, me.as_deref()) {
            bail!("IPC endpoint {endpoint} belongs to {owner} (expected SYSTEM, Administrators or this account); refusing");
        }
        let peer = if ok != 0 { format!("owner={owner} pid={pid}") } else { format!("owner={owner}") };
        Ok(IpcStream::new(client, peer))
    }
}

pub use imp::{IpcListener, connect};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{FromHelper, ToHelper, read_frame, write_frame};

    fn endpoint(dir: &std::path::Path) -> String {
        if cfg!(windows) {
            format!(r"\\.\pipe\ilios-agent-test-{}", uuid::Uuid::new_v4())
        } else {
            dir.join("helper.sock").to_string_lossy().into_owned()
        }
    }

    #[test]
    fn allow_list() {
        assert!(peer_allowed(&0u32, &[0, 1000]));
        assert!(!peer_allowed(&1001u32, &[0, 1000]));
        assert!(!peer_allowed(&"S-1-5-21-x".to_string(), &["S-1-5-18".to_string()]));
    }

    #[tokio::test]
    async fn listener_and_client_talk_with_peer_check() {
        let dir = tempfile::tempdir().unwrap();
        let ep = endpoint(dir.path());
        let mut l = IpcListener::bind(&ep, "no-such-user-ilios").await.unwrap();
        let server = tokio::spawn(async move {
            let mut s = l.accept().await.unwrap();
            assert!(!s.peer.is_empty());
            let m: ToHelper = read_frame(&mut s).await.unwrap().unwrap();
            assert_eq!(m, ToHelper::Probe);
            let big = "z".repeat(3 * 1024 * 1024);
            write_frame(&mut s, &FromHelper::Error { message: big }).await.unwrap();
            l
        });
        let mut c = connect(&ep).await.unwrap();
        assert!(c.peer.contains("pid="), "{}", c.peer);
        write_frame(&mut c, &ToHelper::Probe).await.unwrap();
        match read_frame::<_, FromHelper>(&mut c).await.unwrap().unwrap() {
            FromHelper::Error { message } => assert_eq!(message.len(), 3 * 1024 * 1024),
            other => panic!("{other:?}"),
        }
        let _l = server.await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&ep).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_a_pipe_of_the_helper_is_trusted() {
        use super::imp::owner_trusted;
        let (service, user) = ("S-1-5-80-1-2-3-4-5", "S-1-5-21-1-2-3-1001");
        for owner in ["S-1-5-18", "S-1-5-32-544"] {
            assert!(owner_trusted(owner, Some(service)), "{owner}");
        }
        assert!(owner_trusted(user, Some(user)), "both processes started by the same user");
        assert!(!owner_trusted(user, Some(service)), "a user took the pipe name");
        assert!(!owner_trusted("S-1-5-19", Some(service)), "so did another service account");
        assert!(!owner_trusted(user, None));
    }

    /// What a LocalSystem service creates is recognized by an account that may
    /// not open the service's process (this test does not run elevated).
    #[cfg(windows)]
    #[tokio::test]
    async fn owner_of_a_system_pipe_is_readable() {
        let pipe = tokio::net::windows::named_pipe::ClientOptions::new().open(r"\\.\pipe\lsass").unwrap();
        let owner = crate::winsec::object_owner_sid(&pipe).unwrap();
        assert!(super::imp::owner_trusted(&owner, None), "{owner}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn second_listener_on_same_pipe_is_refused() {
        let ep = endpoint(std::path::Path::new("."));
        let _l = IpcListener::bind(&ep, "x").await.unwrap();
        assert!(IpcListener::bind(&ep, "x").await.is_err(), "FILE_FLAG_FIRST_PIPE_INSTANCE prevents squatting");
    }
}
