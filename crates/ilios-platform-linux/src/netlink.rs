//! Netlink process connector (`NETLINK_CONNECTOR`, `CN_IDX_PROC`): kernel
//! notifications for fork / exec / uid change / exit. Requires root or
//! CAP_NET_ADMIN in the initial network namespace.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const NLMSG_HDR: usize = 16;
const CN_MSG_HDR: usize = 20;

const PROC_EVENT_FORK: u32 = 0x0000_0001;
const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const PROC_EVENT_UID: u32 = 0x0000_0004;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;

/// A decoded process connector event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcEvent {
    Fork { parent_pid: u32, parent_tgid: u32, child_pid: u32, child_tgid: u32 },
    Exec { pid: u32, tgid: u32 },
    Uid { pid: u32, tgid: u32, ruid: u32, euid: u32 },
    Exit { pid: u32, tgid: u32, exit_code: u32 },
}

/// An open, subscribed process connector socket.
#[derive(Debug)]
pub struct ProcConnector {
    fd: OwnedFd,
}

fn last_err() -> io::Error {
    io::Error::last_os_error()
}

impl ProcConnector {
    /// Open the socket, join the `CN_IDX_PROC` group and send `PROC_CN_MCAST_LISTEN`.
    pub fn open() -> io::Result<Self> {
        // SAFETY: plain socket(2) call; result checked and wrapped immediately.
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_CONNECTOR) };
        if raw < 0 {
            return Err(last_err());
        }
        // SAFETY: `raw` is a valid descriptor we own.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: zeroed sockaddr_nl is a valid value.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = 0;
        addr.nl_groups = CN_IDX_PROC;
        // SAFETY: valid fd and a correctly sized sockaddr_nl.
        let r = unsafe {
            libc::bind(fd.as_raw_fd(), &addr as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32)
        };
        if r < 0 {
            return Err(last_err());
        }
        let size: libc::c_int = 8 * 1024 * 1024;
        // SAFETY: valid fd, option value is a c_int. SO_RCVBUFFORCE needs CAP_NET_ADMIN; fall back to SO_RCVBUF.
        unsafe {
            if libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &size as *const _ as *const libc::c_void, 4) < 0 {
                libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, &size as *const _ as *const libc::c_void, 4);
            }
        }
        let tv = libc::timeval { tv_sec: 0, tv_usec: 500_000 };
        // SAFETY: valid fd and timeval.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as u32,
            )
        };
        let msg = subscribe_message(PROC_CN_MCAST_LISTEN);
        // SAFETY: zeroed sockaddr_nl addresses the kernel.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: valid fd, buffer and address.
        let n = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
                &kernel as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if n < 0 {
            return Err(last_err());
        }
        Ok(ProcConnector { fd })
    }

    /// Receive one datagram. Returns an empty vector on timeout. An
    /// `ENOBUFS` error means events were lost (socket buffer overflow).
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Vec<ProcEvent>> {
        // SAFETY: buffer valid for buf.len() bytes.
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let e = last_err();
            return match e.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(Vec::new()),
                _ => Err(e),
            };
        }
        Ok(parse_messages(&buf[..n as usize]))
    }
}

/// Build the `PROC_CN_MCAST_LISTEN` / `IGNORE` control message.
pub fn subscribe_message(op: u32) -> Vec<u8> {
    let total = NLMSG_HDR + CN_MSG_HDR + 4;
    let mut m = vec![0u8; total];
    m[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
    m[4..6].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
    // flags 0, seq 0, pid 0
    let c = NLMSG_HDR;
    m[c..c + 4].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
    m[c + 4..c + 8].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
    m[c + 16..c + 18].copy_from_slice(&4u16.to_ne_bytes());
    m[c + 20..c + 24].copy_from_slice(&op.to_ne_bytes());
    m
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4).and_then(|s| s.try_into().ok()).map(u32::from_ne_bytes)
}

/// Decode all process events in a netlink datagram.
pub fn parse_messages(buf: &[u8]) -> Vec<ProcEvent> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + NLMSG_HDR <= buf.len() {
        let Some(len) = u32_at(buf, off).map(|l| l as usize) else { break };
        if len < NLMSG_HDR || off + len > buf.len() {
            break;
        }
        let msg = &buf[off + NLMSG_HDR..off + len];
        if let (Some(idx), Some(val)) = (u32_at(msg, 0), u32_at(msg, 4))
            && idx == CN_IDX_PROC
            && val == CN_VAL_PROC
            && let Some(ev) = parse_proc_event(msg.get(CN_MSG_HDR..).unwrap_or(&[]))
        {
            out.push(ev);
        }
        off += (len + 3) & !3;
    }
    out
}

/// Decode one `struct proc_event` (what, cpu, timestamp_ns, event_data).
pub fn parse_proc_event(p: &[u8]) -> Option<ProcEvent> {
    let what = u32_at(p, 0)?;
    let d = 16;
    let f = |i: usize| u32_at(p, d + i * 4);
    match what {
        PROC_EVENT_FORK => Some(ProcEvent::Fork { parent_pid: f(0)?, parent_tgid: f(1)?, child_pid: f(2)?, child_tgid: f(3)? }),
        PROC_EVENT_EXEC => Some(ProcEvent::Exec { pid: f(0)?, tgid: f(1)? }),
        PROC_EVENT_UID => Some(ProcEvent::Uid { pid: f(0)?, tgid: f(1)?, ruid: f(2)?, euid: f(3)? }),
        PROC_EVENT_EXIT => Some(ProcEvent::Exit { pid: f(0)?, tgid: f(1)?, exit_code: f(2)? }),
        _ => None,
    }
}

/// Inode of the initial PID namespace (`PROC_PID_INIT_INO` in the kernel).
const PID_NS_INIT_INO: &str = "pid:[4026531836]";

/// Classify a `/proc/self/ns/pid` link target: `Some(true)` = initial PID namespace.
fn pid_ns_is_initial(link: &str) -> Option<bool> {
    let link = link.trim();
    (link.starts_with("pid:[") && link.ends_with(']')).then(|| link == PID_NS_INIT_INO)
}

/// Whether this process runs in the kernel's initial PID namespace. `None` if
/// it cannot be determined (no `/proc/self/ns/pid`).
pub fn in_initial_pid_namespace() -> Option<bool> {
    let link = std::fs::read_link("/proc/self/ns/pid").ok()?;
    pid_ns_is_initial(&link.to_string_lossy())
}

/// Whether the network namespace of this process is the one of PID 1, i.e.
/// whether `/proc/net` and the `net.*` sysctls describe this host. `Err` says
/// what is wrong; when it cannot be determined (not root), `Ok`.
pub fn network_namespace() -> Result<(), String> {
    let link = |p: &str| std::fs::read_link(p).ok().map(|l| l.to_string_lossy().into_owned());
    same_network_namespace(link("/proc/self/ns/net"), link("/proc/1/ns/net"))
}

fn same_network_namespace(own: Option<String>, init: Option<String>) -> Result<(), String> {
    match (own, init) {
        (Some(own), Some(init)) if own != init => Err(format!(
            "this process runs in a network namespace of its own ({own}, the host uses {init}) and cannot see the network of the host; \
             renew the service units with `sudo ilios-agent service install` (up to 0.1.3 they said PrivateNetwork=yes)"
        )),
        _ => Ok(()),
    }
}

/// Probe: can the connector be opened and subscribed here, and are its events usable?
///
/// The connector reports PIDs of the *initial* PID namespace and events of every
/// namespace on the kernel. Inside any other PID namespace (containers, LXC,
/// systemd-nspawn, WSL2 distributions) those PIDs cannot be looked up in this
/// `/proc`, so events would carry no or wrong process details. It is therefore
/// reported as unavailable there and callers fall back to another mechanism.
pub fn connector_available() -> Result<(), String> {
    if in_initial_pid_namespace() == Some(false) {
        return Err("netlink process connector is unusable outside the initial PID namespace \
                    (container, LXC, systemd-nspawn or WSL2): the kernel reports host PIDs that do not match this /proc"
            .to_string());
    }
    // Process events are multicast in the initial network namespace only.
    network_namespace().map_err(|e| format!("netlink process connector is unusable: {e}"))?;
    ProcConnector::open().map(|_| ()).map_err(|e| match e.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => "netlink process connector needs root or CAP_NET_ADMIN".to_string(),
        Some(libc::EPROTONOSUPPORT) => "kernel without CONFIG_CONNECTOR/CONFIG_PROC_EVENTS".to_string(),
        _ => format!("netlink process connector unavailable: {e}"),
    })
}

/// Raw fd access for poll(2) users.
impl AsRawFd for ProcConnector {
    fn as_raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_namespace_classification() {
        assert_eq!(pid_ns_is_initial("pid:[4026531836]"), Some(true));
        assert_eq!(pid_ns_is_initial("pid:[4026532213]\n"), Some(false), "WSL2 / container namespace");
        assert_eq!(pid_ns_is_initial(""), None);
        assert_eq!(pid_ns_is_initial("net:[4026531840]"), None);
    }

    #[test]
    fn network_namespace_comparison() {
        let ns = |n: u64| Some(format!("net:[{n}]"));
        assert!(same_network_namespace(ns(4026531840), ns(4026531840)).is_ok());
        let e = same_network_namespace(ns(4026532999), ns(4026531840)).unwrap_err();
        assert!(e.contains("4026532999") && e.contains("ilios-agent service install"), "{e}");
        assert!(same_network_namespace(ns(1), None).is_ok(), "unknown without root");
    }

    fn datagram(what: u32, data: &[u32]) -> Vec<u8> {
        let payload_len = 16 + data.len() * 4;
        let total = NLMSG_HDR + CN_MSG_HDR + payload_len;
        let mut m = vec![0u8; total];
        m[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
        m[16..20].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
        m[20..24].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
        let p = NLMSG_HDR + CN_MSG_HDR;
        m[p..p + 4].copy_from_slice(&what.to_ne_bytes());
        for (i, v) in data.iter().enumerate() {
            m[p + 16 + i * 4..p + 20 + i * 4].copy_from_slice(&v.to_ne_bytes());
        }
        m
    }

    #[test]
    fn decode_events() {
        assert_eq!(parse_messages(&datagram(PROC_EVENT_EXEC, &[10, 10])), vec![ProcEvent::Exec { pid: 10, tgid: 10 }]);
        assert_eq!(
            parse_messages(&datagram(PROC_EVENT_FORK, &[1, 1, 20, 20])),
            vec![ProcEvent::Fork { parent_pid: 1, parent_tgid: 1, child_pid: 20, child_tgid: 20 }]
        );
        assert_eq!(
            parse_messages(&datagram(PROC_EVENT_UID, &[5, 5, 1000, 0])),
            vec![ProcEvent::Uid { pid: 5, tgid: 5, ruid: 1000, euid: 0 }]
        );
        assert_eq!(
            parse_messages(&datagram(PROC_EVENT_EXIT, &[7, 7, 256, 17, 1, 1])),
            vec![ProcEvent::Exit { pid: 7, tgid: 7, exit_code: 256 }]
        );
        // Two messages in one datagram, plus an unknown event type.
        let mut two = datagram(PROC_EVENT_EXEC, &[1, 1]);
        two.extend(datagram(0x40, &[0, 0]));
        two.extend(datagram(PROC_EVENT_EXEC, &[2, 2]));
        assert_eq!(parse_messages(&two).len(), 2);
        assert!(parse_messages(&[1, 2, 3]).is_empty());
    }

    #[test]
    fn subscribe_layout() {
        let m = subscribe_message(PROC_CN_MCAST_LISTEN);
        assert_eq!(m.len(), 40);
        assert_eq!(u32_at(&m, 0), Some(40));
        assert_eq!(u32_at(&m, 16), Some(CN_IDX_PROC));
        assert_eq!(u32_at(&m, 36), Some(PROC_CN_MCAST_LISTEN));
    }
}
