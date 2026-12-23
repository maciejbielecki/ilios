//! `isolate_host`: cut the computer off, except for what is listed in
//! [`Allowed`] and the services a connection to the server needs.
//!
//! Nothing that exists in the firewall is changed. Linux: an own nftables
//! table, whose rules apply only while the kernel keeps an element with a
//! timeout. Windows: filters of a dynamic session of the Windows Filtering
//! Platform, which exist as long as this process.

use super::*;

/// The ILIOS server; everything else that stays open is always the same:
/// loopback, DNS, DHCP and the neighbour discovery of IPv6.
#[derive(Debug, Clone, PartialEq)]
pub struct Allowed {
    pub servers: Vec<IpAddr>,
    pub port: u16,
}

pub trait Firewall: Send + Sync {
    /// Whether isolating would work, without doing it. What is used for it.
    fn check(&self) -> Result<String>;
    /// Isolate, replacing an isolation in force; all or nothing. Where the
    /// operating system can do it, it ends the isolation itself after `time`.
    fn isolate(&self, allowed: &Allowed, time: Duration) -> Result<()>;
    /// Let the isolation in force end in `time` from now.
    fn extend(&self, time: Duration) -> Result<()>;
    /// End it; also when there is none.
    fn lift(&self) -> Result<()>;
    /// An error when it cannot be found out.
    fn in_force(&self) -> Result<bool>;
    /// Changes with every start of the computer, which removes all rules;
    /// `None` when it is not known.
    fn boot_id(&self) -> Option<String> {
        None
    }
}

pub fn system() -> Arc<dyn Firewall> {
    Arc::new(imp::system())
}

/// The nftables rules. The drop rules are reached only while the set `active`
/// has elements, which the kernel removes after `time`.
#[cfg(any(target_os = "linux", test))]
fn nft_rules(allowed: &Allowed, time: Duration) -> String {
    let secs = time.as_secs().max(1);
    let (mut to, mut from) = (String::new(), String::new());
    for s in &allowed.servers {
        let ip = if s.is_ipv4() { "ip" } else { "ip6" };
        to += &format!("    {ip} daddr {s} tcp dport {} accept\n", allowed.port);
        from += &format!("    {ip} saddr {s} tcp sport {} ct state established accept\n", allowed.port);
    }
    // Added first, so that the removal of an older one never fails.
    format!(
        r#"add table inet ilios_isolation
delete table inet ilios_isolation
table inet ilios_isolation {{
  set active {{
    type nf_proto; flags timeout;
    elements = {{ ipv4 timeout {secs}s, ipv6 timeout {secs}s }}
  }}
  chain input {{
    type filter hook input priority -10; policy accept;
    meta nfproto @active jump input_isolated
  }}
  chain output {{
    type filter hook output priority -10; policy accept;
    meta nfproto @active jump output_isolated
  }}
  chain forward {{
    type filter hook forward priority -10; policy accept;
    meta nfproto @active counter drop
  }}
  chain input_isolated {{
    iif "lo" accept
{from}    meta l4proto {{ tcp, udp }} th sport 53 ct state established accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} accept
    meta l4proto {{ icmp, icmpv6 }} ct state related accept
    counter drop
  }}
  chain output_isolated {{
    oif "lo" accept
{to}    meta l4proto {{ tcp, udp }} th dport 53 accept
    udp sport 68 udp dport 67 accept
    udp sport 546 udp dport 547 accept
    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept
    counter drop
  }}
}}
"#
    )
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io::Write as _;
    use std::process::{Command, Output, Stdio};

    use super::*;

    /// How it is found out whether this process sees the network of the host.
    pub struct System(fn() -> Result<(), String>);

    pub fn system() -> System {
        System(crate::platform::network_namespace)
    }

    #[cfg(test)]
    pub fn anywhere() -> System {
        System(|| Ok(()))
    }

    /// Run `nft` with `script` as its input. By full path: the search path is not ours.
    fn nft(args: &[&str], script: &str) -> Result<Output> {
        let nft = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .context("nft is missing; install the package nftables")?;
        let mut child = Command::new(nft)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("cannot start nft")?;
        if let Some(mut i) = child.stdin.take() {
            i.write_all(script.as_bytes()).context("nft does not read its input")?;
        }
        child.wait_with_output().context("nft failed")
    }

    fn run(args: &[&str], script: &str) -> Result<()> {
        let o = nft(args, script)?;
        if !o.status.success() {
            let e = String::from_utf8_lossy(&o.stderr);
            bail!("nft: {}", e.lines().next().unwrap_or("failed without a message"));
        }
        Ok(())
    }

    impl System {
        /// The unit of the helper up to 0.1.3 gave it an empty network of its
        /// own, and an update of the executable alone leaves the unit. Rules set
        /// up there change nothing, while the main process reaches the server
        /// and confirms.
        fn of_the_host(&self) -> Result<()> {
            (self.0)().map_err(|e| anyhow!(e))
        }
    }

    impl Firewall for System {
        fn check(&self) -> Result<String> {
            self.of_the_host()?;
            let example = Allowed { servers: vec![[192, 0, 2, 1].into(), std::net::Ipv6Addr::LOCALHOST.into()], port: 1 };
            run(&["-c", "-f", "-"], &nft_rules(&example, Duration::from_secs(60)))?;
            Ok("nftables can be used".into())
        }

        fn isolate(&self, allowed: &Allowed, time: Duration) -> Result<()> {
            self.of_the_host()?;
            run(&["-f", "-"], &nft_rules(allowed, time))
        }

        fn extend(&self, time: Duration) -> Result<()> {
            let secs = time.as_secs().max(1);
            run(
                &["-f", "-"],
                &format!(
                    "add element inet ilios_isolation active {{ ipv4, ipv6 }}\n\
                     delete element inet ilios_isolation active {{ ipv4, ipv6 }}\n\
                     add element inet ilios_isolation active {{ ipv4 timeout {secs}s, ipv6 timeout {secs}s }}\n"
                ),
            )
        }

        fn lift(&self) -> Result<()> {
            run(&["-f", "-"], "add table inet ilios_isolation\ndelete table inet ilios_isolation\n")
        }

        fn in_force(&self) -> Result<bool> {
            let o = nft(&["-j", "list", "set", "inet", "ilios_isolation", "active"], "")?;
            if !o.status.success() {
                let e = String::from_utf8_lossy(&o.stderr);
                if e.contains("No such file or directory") {
                    return Ok(false);
                }
                bail!("nft: {}", e.lines().next().unwrap_or("failed without a message"));
            }
            Ok(String::from_utf8_lossy(&o.stdout).contains("\"elem\""))
        }

        fn boot_id(&self) -> Option<String> {
            Some(std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?.trim().to_string())
        }
    }
}

/// One filter of the Windows Filtering Platform. Of the filters that match, a
/// permitting one comes before the blocking one.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Default, PartialEq)]
struct Rule {
    v6: bool,
    inbound: bool,
    permit: bool,
    loopback: bool,
    protocol: Option<u8>,
    remote: Option<IpAddr>,
    remote_port: Option<u16>,
    /// For ICMP its type, as the platform defines it.
    local_port: Option<u16>,
}

#[cfg(any(windows, test))]
fn wfp_rules(allowed: &Allowed) -> Vec<Rule> {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const ICMPV6: u8 = 58;
    let mut rules = Vec::new();
    for v6 in [false, true] {
        // Answers to a connection made from here belong to it and need no filter.
        for s in allowed.servers.iter().filter(|s| s.is_ipv6() == v6) {
            rules.push(Rule {
                v6,
                permit: true,
                protocol: Some(TCP),
                remote: Some(*s),
                remote_port: Some(allowed.port),
                ..Rule::default()
            });
        }
        for protocol in [TCP, UDP] {
            rules.push(Rule { v6, permit: true, protocol: Some(protocol), remote_port: Some(53), ..Rule::default() });
        }
        let (client, server) = if v6 { (546, 547) } else { (68, 67) };
        for inbound in [false, true] {
            let r = Rule { v6, inbound, permit: true, ..Rule::default() };
            rules.push(Rule { loopback: true, ..r.clone() });
            rules.push(Rule { protocol: Some(UDP), local_port: Some(client), remote_port: Some(server), ..r.clone() });
            if v6 {
                // Router and neighbour solicitation and advertisement.
                let types = if inbound { [134, 135, 136] } else { [133, 135, 136] };
                rules.extend(types.map(|t| Rule { protocol: Some(ICMPV6), local_port: Some(t), ..r.clone() }));
            }
            rules.push(Rule { v6, inbound, ..Rule::default() });
        }
    }
    rules
}

#[cfg(windows)]
mod imp {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
    use windows_sys::core::GUID;

    use super::*;

    /// `FWPM_CONDITION_ICMP_TYPE` is the same field as the local port.
    const LOCAL_PORT_OR_ICMP_TYPE: GUID = FWPM_CONDITION_IP_LOCAL_PORT;

    pub struct System(Mutex<Option<Session>>);

    pub fn system() -> System {
        System(Mutex::new(None))
    }

    /// A dynamic session: Windows removes its filters when it is closed or
    /// this process ends.
    struct Session {
        engine: HANDLE,
        sublayer: GUID,
    }

    // SAFETY: the handle may be used from any thread; the mutex allows one at a time.
    unsafe impl Send for Session {}

    impl Drop for Session {
        fn drop(&mut self) {
            // SAFETY: opened in `Session::open`, closed once.
            unsafe { FwpmEngineClose0(self.engine) };
        }
    }

    fn ok(code: u32, what: &str) -> Result<()> {
        if code != 0 {
            bail!("the Windows Filtering Platform cannot {what} (error 0x{code:08x})");
        }
        Ok(())
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    impl Session {
        fn open() -> Result<Session> {
            let session = FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC, txnWaitTimeoutInMSec: 10_000, ..Default::default() };
            let mut engine: HANDLE = null_mut();
            // SAFETY: valid pointers for the time of the call; null means this computer and this account.
            let code = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) };
            ok(code, "be opened")?;
            Ok(Session { engine, sublayer: GUID::from_u128(Uuid::new_v4().as_u128()) })
        }

        /// Add everything in one transaction; without `keep` it is taken back.
        fn add(&self, allowed: &Allowed, keep: bool) -> Result<()> {
            // SAFETY: open engine.
            ok(unsafe { FwpmTransactionBegin0(self.engine, 0) }, "begin a transaction")?;
            let done = self.add_all(allowed);
            if done.is_ok() && keep {
                // SAFETY: open engine with a transaction.
                return ok(unsafe { FwpmTransactionCommit0(self.engine) }, "commit the filters");
            }
            // SAFETY: open engine with a transaction.
            let undone = ok(unsafe { FwpmTransactionAbort0(self.engine) }, "take the filters back");
            done.and(undone)
        }

        fn add_all(&self, allowed: &Allowed) -> Result<()> {
            let mut name = wide("ILIOS: this computer is isolated");
            let display = FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() };
            let sublayer = FWPM_SUBLAYER0 { subLayerKey: self.sublayer, displayData: display, weight: u16::MAX, ..Default::default() };
            // SAFETY: valid pointers for the time of the call; a null descriptor is the default one.
            ok(unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, null_mut()) }, "add a sublayer")?;
            for r in wfp_rules(allowed) {
                self.add_rule(&r, display)?;
            }
            Ok(())
        }

        fn add_rule(&self, r: &Rule, display: FWPM_DISPLAY_DATA0) -> Result<()> {
            let mut v6_addr = FWP_BYTE_ARRAY16::default();
            let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
            let mut add = |field: GUID, how: FWP_MATCH_TYPE, ty: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0| {
                let value = FWP_CONDITION_VALUE0 { r#type: ty, Anonymous: value };
                conditions.push(FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: how, conditionValue: value });
            };
            if r.loopback {
                let v = FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK };
                add(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, v);
            }
            if let Some(p) = r.protocol {
                add(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: p });
            }
            match r.remote {
                Some(IpAddr::V4(a)) => {
                    // In the byte order of the computer.
                    let v = FWP_CONDITION_VALUE0_0 { uint32: u32::from(a) };
                    add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_UINT32, v);
                }
                Some(IpAddr::V6(a)) => {
                    v6_addr.byteArray16 = a.octets();
                    let v = FWP_CONDITION_VALUE0_0 { byteArray16: &mut v6_addr };
                    add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_BYTE_ARRAY16_TYPE, v);
                }
                None => {}
            }
            if let Some(p) = r.remote_port {
                add(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: p });
            }
            if let Some(p) = r.local_port {
                add(LOCAL_PORT_OR_ICMP_TYPE, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: p });
            }
            let layer = match (r.inbound, r.v6) {
                (false, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                (false, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                (true, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                (true, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            };
            let filter = FWPM_FILTER0 {
                displayData: display,
                // A block that no other sublayer can turn into a permit. Permits stay ordinary:
                // what the firewall of the computer blocks remains blocked.
                flags: if r.permit { 0 } else { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT },
                layerKey: layer,
                subLayerKey: self.sublayer,
                weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: if r.permit { 15 } else { 0 } } },
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 { r#type: if r.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK }, ..Default::default() },
                ..Default::default()
            };
            // SAFETY: all pointers in `filter` are valid for the time of the call.
            ok(unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), null_mut()) }, "add a filter")
        }

        /// Any error means no: when the service of the platform (Base Filtering
        /// Engine) restarts, the session and its filters are gone, and only a
        /// new session can bring them back.
        fn exists(&self) -> bool {
            let mut found: *mut FWPM_SUBLAYER0 = null_mut();
            // SAFETY: open engine, valid pointers.
            let code = unsafe { FwpmSubLayerGetByKey0(self.engine, &self.sublayer, &mut found) };
            if let Err(e) = ok(code, "find the filters of the isolation") {
                tracing::warn!("{e:#}");
                return false;
            }
            let mut p: *mut core::ffi::c_void = found.cast();
            // SAFETY: allocated by the call above, freed once.
            unsafe { FwpmFreeMemory0(&mut p) };
            true
        }
    }

    impl System {
        fn lock(&self) -> MutexGuard<'_, Option<Session>> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    impl Firewall for System {
        fn check(&self) -> Result<String> {
            let example = Allowed { servers: vec![[192, 0, 2, 1].into(), std::net::Ipv6Addr::LOCALHOST.into()], port: 1 };
            Session::open()?.add(&example, false)?;
            Ok("the Windows Filtering Platform can be used".into())
        }

        fn isolate(&self, allowed: &Allowed, _time: Duration) -> Result<()> {
            let s = Session::open()?;
            s.add(allowed, true)?;
            // The filters of an earlier session go only now.
            *self.lock() = Some(s);
            Ok(())
        }

        fn extend(&self, _time: Duration) -> Result<()> {
            if !self.in_force()? {
                bail!("the filters are gone");
            }
            Ok(())
        }

        fn lift(&self) -> Result<()> {
            *self.lock() = None;
            Ok(())
        }

        fn in_force(&self) -> Result<bool> {
            Ok(self.lock().as_ref().is_some_and(Session::exists))
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use super::*;

    pub struct System;

    pub fn system() -> System {
        System
    }

    impl Firewall for System {
        fn check(&self) -> Result<String> {
            bail!("not supported on this operating system")
        }
        fn isolate(&self, _: &Allowed, _: Duration) -> Result<()> {
            bail!("not supported on this operating system")
        }
        fn extend(&self, _: Duration) -> Result<()> {
            bail!("not supported on this operating system")
        }
        fn lift(&self) -> Result<()> {
            Ok(())
        }
        fn in_force(&self) -> Result<bool> {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> Allowed {
        Allowed { servers: vec!["10.9.9.9".parse().unwrap(), "2001:db8::9".parse().unwrap()], port: 8444 }
    }

    /// Only the text and the list; no test may isolate the computer it runs on.
    #[test]
    fn everything_else_is_blocked() {
        let n = nft_rules(&allowed(), Duration::from_secs(180));
        assert!(n.contains("ip daddr 10.9.9.9 tcp dport 8444 accept") && n.contains("ip6 daddr 2001:db8::9 tcp dport 8444 accept"));
        assert!(n.contains("ipv4 timeout 180s, ipv6 timeout 180s"));
        assert_eq!(n.matches("counter drop").count(), 3);

        let r = wfp_rules(&allowed());
        for (v6, inbound) in [(false, false), (false, true), (true, false), (true, true)] {
            let of: Vec<&Rule> = r.iter().filter(|r| r.v6 == v6 && r.inbound == inbound).collect();
            let blocks: Vec<_> = of.iter().filter(|r| !r.permit).collect();
            assert_eq!(blocks, [&&Rule { v6, inbound, ..Rule::default() }], "one filter without a condition blocks the rest");
            // A permit without a condition would open everything.
            assert!(
                of.iter().filter(|r| r.permit).all(|r| r.loopback || (r.protocol.is_some() && (r.remote_port.or(r.local_port)).is_some()))
            );
            assert!(of.iter().any(|r| r.permit && r.loopback));
            assert_eq!(of.iter().filter(|r| r.remote.is_some()).count(), usize::from(!inbound), "the server is only connected to");
        }
        assert!(r.iter().all(|r| r.remote.is_none_or(|a| a.is_ipv6() == r.v6 && r.remote_port == Some(8444))));
    }

    /// Changes the firewall for real: only in a network namespace of its own,
    /// which `ILIOS_TEST_NETNS=1` alone does not prove. The other computer is
    /// a thread in a second one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_throw_away_network_namespace_is_isolated() {
        use std::io::{ErrorKind, Read as _, Write as _};
        use std::net::{TcpListener, TcpStream, UdpSocket};
        use std::process::Command;
        use std::sync::mpsc;

        let ns = |p: &str| std::fs::read_link(p).ok();
        let own = ns("/proc/self/ns/net");
        if std::env::var("ILIOS_TEST_NETNS").is_err() || own.is_none() || ns("/proc/1/ns/net").is_none() || own == ns("/proc/1/ns/net") {
            eprintln!("SKIPPED: not in a network namespace of its own (unshare -n)");
            return;
        }
        fn ip(a: &str) {
            assert!(Command::new("ip").args(a.split(' ')).status().unwrap().success(), "ip {a}");
        }
        const WAIT: Duration = Duration::from_millis(500);
        let connect = |to: &str| TcpStream::connect_timeout(&to.parse().unwrap(), WAIT).map(drop);
        ip("link set lo up");
        ip("link add v0 type veth peer name v1");
        ip("addr add 10.9.9.1/24 dev v0");
        ip("link set v0 up");
        let (tell, thread) = mpsc::channel();
        let (go, wait) = mpsc::channel::<()>();
        // answers whether it reaches this computer
        let (ask, asked) = mpsc::channel::<mpsc::Sender<(bool, bool)>>();
        std::thread::spawn(move || {
            // SAFETY: a flag as the only argument; concerns this thread only.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            // SAFETY: no arguments, cannot fail.
            tell.send(unsafe { libc::gettid() }).unwrap();
            wait.recv().unwrap();
            ip("addr add 10.9.9.9/24 dev v1");
            ip("link set v1 up");
            let listeners = ["10.9.9.9:8444", "10.9.9.9:22"].map(|a| TcpListener::bind(a).unwrap());
            let dns = UdpSocket::bind("10.9.9.9:53").unwrap();
            tell.send(0).unwrap();
            std::thread::spawn(move || {
                let mut b = [0; 16];
                while let Ok((n, from)) = dns.recv_from(&mut b) {
                    let _ = dns.send_to(&b[..n], from);
                }
            });
            // like a proxy with an open connection to a server on this computer
            std::thread::spawn(|| {
                let mut proxy = loop {
                    match TcpStream::connect("10.9.9.1:22") {
                        Ok(s) => break s,
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                };
                while proxy.write_all(b"x").is_ok() {
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
            for answer in asked {
                let udp = UdpSocket::bind("0.0.0.0:0").unwrap().send_to(b"x", "10.9.9.1:99").is_ok();
                let tcp = TcpStream::connect_timeout(&"10.9.9.1:22".parse().unwrap(), WAIT).is_ok();
                answer.send((udp, tcp)).unwrap();
            }
            drop(listeners);
        });
        ip(&format!("link set v1 netns {}", thread.recv().unwrap()));
        go.send(()).unwrap();
        thread.recv().unwrap();

        let ssh = TcpListener::bind("10.9.9.1:22").unwrap();
        let (mut proxied, _) = ssh.accept().unwrap();
        proxied.set_read_timeout(Some(WAIT)).unwrap();
        let udp = UdpSocket::bind("10.9.9.1:99").unwrap();
        udp.set_read_timeout(Some(WAIT)).unwrap();
        let reached = || {
            let (tx, rx) = mpsc::channel();
            ask.send(tx).unwrap();
            let (_, tcp) = rx.recv().unwrap();
            (udp.recv_from(&mut [0; 16]).is_ok(), tcp)
        };
        let resolves = || {
            let s = UdpSocket::bind("0.0.0.0:0").unwrap();
            s.set_read_timeout(Some(WAIT)).unwrap();
            s.send_to(b"x", "10.9.9.9:53").is_ok() && s.recv_from(&mut [0; 16]).is_ok()
        };
        // An own packet that is dropped is an error of the sender.
        let send = |to: &str| UdpSocket::bind("0.0.0.0:0").unwrap().send_to(b"x", to).is_ok();
        let open = |when: &str| {
            assert!(connect("10.9.9.9:22").is_ok() && connect("10.9.9.9:8444").is_ok() && send("10.9.9.9:99"), "out, {when}");
            assert_eq!(reached(), (true, true), "in, {when}");
        };
        let isolated = |when: &str| {
            connect("10.9.9.9:8444").unwrap_or_else(|e| panic!("the server, {when}: {e}"));
            assert!(resolves(), "DNS, {when}");
            assert!(TcpStream::connect(ssh.local_addr().unwrap()).is_ok() && send("127.0.0.1:99"), "loopback, {when}");
            assert_eq!(connect("10.9.9.9:22").unwrap_err().kind(), ErrorKind::TimedOut, "{when}");
            assert!(!send("10.9.9.9:99") && !send("10.9.9.9:8444"), "{when}");
            assert_eq!(reached(), (false, false), "in, {when}");
        };

        // As the helper with a unit of 0.1.3 would.
        let e = system().check().unwrap_err().to_string();
        assert!(e.contains("ilios-agent service install"), "{e}");
        assert!(system().isolate(&allowed(), Duration::from_secs(60)).is_err());

        let fw = imp::anywhere();
        open("before");
        fw.check().unwrap();
        open("the check changes nothing");
        assert!(!fw.in_force().unwrap());
        fw.lift().unwrap();

        fw.isolate(&allowed(), Duration::from_secs(60)).unwrap();
        assert!(fw.in_force().unwrap());
        isolated("isolated");
        // What came before is read first.
        while proxied.read(&mut [0; 4096]).is_ok_and(|n| n == 4096) {}
        assert!(proxied.read(&mut [0; 16]).is_err(), "a connection from outside that was open before");

        // Ends by itself, also after an extension.
        fw.extend(Duration::from_secs(8)).unwrap();
        isolated("with another end");
        std::thread::sleep(Duration::from_secs(9));
        assert!(!fw.in_force().unwrap());
        open("the kernel has ended it");

        fw.isolate(&allowed(), Duration::from_secs(60)).unwrap();
        fw.isolate(&allowed(), Duration::from_secs(60)).unwrap();
        isolated("set up twice");
        fw.lift().unwrap();
        open("lifted");
        fw.lift().unwrap();
        assert!(fw.extend(Duration::from_secs(5)).is_err(), "nothing to extend");
        assert!(!fw.in_force().unwrap());
    }
}
