//! `ilios-agent response check` and `ilios-agent response release`.

use super::*;

fn need_admin() -> Result<()> {
    if crate::platform::privilege() != ilios_core::PrivilegeLevel::Full {
        bail!("run this command as root / Administrator");
    }
    Ok(())
}

/// Say what would work on this computer, without doing it. Exit code 0 when
/// everything that is allowed is possible.
///
/// The helper answers, because it works in a sandbox that this command is not
/// in. What this command can do better is the lookup of the server's name.
pub fn check(cfg: &AgentConfig) -> Result<i32> {
    if !cfg.response.enabled {
        println!("host actions: off ([response] enabled is not true in agent.toml); orders of the server are refused");
        return Ok(0);
    }
    need_admin()?;
    let r = Responder::new(cfg, &cfg.helper_dir(), Tools::system());
    let mut ok = true;
    println!("host actions: on");
    if cfg.privilege_mode != crate::config::PrivilegeMode::Separated {
        println!("  but they need the privileged helper: set privilege_mode = \"separated\" and install the services");
        ok = false;
    }
    println!("{}", lookup(&r));
    crate::trust::prepare(&r.helper_dir)?;
    crate::trust::prepare(&r.dir)?;
    let findings = match ask_helper(&r.dir, Duration::from_secs(20))? {
        Some(s) => s.actions,
        None => {
            ok = false;
            println!("the helper does not answer: start or restart the service ilios-agent-helper, then run this command again");
            match read_json::<Status>(&r.dir.join("status.json"))? {
                Some(s) => {
                    println!("what it found last, on {}:", s.at.format("%Y-%m-%d %H:%M UTC"));
                    s.actions
                }
                None => {
                    println!("as seen by this command, which can do more than the helper:");
                    r.possible()
                }
            }
        }
    };
    for (kind, good, text) in describe(&r.cfg.allowed(), &findings) {
        ok &= good;
        println!("  {:<13} {text}", kind.as_str());
    }
    match read_json::<Isolation>(&r.dir.join("isolation.json"))? {
        Some(i) => println!("this computer is isolated until {} (order {})", i.until.format("%Y-%m-%d %H:%M UTC"), i.order_id),
        None => println!("this computer is not isolated"),
    }
    Ok(i32::from(!ok))
}

/// After `pin-update-key`, which has replaced the pinned server.
pub fn server_pinned(cfg: &AgentConfig) {
    let r = Responder::new(cfg, &cfg.helper_dir(), Tools::system());
    println!("{}", lookup(&r));
    if r.dir.exists()
        && let Err(e) = crate::fsutil::write_atomic(&r.dir.join("recheck"), b"")
    {
        println!("the helper takes this into account only after a restart: {e:#}");
    }
}

/// Look the server up for the helper and say what came of it.
fn lookup(r: &Responder) -> String {
    match r.store_addresses() {
        Ok(None) => "the server is configured by its address".into(),
        Ok(Some((host, a))) if a.is_empty() => format!("no address was found for the server {host:?}"),
        Ok(Some((host, a))) => {
            let list: Vec<String> = a.iter().map(IpAddr::to_string).collect();
            format!("address of the server {host}, stored for the helper: {}", list.join(", "))
        }
        Err(e) => format!("the address of the server cannot be stored for the helper: {e:#}"),
    }
}

/// Let the running helper look again at what is possible.
fn ask_helper(dir: &Path, wait: Duration) -> Result<Option<Status>> {
    let id = Uuid::new_v4();
    let recheck = dir.join("recheck");
    crate::fsutil::write_atomic(&recheck, id.to_string().as_bytes())?;
    let end = Instant::now() + wait;
    loop {
        if let Ok(Some(s)) = read_json::<Status>(&dir.join("status.json"))
            && s.asked == Some(id)
        {
            return Ok(Some(s));
        }
        if Instant::now() >= end {
            let _ = std::fs::remove_file(&recheck);
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// For every action whether it is as `agent.toml` wants it, and the text.
fn describe(allowed: &[ResponseKind], findings: &[Finding]) -> Vec<(ResponseKind, bool, String)> {
    let line = |kind: ResponseKind| match (allowed.contains(&kind), findings.iter().find(|f| f.action == kind)) {
        (true, Some(f)) if f.possible => (kind, true, f.text.clone()),
        (true, Some(f)) => (kind, false, format!("NOT POSSIBLE: {}", f.text)),
        (true, None) => (kind, false, "NOT POSSIBLE: the helper runs with an older agent.toml; restart the services".into()),
        (false, None) => (kind, true, "not allowed (not in [response] actions)".into()),
        (false, Some(_)) => {
            (kind, false, "not allowed any more, but the helper runs with an older agent.toml; restart the services".into())
        }
    };
    ResponseKind::ALL.into_iter().map(line).collect()
}

/// End an isolation without the server.
pub fn release(cfg: &AgentConfig) -> Result<i32> {
    need_admin()?;
    let dir = cfg.helper_dir().join("response");
    if ask_release(&dir, &*firewall::system(), Duration::from_secs(20))? {
        println!("this computer is not isolated any more");
    } else {
        println!("this computer was not isolated by ILIOS");
    }
    Ok(0)
}

/// Returns whether there was an isolation. The rules can be removed here on
/// Linux; on Windows they belong to the helper, which is asked, or are gone
/// with it.
fn ask_release(dir: &Path, fw: &dyn Firewall, wait: Duration) -> Result<bool> {
    let record = dir.join("isolation.json");
    let there = record.exists();
    if there {
        crate::fsutil::write_atomic(&dir.join("release"), b"")?;
    }
    let rules = cfg!(target_os = "linux") && fw.in_force().unwrap_or(there);
    if rules {
        fw.lift()?;
    }
    if there {
        let until = Instant::now() + wait;
        while record.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
        if record.exists() {
            // No helper is running that could do it; a later one finds nothing to continue.
            std::fs::remove_file(&record).context("the record of the isolation cannot be removed")?;
        }
    }
    Ok(there || rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response::tests::{Computer, FakeFirewall};

    #[test]
    fn the_helper_answers_the_check() {
        let c = Computer::new();
        let (r, _) = c.start();
        let dir = r.dir.clone();
        assert!(ask_helper(&dir, Duration::ZERO).unwrap().is_none() && !dir.join("recheck").exists(), "no helper is running");
        let stop = std::sync::atomic::AtomicBool::new(false);
        let s = std::thread::scope(|t| {
            t.spawn(|| {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    r.tick(Now::get());
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
            let s = ask_helper(&dir, Duration::from_secs(20));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            s
        });
        assert_eq!(s.unwrap().expect("an answer").actions, r.possible());
    }

    #[test]
    fn an_older_configuration_of_the_helper_is_noticed() {
        use ResponseKind::*;
        let f = |action, possible| Finding { action, possible, text: "x".into() };
        let d = describe(&[IsolateHost, ReleaseHost], &[f(IsolateHost, false), f(StopProcess, true)]);
        let of = |k| d.iter().find(|x| x.0 == k).map(|x| (x.1, x.2.as_str())).unwrap();
        assert_eq!(of(IsolateHost), (false, "NOT POSSIBLE: x"));
        assert!(!of(ReleaseHost).0 && of(ReleaseHost).1.contains("restart"));
        assert!(!of(StopProcess).0 && of(StopProcess).1.contains("restart"));
        assert!(describe(&[IsolateHost], &[f(IsolateHost, true)]).iter().all(|x| x.1));
    }

    #[test]
    fn a_release_works_without_the_helper() {
        let d = tempfile::tempdir().unwrap();
        let fw = FakeFirewall::default();
        assert!(!ask_release(d.path(), &fw, Duration::ZERO).unwrap());
        std::fs::write(d.path().join("isolation.json"), b"{}").unwrap();
        assert!(ask_release(d.path(), &fw, Duration::ZERO).unwrap());
        assert!(!d.path().join("isolation.json").exists());
    }
}
