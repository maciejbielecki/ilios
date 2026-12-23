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
pub fn check(cfg: &AgentConfig) -> Result<i32> {
    if !cfg.response.enabled {
        println!("host actions: off ([response] enabled is not true in agent.toml); orders of the server are refused");
        return Ok(0);
    }
    need_admin()?;
    let r = Responder::new(cfg, &cfg.helper_dir(), Tools::system());
    let mut code = 0;
    println!("host actions: on");
    if cfg.privilege_mode != crate::config::PrivilegeMode::Separated {
        println!("  but they need the privileged helper: set privilege_mode = \"separated\" and install the services");
        code = 1;
    }
    let possible = r.possible();
    for kind in ResponseKind::ALL {
        let text = match possible.iter().find(|(k, _)| *k == kind) {
            None => "not allowed (not in [response] actions)".to_string(),
            Some((_, Ok(how))) => how.clone(),
            Some((_, Err(e))) => {
                code = 1;
                format!("NOT POSSIBLE: {e:#}")
            }
        };
        println!("  {:<13} {text}", kind.as_str());
    }
    match read_json::<Isolation>(&r.dir.join("isolation.json"))? {
        Some(i) => println!("this computer is isolated until {} (order {})", i.until.format("%Y-%m-%d %H:%M UTC"), i.order_id),
        None => println!("this computer is not isolated"),
    }
    Ok(code)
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
    use crate::response::tests::FakeFirewall;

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
