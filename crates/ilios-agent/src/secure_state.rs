//! Access control of the state directory and the private key.
//!
//! **Linux:** the state directory is `0700` and `agent.key` is `0600`,
//! owned by whoever writes them (`service install` chowns the directory to
//! the agent user; enrollment as root is followed by that chown in the
//! installers).
//!
//! **Windows, no agent service installed (or an unelevated user):**
//! unchanged owner-only protection from `ilios_pki::secure_fs`: the
//! directory and `agent.key` get a protected DACL granting full control to
//! SYSTEM, Administrators and the current user only.
//!
//! **Windows, elevated process and the `ilios-agent` service is installed
//! with its own account** (normally `NT SERVICE\ilios-agent`): the identity
//! must be usable by that account, which is not the account running
//! `enroll`. The state directory then gets exactly the DACL that
//! `service install` gives it, and `agent.key` the same entries without
//! inheritance:
//!
//! ```text
//! D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;<service SID>)   directory
//! D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;<service SID>)               agent.key
//! ```
//!
//! (`0x1301bf` = Modify: the service must replace the key on certificate
//! renewal.) The enrolling administrator keeps access through
//! Administrators. Other ordinary users get no access in either case.
//!
//! At start-up ([`ensure_state_dir`]) a directory whose DACL is already
//! protected and grants nothing beyond SYSTEM, Administrators, the current
//! account and the installed service account is left as it is: the service
//! account has Modify but not `WRITE_DAC` on a directory created by
//! `service install`, so rewriting the DACL there would fail.

use std::path::Path;

use anyhow::{Context, Result};

/// Modify access mask (`FILE_GENERIC_READ | FILE_GENERIC_WRITE |
/// FILE_GENERIC_EXECUTE | DELETE`), what `icacls … :(M)` grants.
pub const MODIFY_MASK: &str = "0x1301bf";

/// Protected DACL for the state directory (`dir = true`) or for
/// `agent.key` when the identity is handed to the service account `service_sid`.
pub fn service_dacl(service_sid: &str, dir: bool) -> String {
    let inh = if dir { "OICI" } else { "" };
    format!("D:P(A;{inh};FA;;;SY)(A;{inh};FA;;;BA)(A;{inh};{MODIFY_MASK};;;{service_sid})")
}

/// The service SID to grant, if any: only for an elevated process, only when
/// the service account is a separate account (not SYSTEM, not ourselves).
pub fn grant_target(elevated: bool, current_user_sid: Option<&str>, service_sid: Option<&str>) -> Option<String> {
    let svc = service_sid?;
    if !elevated || svc.eq_ignore_ascii_case("S-1-5-18") || current_user_sid.is_some_and(|me| me.eq_ignore_ascii_case(svc)) {
        return None;
    }
    Some(svc.to_string())
}

/// True when `sddl` is a protected DACL (`D:P…`) in which every allow ACE
/// that applies to the object names one of `allowed` (string SIDs or SDDL
/// aliases such as `SY`, `BA`). Deny ACEs and inherit-only ACEs are ignored.
///
/// Windows writes the machine's built-in Administrator account (RID 500) as
/// the alias `LA` instead of its SID, so `LA` counts as allowed when that
/// account's SID is in `allowed`.
pub fn dacl_is_restricted(sddl: &str, allowed: &[&str]) -> bool {
    let builtin_admin_allowed = allowed.iter().any(|a| is_builtin_admin_account(a));
    let Some(d) = sddl.strip_prefix("D:") else { return false };
    let flags_end = d.find('(').unwrap_or(d.len());
    if !d[..flags_end].contains('P') {
        return false;
    }
    for ace in d[flags_end..].split(')') {
        let ace = ace.trim_start_matches('(');
        if ace.is_empty() {
            continue;
        }
        let parts: Vec<&str> = ace.split(';').collect();
        if parts.len() < 6 {
            return false;
        }
        let (ty, flags, sid) = (parts[0], parts[1], parts[5]);
        if flags.contains("IO") || !matches!(ty, "A" | "OA" | "XA" | "ZA") {
            continue;
        }
        let named = allowed.iter().any(|a| a.eq_ignore_ascii_case(sid)) || (builtin_admin_allowed && sid.eq_ignore_ascii_case("LA"));
        if !named {
            return false;
        }
    }
    true
}

/// True for the SID of a built-in Administrator account (`S-1-5-21-…-500`).
fn is_builtin_admin_account(sid: &str) -> bool {
    sid.len() > "S-1-5-21-".len() && sid[.."S-1-5-21-".len()].eq_ignore_ascii_case("S-1-5-21-") && sid.ends_with("-500")
}

/// Create the state directory if needed and make sure it is protected (see
/// module docs). Used by `run` at start-up and by enrollment. Returns the
/// service SID that was granted access, if any.
pub fn ensure_state_dir(dir: &Path) -> Result<Option<String>> {
    imp::ensure_state_dir(dir)
}

/// The service SID a newly written key should be handed to, without touching
/// the directory (used for certificate renewal). Always `None` on Linux.
pub fn key_grant() -> Option<String> {
    imp::key_grant()
}

/// Write the private key (`agent.key` or `agent.key.new`) owner-only and, if
/// `grant` is set, hand it to that service SID (see module docs).
pub fn write_key(path: &Path, bytes: &[u8], grant: Option<&str>) -> Result<()> {
    ilios_pki::secure_fs::write_private_file(path, bytes).with_context(|| format!("cannot write {}", path.display()))?;
    imp::grant_key(path, grant)
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use anyhow::{Context, Result};

    pub(super) fn ensure_state_dir(dir: &Path) -> Result<Option<String>> {
        ilios_pki::secure_fs::create_private_dir(dir)
            .with_context(|| format!("cannot create state directory {} (permissions?)", dir.display()))?;
        Ok(None)
    }

    pub(super) fn grant_key(_path: &Path, _grant: Option<&str>) -> Result<()> {
        Ok(())
    }

    pub(super) fn key_grant() -> Option<String> {
        None
    }
}

#[cfg(windows)]
mod imp {
    use std::path::Path;

    use anyhow::{Context, Result};

    use crate::winsec;

    /// The installed main service's account SID (`None` when not installed
    /// or not queryable — then nothing is granted).
    fn installed_service_sid() -> Option<String> {
        match winsec::service_account_sid(crate::service::MAIN_SERVICE) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(error = %format!("{e:#}"), "cannot query the agent service account");
                None
            }
        }
    }

    pub(super) fn key_grant() -> Option<String> {
        if !winsec::process_is_elevated() {
            return None;
        }
        super::grant_target(true, winsec::current_user_sid().as_deref(), installed_service_sid().as_deref())
    }

    pub(super) fn ensure_state_dir(dir: &Path) -> Result<Option<String>> {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create state directory {} (permissions?)", dir.display()))?;
        let me = winsec::current_user_sid();
        let svc = installed_service_sid();
        let grant = super::grant_target(winsec::process_is_elevated(), me.as_deref(), svc.as_deref());
        if let Some(g) = &grant {
            winsec::set_dacl(dir, &super::service_dacl(g, true))
                .with_context(|| format!("cannot restrict state directory {} to the agent service account", dir.display()))?;
            return Ok(grant);
        }
        let mut allowed = vec!["SY", "BA"];
        allowed.extend(me.as_deref());
        allowed.extend(svc.as_deref());
        if winsec::dacl_sddl(dir).is_ok_and(|s| super::dacl_is_restricted(&s, &allowed)) {
            return Ok(None);
        }
        ilios_pki::secure_fs::create_private_dir(dir)
            .with_context(|| format!("cannot restrict state directory {} (permissions?)", dir.display()))?;
        Ok(None)
    }

    pub(super) fn grant_key(path: &Path, grant: Option<&str>) -> Result<()> {
        if let Some(g) = grant {
            winsec::set_dacl(path, &super::service_dacl(g, false))
                .with_context(|| format!("cannot grant the agent service account access to {}", path.display()))?;
        }
        Ok(())
    }

    /// `service install`: restrict the state directory to SYSTEM,
    /// Administrators and `service_sid`, and hand an existing private key to
    /// it (an identity enrolled before the service existed).
    pub fn apply_service_acl(dir: &Path, service_sid: &str) -> Result<Vec<String>> {
        let mut done = Vec::new();
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        winsec::set_dacl(dir, &super::service_dacl(service_sid, true))?;
        for name in [crate::identity::KEY_FILE, "agent.key.new"] {
            let p = dir.join(name);
            if p.exists() {
                winsec::set_dacl(&p, &super::service_dacl(service_sid, false))?;
                done.push(format!("granted {service_sid} access to {}", p.display()));
            }
        }
        Ok(done)
    }
}

#[cfg(windows)]
pub use imp::apply_service_acl;

#[cfg(test)]
mod tests {
    use super::*;

    const SVC: &str = "S-1-5-80-1111111111-2222222222-3333333333-4444444444-555555555";
    const ME: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn service_dacl_matches_service_install() {
        assert_eq!(service_dacl(SVC, true), format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{SVC})"));
        assert_eq!(service_dacl(SVC, false), format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;{SVC})"));
        // Nobody but SYSTEM, Administrators and the service account.
        assert!(dacl_is_restricted(&service_dacl(SVC, false), &["SY", "BA", SVC]));
        assert!(!dacl_is_restricted(&service_dacl(SVC, false), &["SY", "BA", ME]));
    }

    #[test]
    fn grant_only_when_elevated_and_service_is_another_account() {
        assert_eq!(grant_target(true, Some(ME), Some(SVC)).as_deref(), Some(SVC));
        assert_eq!(grant_target(false, Some(ME), Some(SVC)), None, "unelevated: owner-only as before");
        assert_eq!(grant_target(true, Some(ME), None), None, "service not installed");
        assert_eq!(grant_target(true, Some(SVC), Some(SVC)), None, "running as the service account itself");
        assert_eq!(grant_target(true, Some(ME), Some("S-1-5-18")), None, "service as LocalSystem");
        assert_eq!(grant_target(true, None, Some(SVC)).as_deref(), Some(SVC));
    }

    #[test]
    fn restricted_dacl_check() {
        let allowed = ["SY", "BA", ME, SVC];
        assert!(dacl_is_restricted(&format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{SVC})"), &allowed));
        assert!(dacl_is_restricted(&format!("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;{ME})"), &allowed));
        assert!(dacl_is_restricted("D:P(D;;FA;;;WD)(A;OICIIO;FA;;;BU)(A;;FA;;;SY)", &allowed));
        // not protected (inherits from the parent) → rewritten as before
        assert!(!dacl_is_restricted(&format!("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;{ME})"), &allowed));
        // any other principal → rewritten
        assert!(!dacl_is_restricted("D:P(A;;FA;;;SY)(A;;0x1200a9;;;BU)", &allowed));
        assert!(!dacl_is_restricted("D:P(A;;FA;;;S-1-5-21-9-9-9-1002)", &allowed));
        assert!(!dacl_is_restricted("D:NO_ACCESS_CONTROL", &allowed));
        assert!(!dacl_is_restricted("", &allowed));
        // The built-in Administrator account is written as the alias LA.
        let as_admin = ["SY", "BA", "S-1-5-21-1-2-3-500"];
        assert!(dacl_is_restricted("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)", &as_admin));
        assert!(!dacl_is_restricted("D:P(A;;FA;;;SY)(A;;FA;;;LA)", &allowed), "LA is not the ordinary user");
        assert!(!dacl_is_restricted("D:P(A;;FA;;;SY)(A;;FA;;;LA)", &["SY", "BA", "S-1-5-32-500"]));
    }

    #[test]
    fn ensure_state_dir_unelevated_is_owner_only() {
        // Without elevation (the dev host) no service account is granted
        // anything. Hosted CI runners are elevated and return early below.
        let dir = tempfile::tempdir().unwrap();
        let st = dir.path().join("state");
        let grant = ensure_state_dir(&st).unwrap();
        #[cfg(windows)]
        if crate::winsec::process_is_elevated() {
            return; // elevated runs are covered by the explicit-grant test below
        }
        assert_eq!(grant, None);
        assert!(ilios_pki::secure_fs::is_private(&st).unwrap());
        write_key(&st.join("agent.key"), b"k", grant.as_deref()).unwrap();
        assert!(ilios_pki::secure_fs::is_private(&st.join("agent.key")).unwrap());
        #[cfg(windows)]
        {
            // Exactly SYSTEM, Administrators and the current user, not inherited.
            let out = std::process::Command::new("icacls").arg(st.join("agent.key")).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            println!("{text}");
            assert!(out.status.success(), "{text}");
            assert_eq!(text.matches(":(F)").count(), 3, "{text}");
            assert!(!text.contains("(I)") && !text.contains("(M)") && !text.contains("(R"), "{text}");
        }
        // idempotent, and a restricted directory is left untouched
        assert_eq!(ensure_state_dir(&st).unwrap(), None);
        assert!(ilios_pki::secure_fs::is_private(&st).unwrap());
    }

    /// The elevated path (service account grant) exercised without elevation:
    /// a file owner may set any DACL on its own files. Uses the real virtual
    /// account `NT SERVICE\TrustedInstaller` as a stand-in service SID.
    #[cfg(windows)]
    #[test]
    fn service_acl_applied_to_dir_and_key() {
        let svc = crate::winsec::lookup_account_sid("NT SERVICE\\TrustedInstaller").unwrap();
        let me = crate::winsec::current_user_sid().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let st = dir.path().join("state");
        ensure_state_dir(&st).unwrap();
        write_key(&st.join("agent.key"), b"k", None).unwrap();
        std::fs::write(st.join("agent.crt"), b"c").unwrap();

        let done = apply_service_acl(&st, &svc).unwrap();
        assert_eq!(done.len(), 1, "{done:?}");
        let d = crate::winsec::dacl_sddl(&st).unwrap();
        let k = crate::winsec::dacl_sddl(&st.join("agent.key")).unwrap();
        let c = crate::winsec::dacl_sddl(&st.join("agent.crt")).unwrap();
        for (what, s) in [("dir", &d), ("key", &k)] {
            assert!(s.starts_with("D:P"), "{what}: {s}");
            assert!(s.contains(&svc) && !s.contains(&me) && !s.contains(";;;LA)"), "{what}: {s}");
            assert!(dacl_is_restricted(s, &["SY", "BA", &svc]), "{what}: {s}");
        }
        // The certificate inherits from the directory: service account included.
        assert!(c.contains(&svc) && c.contains("ID"), "cert: {c}");
        // An unelevated, non-service user can no longer read the key. An
        // elevated administrator (hosted CI runners) keeps access through
        // Administrators, as the module docs say.
        let read = std::fs::read(st.join("agent.key"));
        if crate::winsec::process_is_elevated() {
            assert_eq!(read.unwrap(), b"k");
        } else {
            assert!(read.is_err());
        }

        // write_key with a grant (enrollment by an elevated administrator)
        // produces the same key ACL.
        let st2 = dir.path().join("state2");
        ensure_state_dir(&st2).unwrap();
        write_key(&st2.join("agent.key"), b"k2", Some(&svc)).unwrap();
        let k2 = crate::winsec::dacl_sddl(&st2.join("agent.key")).unwrap();
        assert!(k2.starts_with("D:P") && k2.contains(&svc) && !k2.contains(&me) && !k2.contains(";;;LA)"), "{k2}");
        assert!(dacl_is_restricted(&k2, &["SY", "BA", &svc]), "{k2}");

        // Clean-up: as the owner, restore access to the directory (its full
        // control includes deleting children) so the temp dir can be removed.
        crate::winsec::set_dacl(&st, &format!("D:P(A;OICI;FA;;;{me})")).unwrap();
    }
}
