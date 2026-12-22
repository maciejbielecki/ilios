//! Runs the installer of a package update (deb, rpm, msi) outside the helper.
//!
//! The package's own scripts stop and restart the helper. An installer started
//! as its child would be stopped with it half-way (systemd stops the whole
//! control group) or wait for a service that waits for the installer (msiexec).
//! The helper therefore only prepares the job and starts a runner that does
//! not belong to the service: this program's hidden `install-staged` command,
//! on Linux in a transient systemd unit, on Windows as a detached copy.
//!
//! ```text
//! <helper dir>/installing/package.<ext>  the verified package
//! <helper dir>/installing/job.json       what to run
//! <helper dir>/installing/result.json    how it ended, written by the runner
//! ```
//!
//! The helper that runs afterwards, usually the new version, picks up the
//! result.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use ilios_core::{Event, Severity};
use ilios_pki::secure_fs::write_private_file;
use serde::{Deserialize, Serialize};

use crate::runtime::agent_event;
use crate::trust::Staged;

/// A runner that has left no result after this time has died.
const MAX_MINUTES: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Job {
    version: String,
    kind: String,
    package: PathBuf,
    program: PathBuf,
    args: Vec<String>,
    started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Outcome {
    ok: bool,
    message: String,
}

fn job_dir(helper_dir: &Path) -> PathBuf {
    helper_dir.join("installing")
}

fn read<T: serde::de::DeserializeOwned>(p: PathBuf) -> Option<T> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

/// The installer of a package type. Absolute paths: never whatever `PATH` or
/// the current directory offers.
fn installer(kind: &str, package: &Path) -> Result<(PathBuf, Vec<String>)> {
    let pkg = package.display().to_string();
    let words = |w: &[&str]| w.iter().map(|s| s.to_string()).chain([pkg.clone()]).collect();
    Ok(match kind {
        // Nobody can answer a question about a changed configuration file: keep the local one.
        "deb" => ("/usr/bin/dpkg".into(), words(&["--force-confdef", "--force-confold", "-i"])),
        "rpm" => ("/usr/bin/rpm".into(), words(&["-U", "--replacepkgs"])),
        "msi" => {
            let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            let mut args: Vec<String> = words(&["/i"]);
            args.extend(["/qn".into(), "/norestart".into()]);
            (root.join("System32").join("msiexec.exe"), args)
        }
        _ => bail!("unsupported package type"),
    })
}

/// Hand the verified package to a runner. Returns once that has started.
pub fn start(helper_dir: &Path, staged: Staged, version: &str, kind: &str) -> Result<()> {
    let dir = job_dir(helper_dir);
    if dir.join("job.json").exists() {
        bail!("another installation is still running");
    }
    let _ = std::fs::remove_dir_all(&dir);
    crate::trust::prepare(&dir)?;
    let package = dir.join(format!("package.{kind}"));
    staged.move_to(&package)?;
    let (program, args) = installer(kind, &package)?;
    let job = Job { version: version.into(), kind: kind.into(), package, program, args, started_at: Utc::now() };
    let started = write_private_file(&dir.join("job.json"), &serde_json::to_vec_pretty(&job)?)
        .context("cannot write the installation job")
        .and_then(|()| spawn_runner(&dir));
    if started.is_err() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    started
}

#[cfg(windows)]
fn spawn_runner(dir: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt as _;
    const DETACHED_PROCESS: u32 = 0x8;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
    // A copy: the installer has to replace the installed executable.
    let runner = dir.join("runner.exe");
    std::fs::copy(std::env::current_exe()?, &runner).context("cannot copy the installation runner")?;
    Command::new(&runner)
        .arg("install-staged")
        .arg(dir)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .context("cannot start the installation runner")?;
    Ok(())
}

#[cfg(unix)]
fn spawn_runner(dir: &Path) -> Result<()> {
    let exe = std::env::current_exe()?;
    if Path::new("/run/systemd/system").exists() {
        let out = Command::new("/usr/bin/systemd-run")
            .args(["--collect", "--quiet", "--unit=ilios-agent-update", "--description=ILIOS agent package update", "--"])
            .arg(&exe)
            .arg("install-staged")
            .arg(dir)
            .stdin(Stdio::null())
            .output()
            .context("cannot run systemd-run")?;
        if !out.status.success() {
            bail!("systemd-run failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim());
        }
        return Ok(());
    }
    // Without systemd nothing stops the children of the helper.
    use std::os::unix::process::CommandExt as _;
    Command::new(&exe)
        .arg("install-staged")
        .arg(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .context("cannot start the installation runner")?;
    Ok(())
}

/// The hidden `install-staged` command: run the job in `dir`.
pub fn run(dir: &Path) -> Result<()> {
    let job: Job = read(dir.join("job.json")).context("no installation job")?;
    // Let the helper tell the main process that the installation begins.
    std::thread::sleep(std::time::Duration::from_secs(2));
    let outcome = match Command::new(&job.program).args(&job.args).stdin(Stdio::null()).output() {
        Ok(out) => {
            // msiexec: done, a restart of Windows is needed or under way.
            let ok = out.status.success() || (job.kind == "msi" && matches!(out.status.code(), Some(3010 | 1641)));
            let text = String::from_utf8_lossy(if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).into_owned();
            let skip = text.chars().count().saturating_sub(2000);
            let tail: String = text.chars().skip(skip).collect();
            Outcome { ok, message: format!("{} installer: {} {}", job.kind, out.status, tail.trim()).trim().to_string() }
        }
        Err(e) => Outcome { ok: false, message: format!("cannot run {}: {e}", job.program.display()) },
    };
    let _ = std::fs::remove_file(&job.package);
    write_private_file(&dir.join("result.json"), &serde_json::to_vec_pretty(&outcome)?).context("cannot write the result")
}

/// The event about a finished installation, once.
pub fn take_result(helper_dir: &Path) -> Option<Event> {
    let dir = job_dir(helper_dir);
    let job: Job = read(dir.join("job.json"))?;
    let outcome = read(dir.join("result.json")).or_else(|| {
        let minutes = (Utc::now() - job.started_at).num_minutes();
        (!(0..MAX_MINUTES).contains(&minutes)).then(|| Outcome { ok: false, message: "the installer left no result".into() })
    })?;
    // The runner may still be ending and keep its file open on Windows; without job.json it is only a leftover.
    let _ = std::fs::remove_file(dir.join("job.json"));
    let _ = std::fs::remove_dir_all(&dir);
    let (action, severity, what) = if outcome.ok {
        ("update_installed", Severity::Info, "was installed")
    } else {
        ("update_failed", Severity::High, "could not be installed")
    };
    let mut ev = agent_event(action, severity, format!("{} package {} {what}", job.kind, job.version))
        .field("version", job.version)
        .field("package", job.kind);
    if !outcome.ok {
        ev = ev.field("error", outcome.message);
    }
    Some(ev)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(dir: &Path, program: &str, args: &[&str], started_at: DateTime<Utc>) -> PathBuf {
        let d = job_dir(dir);
        crate::trust::prepare(&d).unwrap();
        let package = d.join("package.deb");
        std::fs::write(&package, b"p").unwrap();
        let args = args.iter().map(|s| s.to_string()).collect();
        let job = Job { version: "9.0.0".into(), kind: "deb".into(), package, program: program.into(), args, started_at };
        std::fs::write(d.join("job.json"), serde_json::to_vec(&job).unwrap()).unwrap();
        d
    }

    fn shell(script: &'static str) -> (&'static str, [&'static str; 2]) {
        if cfg!(windows) { ("cmd.exe", ["/c", script]) } else { ("/bin/sh", ["-c", script]) }
    }

    #[test]
    fn result_is_reported_once() {
        let dir = tempfile::tempdir().unwrap();
        assert!(take_result(dir.path()).is_none());
        let (sh, args) = shell("echo done");
        let d = job(dir.path(), sh, &args, Utc::now());
        assert!(take_result(dir.path()).is_none(), "still running");
        run(&d).unwrap();
        assert!(!d.join("package.deb").exists());
        let ev = take_result(dir.path()).unwrap();
        assert_eq!((ev.action.as_str(), ev.severity), ("update_installed", Severity::Info));
        assert!(take_result(dir.path()).is_none() && !d.exists());

        let (sh, args) = shell("echo broken 1>&2 && exit 3");
        run(&job(dir.path(), sh, &args, Utc::now())).unwrap();
        let ev = take_result(dir.path()).unwrap();
        assert_eq!((ev.action.as_str(), ev.severity), ("update_failed", Severity::High));
        assert!(ev.fields["error"].as_str().unwrap().contains("broken"));
    }

    #[test]
    fn dead_runner_does_not_block_updates_for_ever() {
        let dir = tempfile::tempdir().unwrap();
        job(dir.path(), "x", &[], Utc::now() - chrono::Duration::minutes(MAX_MINUTES + 1));
        assert_eq!(take_result(dir.path()).unwrap().action, "update_failed");
        assert!(!job_dir(dir.path()).exists());
    }

    #[test]
    fn a_running_installation_is_not_disturbed() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("p.deb");
        std::fs::write(&src, b"second").unwrap();
        let d = job(dir.path(), "x", &[], Utc::now());
        let staged = crate::trust::stage(dir.path(), &src, "deb").unwrap();
        assert!(start(dir.path(), staged, "9.0.1", "deb").unwrap_err().to_string().contains("still running"));
        assert_eq!(std::fs::read(d.join("package.deb")).unwrap(), b"p");
    }

    #[test]
    fn installers_have_fixed_paths() {
        for kind in if cfg!(windows) { &["msi"][..] } else { &["deb", "rpm"] } {
            let (program, args) = installer(kind, Path::new("/x/package")).unwrap();
            assert!(program.has_root(), "{}", program.display());
            assert!(args.iter().any(|a| a == "/x/package"));
        }
        assert!(installer("sh", Path::new("/x")).is_err());
    }
}
