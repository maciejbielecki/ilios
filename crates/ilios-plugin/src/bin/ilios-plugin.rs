//! `ilios-plugin` — developer CLI for ILIOS plugins: key generation,
//! packaging, signing, verification, inspection and local sandboxed runs.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use ilios_core::Event;
use ilios_plugin::package::{MANIFEST_ENTRY, README_ENTRY};
use ilios_plugin::signature::{self, TrustedSigner};
use ilios_plugin::{Limits, Package, PluginHost, PluginManifest, SignaturePolicy, SignatureStatus};
use serde_json::{Value, json};

#[derive(Parser)]
#[command(name = "ilios-plugin", version, about = "Build, sign, verify and run ILIOS WebAssembly plugins")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate an Ed25519 signing key: writes <out> (secret) and <out>.pub (base64 public key).
    Keygen {
        /// Output path of the secret key.
        #[arg(short, long)]
        out: PathBuf,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
    /// Build an unsigned .ilpkg from a directory with manifest.json, the wasm entry and optional README.md.
    Pack {
        /// Source directory.
        dir: PathBuf,
        /// Output package path.
        #[arg(short, long)]
        out: PathBuf,
        /// Sign immediately with this secret key file.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Sign (or re-sign) a package.
    Sign {
        /// Package to sign.
        package: PathBuf,
        /// Secret key file (from `keygen`).
        #[arg(long)]
        key: PathBuf,
        /// Output path (default: overwrite the input).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Verify a package signature. Exit code 0 only when verified, 2 otherwise.
    Verify {
        /// Package to verify.
        package: PathBuf,
        /// Trusted public keys: base64 strings or paths to .pub files.
        #[arg(long = "trusted", num_args = 1..)]
        trusted: Vec<String>,
    },
    /// Show manifest, hashes, signature and wasm imports/exports.
    Inspect {
        /// Package to inspect.
        package: PathBuf,
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Run a plugin in the sandbox over a JSON-lines file of ilios_core::Event and print one result per line.
    Run {
        /// Package to run.
        package: PathBuf,
        /// Events, one JSON object per line.
        #[arg(long)]
        events: PathBuf,
        /// Settings JSON file (default: the manifest's default_settings).
        #[arg(long)]
        settings: Option<PathBuf>,
        /// Trusted public keys (base64 or .pub path).
        #[arg(long = "trusted", num_args = 1..)]
        trusted: Vec<String>,
        /// DANGER: run unsigned/untrusted packages (local development only).
        #[arg(long)]
        danger_allow_unsigned: bool,
        /// Fuel per call.
        #[arg(long)]
        fuel: Option<u64>,
        /// Linear memory cap in MiB.
        #[arg(long)]
        memory_mib: Option<usize>,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("ILIOS_LOG").unwrap_or_else(|_| "warn".into()))
        .init();
    let cli = Cli::parse();
    match run(cli.cmd) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {}", path.display()))
}

fn read_signing_key(path: &Path) -> Result<ed25519_dalek::SigningKey> {
    let text = String::from_utf8(read(path)?).context("key file is not UTF-8")?;
    signature::decode_signing_key(&text).map_err(|e| anyhow!("{}: {e}", path.display()))
}

fn trusted_signers(args: &[String]) -> Result<Vec<TrustedSigner>> {
    args.iter()
        .enumerate()
        .map(|(i, a)| {
            let p = Path::new(a);
            let b64 = if p.is_file() { String::from_utf8(read(p)?).context("public key file is not UTF-8")? } else { a.clone() };
            let key = signature::decode_public_key(&b64).map_err(|e| anyhow!("trusted key {a:?}: {e}"))?;
            Ok(TrustedSigner {
                id: uuid::Uuid::nil(),
                name: format!("cli-trusted-{i}"),
                public_key: signature::encode_public_key(&key),
                revoked_at: None,
            })
        })
        .collect()
}

fn write_new(path: &Path, data: &[u8], secret: bool, force: bool) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut f = opts.open(path).with_context(|| format!("creating {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

fn run(cmd: Cmd) -> Result<ExitCode> {
    match cmd {
        Cmd::Keygen { out, force } => {
            let key = signature::generate_signing_key().map_err(|e| anyhow!(e))?;
            let pub_path = PathBuf::from(format!("{}.pub", out.display()));
            write_new(&out, format!("{}\n", signature::encode_signing_key(&key)).as_bytes(), true, force)?;
            let vk = key.verifying_key();
            write_new(&pub_path, format!("{}\n", signature::encode_public_key(&vk)).as_bytes(), false, force)?;
            println!("secret key: {} (keep it private)", out.display());
            println!("public key: {} = {}", pub_path.display(), signature::encode_public_key(&vk));
            println!("key id:     {}", signature::key_id(&vk));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Pack { dir, out, key } => {
            let manifest_bytes = read(&dir.join(MANIFEST_ENTRY))?;
            let manifest = PluginManifest::parse(&manifest_bytes)?;
            let wasm = read(&dir.join(&manifest.plugin.entry))?;
            let readme_path = dir.join(README_ENTRY);
            let readme =
                if readme_path.is_file() { Some(String::from_utf8(read(&readme_path)?).context("README.md is not UTF-8")?) } else { None };
            let mut pkg = Package::from_parts(manifest_bytes, wasm, readme, None)?;
            if let Some(k) = key {
                pkg.sign(&read_signing_key(&k)?)?;
            }
            std::fs::write(&out, pkg.to_bytes()?).with_context(|| format!("writing {}", out.display()))?;
            println!(
                "packed {} {} -> {} ({}signed, sha256 {})",
                manifest.module.id,
                manifest.module.version,
                out.display(),
                if pkg.signature_json().is_some() { "" } else { "un" },
                pkg.sha256()
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Sign { package, key, out } => {
            let mut pkg = Package::parse(&read(&package)?)?;
            let key = read_signing_key(&key)?;
            pkg.sign(&key)?;
            let out = out.unwrap_or(package);
            std::fs::write(&out, pkg.to_bytes()?).with_context(|| format!("writing {}", out.display()))?;
            println!("signed {} with key id {} -> {}", pkg.manifest().id(), signature::key_id(&key.verifying_key()), out.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Verify { package, trusted } => {
            let pkg = Package::parse(&read(&package)?)?;
            let status = pkg.verify(&trusted_signers(&trusted)?);
            println!("{}", serde_json::to_string(&status)?);
            Ok(if status.is_verified() { ExitCode::SUCCESS } else { ExitCode::from(2) })
        }
        Cmd::Inspect { package, json } => {
            let bytes = read(&package)?;
            let pkg = Package::parse(&bytes)?;
            let info = inspect(&pkg);
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                let m = &pkg.manifest().module;
                println!("id:          {}", m.id);
                println!("name:        {}", m.name);
                println!("version:     {}", m.version);
                println!("kind:        {} / plugin_kind {}", m.kind.as_str(), pkg.manifest().plugin.plugin_kind.as_str());
                println!("abi_version: {}", pkg.manifest().plugin.abi_version);
                println!("entry:       {} ({} bytes)", pkg.manifest().plugin.entry, pkg.wasm().len());
                println!("sha256:      {}", pkg.sha256());
                println!("signed by:   {}", pkg.claimed_key_id().unwrap_or_else(|| "(unsigned)".into()));
                println!("readme:      {}", if pkg.readme().is_some() { "yes" } else { "no" });
                println!("imports:     {}", info["imports"]);
                println!("exports:     {}", info["exports"]);
                println!("description: {}", m.description);
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Run { package, events, settings, trusted, danger_allow_unsigned, fuel, memory_mib } => {
            let bytes = read(&package)?;
            let mut limits = Limits::default();
            if let Some(f) = fuel {
                limits.fuel_per_call = f;
            }
            if let Some(m) = memory_mib {
                limits.max_memory_bytes = m.checked_mul(1024 * 1024).ok_or_else(|| anyhow!("--memory-mib too large"))?;
            }
            let policy = if danger_allow_unsigned { SignaturePolicy::DangerAllowUnsigned } else { SignaturePolicy::RequireVerified };
            if danger_allow_unsigned {
                eprintln!("WARNING: --danger-allow-unsigned: signature verification is NOT enforced");
            }
            let mut plugin = PluginHost::load_with_policy(&bytes, &trusted_signers(&trusted)?, limits, policy)?;
            eprintln!(
                "loaded {} {} (signature: {})",
                plugin.manifest().id(),
                plugin.manifest().module.version,
                plugin.signature().as_db_str()
            );
            let settings: Value = match settings {
                Some(p) => serde_json::from_slice(&read(&p)?).with_context(|| format!("parsing {}", p.display()))?,
                None => plugin.manifest().module.default_settings.clone(),
            };
            let init = plugin.init(&settings);
            print_logs(&mut plugin);
            init.context("plugin init failed")?;
            let file = std::fs::File::open(&events).with_context(|| format!("opening {}", events.display()))?;
            let mut stdout = std::io::stdout().lock();
            for (n, line) in BufReader::new(file).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let result = match serde_json::from_str::<Event>(&line) {
                    Err(e) => json!({"line": n + 1, "error": format!("invalid event: {e}")}),
                    Ok(ev) => match plugin.on_event(&ev) {
                        Ok(out) => json!({"line": n + 1, "event_id": ev.id, "output": out}),
                        Err(e) => json!({"line": n + 1, "event_id": ev.id, "error": e.to_string()}),
                    },
                };
                writeln!(stdout, "{result}")?;
                print_logs(&mut plugin);
            }
            let health = plugin.health();
            eprintln!("health: {}", serde_json::to_string(&health)?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_logs(plugin: &mut ilios_plugin::LoadedPlugin) {
    for l in plugin.take_logs() {
        eprintln!("[plugin {:?}] {}", l.level, l.message);
    }
}

fn inspect(pkg: &Package) -> Value {
    let engine = wasmi::Engine::default();
    let (imports, exports) = match wasmi::Module::new(&engine, pkg.wasm()) {
        Ok(m) => (
            m.imports().map(|i| format!("{}.{}", i.module(), i.name())).collect::<Vec<_>>(),
            m.exports().map(|e| e.name().to_string()).collect::<Vec<_>>(),
        ),
        Err(e) => (vec![format!("(invalid wasm: {e})")], vec![]),
    };
    json!({
        "manifest": pkg.manifest(),
        "sha256": pkg.sha256(),
        "wasm_bytes": pkg.wasm().len(),
        "signature": match pkg.signature_json() {
            None => json!(null),
            Some(raw) => serde_json::from_slice::<Value>(raw).unwrap_or(json!("(malformed)")),
        },
        "unverified_status": match pkg.verify(&[]) {
            SignatureStatus::Unsigned => "unsigned",
            SignatureStatus::Invalid { .. } => "invalid",
            _ => "signed (run `verify --trusted` to check the signer)",
        },
        "readme": pkg.readme().is_some(),
        "imports": imports,
        "exports": exports,
    })
}
