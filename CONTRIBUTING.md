# Contributing to ILIOS

ILIOS is free software (AGPL-3.0-or-later). There is no commercial edition and
there are no paid features; contributions are accepted under the same license.
Source, issues and pull requests: <https://github.com/maciejbielecki/ilios>.

Read `docs/architecture/ARCHITECTURE.md` first — it is the contract between
components. `crates/ilios-core` and `crates/ilios-proto` are its code form.

## Building

Prerequisites: a stable Rust toolchain (1.88+), a C compiler (for the bundled
SQLite and `ring`), Node.js 20+ for the UI. No `protoc`, OpenSSL, cmake or NASM.

```
cargo check -p <crate>          # fast feedback
cargo test  -p <crate>
cd web && npm ci && npm run build
```

### Linux builds from a Windows workstation (WSL)

```
pwsh scripts/dev/wsl-cargo.ps1 test -p <crate>      # cargo inside WSL "Ubuntu", target dir /root/ilios-target
pwsh scripts/dev/wsl-run.ps1 "<shell command>"      # any command inside WSL, cwd = repo root
```

### Development database

PostgreSQL 14+ on `127.0.0.1:5432` (in the reference setup it runs inside WSL
and is reachable from Windows through localhost forwarding):

```
postgres://ilios:ilios_dev_only@127.0.0.1:5432/ilios        # manual runs
```

The `ilios` role has `CREATEDB`. **Automated tests must never use the `ilios`
database**: each test (or test binary) creates its own uniquely named database
(`ilios_test_<random>`), runs the migrations, and drops it afterwards. Tests
read the admin connection from `ILIOS_TEST_DATABASE_URL` (default
`postgres://ilios:ilios_dev_only@127.0.0.1:5432/postgres`) and are skipped with
a clear message when no server is reachable.

## Engineering rules

1. **TLS: rustls + ring only.** Never add `aws-lc-rs`, `native-tls`, OpenSSL.
   Check: `cargo tree -p <crate> -e normal --prefix none` must list no
   `aws-lc*`, `openssl*`, `native-tls` (the one exception is `openssl-probe`,
   a small pure-Rust crate that only locates CA bundle files on Linux and links
   nothing). Binaries and TLS-using tests start with
   `ilios_pki::tls::install_default_provider();`. Crates that do not depend on
   `ilios-pki` use `rustls::crypto::ring::default_provider().install_default().ok();`
   under `#[allow(deprecated)]` — rustls 0.23.48 deprecated that constructor in
   favour of aws-lc-rs, which this project deliberately does not use.
2. **No fake success.** No placeholder that reports success, no invented
   data, no UI element without a backend. What is not implemented is reported
   as such (`Capability::not_implemented`, an explicit error, a documented
   limitation).
3. **Cross-platform means verified on both.** Shared crates are built and
   tested on Windows and on Linux. OS-specific code lives in the platform
   crates behind `ilios_core` interfaces.
4. **Security by default.** Validate all input at trust boundaries, never log
   secrets, least privilege, constant-time comparison for secrets, parameterized
   SQL only, no `unsafe` outside FFI wrappers (each `unsafe` block carries a
   `// SAFETY:` comment).
5. Errors are handled, not unwrapped: no `unwrap()`/`expect()` on fallible
   runtime paths (tests and proven invariants excepted).
6. Library APIs get doc comments; modules get tests.
7. Dependency versions in this workspace are recent (tonic 0.14, axum 0.8,
   sqlx 0.9, reqwest 0.13, rcgen 0.14, rustls 0.23). Check the actual API in
   `~/.cargo/registry/src/*/<crate>-<version>/` or on docs.rs instead of
   relying on memory.

## Rules for parallel work packages

Several teams work in this checkout at the same time. To keep it buildable:

* **Edit only the paths your work package owns.** Never edit the root
  `Cargo.toml`, `crates/ilios-core`, `crates/ilios-proto`,
  `crates/ilios-server/migrations/0001_init.sql`, `docs/architecture/*`,
  `docs/api/REST.md` or another package's files. If a shared contract needs to
  change, do not change it — describe the need under "Requests to MASTER" in
  your status file and work within the current contract.
* Dependencies: use `name.workspace = true` when the root manifest has the
  crate; otherwise declare it with an explicit version in your own
  `Cargo.toml`. Keep your `Cargo.toml` valid at every moment — a broken
  manifest breaks the workspace for everyone.
* Always build with `-p <your crate>`; never `--workspace`, never
  `cargo clean`, never a different target directory. Cargo may print
  "Blocking waiting for file lock" while another team builds — just wait
  (use generous timeouts or run long builds in the background).
* Do not use git (no commit, stash, checkout, reset). Do not stop processes you
  did not start; stop the ones you did.
* The Windows session is **not elevated** (no service installation, no ETW
  sessions, no Security event log). The WSL Ubuntu distro runs as **root with
  systemd**; installing test dependencies there with `apt-get` is fine —
  record what you installed.
* Each work package maintains `docs/status/<package>.md`:
  a feature table (`Feature | Status | How it was verified | Notes`, status ∈
  `verified`, `implemented, not verified`, `partial`, `not implemented`),
  commands to reproduce the verification, known limitations, and
  "Requests to MASTER". Be exact: "verified" means you ran it and saw it work.
