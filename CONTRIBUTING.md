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

## Submitting changes

* Work on a branch and open a pull request against `main`. The CI workflow
  (`.github/workflows/ci.yml`) runs the formatter check, clippy and the tests
  on Linux and Windows, the UI checks, the container build with its smoke test
  and the packaging script checks.
* Run the same checks for the parts you touched before you push:

  ```
  cargo fmt --all --check
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo test --workspace --locked
  cd web && npm run typecheck && npm run lint && npm test
  ```

* Shared contracts change together with their documentation:
  `crates/ilios-core` and `crates/ilios-proto` with
  `docs/architecture/ARCHITECTURE.md`, the REST API with `docs/api/REST.md`,
  the agent protocol with `docs/api/AGENT_PROTOCOL.md`.
* Database migrations are append-only. Never edit a migration that has been
  released; add a new numbered file in `crates/ilios-server/migrations/`.
* Dependencies: use `name.workspace = true` when the root manifest has the
  crate. A new dependency needs a licence compatible with AGPL-3.0-or-later;
  record it in `docs/legal/LICENSE_REVIEW.md` and regenerate
  `THIRD-PARTY-NOTICES.md` (see `docs/development/DEVELOPMENT.md`).
* Say what you verified and where. `docs/VERIFIED_FEATURES.md` and the files
  under `docs/status/` use four states: `verified` (you ran it and saw it
  work, on the operating system you name), `implemented, not verified`,
  `partial`, `not implemented`. A feature that needs Administrator or root to
  exercise is not verified until someone has run it that way.
* Security problems are not reported in public issues or pull requests; see
  "Reporting a vulnerability" in `docs/security/SECURITY.md`.

The files under `docs/status/` are the working notes of the teams that built
version 0.1.0. They record exactly what was run and observed at the time and
are kept for that reason; they are not user documentation.
