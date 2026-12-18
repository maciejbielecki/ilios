# ILIOS licence review

Date of review: 2026-12-17. Scope: everything that is compiled or bundled into the
distributed artifacts (`ilios-server`, `ilios-agent`, `ilios-plugin`, the web UI bundle) and
the tools needed to build them.

## Decision

ILIOS is licensed under the **GNU Affero General Public License, version 3 or later**
(`AGPL-3.0-or-later`). The full text is in [`LICENSE`](../../LICENSE); every crate declares it
through the workspace `license` field, and `web/package.json` declares the same.

Reasons:

* The specification prefers AGPL-3.0 and forbids a commercial edition, paid features and
  artificial limits. The AGPL's network clause keeps hosted, modified copies open as well.
* No dependency prevents it (see below): every linked or bundled dependency is under a
  permissive licence that is compatible with AGPL-3.0-or-later.

There is one edition. There are no licence keys, feature flags tied to payment, usage limits or
telemetry to the developers anywhere in the source tree.

## Method

The lists were generated from the real dependency graph, not from memory:

* Rust: `cargo tree -p ilios-server -p ilios-agent -p ilios-plugin -e normal,build --format "{p}|{l}"`
  for both `x86_64-pc-windows-gnu` and `x86_64-unknown-linux-gnu`, merged and de-duplicated.
  Result: [`rust-dependencies.tsv`](rust-dependencies.tsv) (389 crate versions).
* Web UI: the `license` field of every entry in `web/package-lock.json`.
  Result: [`npm-dependencies.tsv`](npm-dependencies.tsv) (327 packages; 83 are bundled into the
  UI, 244 are build/test tools only).

Limits of this method: it trusts the licence each package declares in its own metadata. It is
not a file-by-file audit of every dependency's source, and it is not legal advice.

## Rust dependencies (linked into the binaries)

| Declared licence | Crate versions |
|---|---:|
| MIT OR Apache-2.0 (all spellings, incl. three-way choices with ISC, Zlib, 0BSD, BSD-2-Clause, BSL-1.0, LLVM-exception) | 277 |
| MIT | 59 |
| Unicode-3.0 (ICU4X data and helpers) | 18 |
| Apache-2.0 | 9 |
| Unlicense OR MIT | 7 |
| ISC | 4 |
| BSD-3-Clause (alone or combined with MIT / Apache-2.0) | 5 |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 3 |
| Zlib | 2 |
| Apache-2.0 AND ISC (`ring`) | 1 |
| Apache-2.0 OR BSL-1.0 (`ryu`) | 1 |
| MIT-0 | 1 |
| CC0-1.0 | 1 |
| CDLA-Permissive-2.0 (`webpki-roots`, the Mozilla CA list as data) | 1 |

Findings:

* **No copyleft dependency** (no GPL, LGPL, AGPL, MPL, EPL, CDDL, SSPL) and no "source
  available" licence (BUSL and similar) is linked.
* All licences above are permissive and compatible with AGPL-3.0-or-later. Where a crate offers
  a choice, ILIOS uses it under MIT or Apache-2.0.
* **Cryptography**: TLS is `rustls` with the `ring` provider only. OpenSSL, `aws-lc-rs` and
  `native-tls` are not in the graph (`cargo tree` is checked for them in CI). `openssl-probe`
  appears; it is a small pure-Rust crate that only locates system CA files and contains no
  OpenSSL code.
* **SQLite** is compiled in through `rusqlite`'s `bundled` feature (agent buffer). SQLite is in
  the public domain.
* **PostgreSQL** is used over the network through `sqlx`; it is not linked or redistributed by
  ILIOS. The Docker Compose file pulls the official image (PostgreSQL Licence).
* **wasmi** (plugin sandbox): MIT OR Apache-2.0.

Obligations that follow: keep the copyright and licence notices of the dependencies when
distributing binaries. [`THIRD-PARTY-NOTICES.md`](../../THIRD-PARTY-NOTICES.md) in the repository
root lists every component with its version and declared licence; it and `rust-dependencies.tsv`
are regenerated from the dependency graph by `scripts/dev/gen-third-party-notices.ps1`. It does
not embed the full licence texts yet (see "Open points").

## Web UI dependencies

Bundled into the UI that the server serves (83 packages): MIT (66), ISC (12), OFL-1.1 (2, the
self-hosted fonts), 0BSD (1), BSD-3-Clause (1), MIT AND ISC AND BSD-3-Clause (1). All
permissive. Fonts are served from the ILIOS server itself; the UI loads nothing from a CDN or
any third party at run time.

Build and test tools only, not distributed (244 packages): MIT, Apache-2.0, ISC, BSD-2-Clause,
BSD-3-Clause, BlueOak-1.0.0, plus two that are not plainly permissive:

* `lightningcss` and its platform binaries — MPL-2.0. Used by the build tool to process CSS.
  It is not part of the output, so the MPL's file-level copyleft does not reach ILIOS.
* `caniuse-lite` — CC-BY-4.0 data used by the build tool's browser targeting. Not distributed.

## Other assets

* **Logo** (`assets/logo/ilios-logo.svg`): supplied by the project owner and used unchanged as
  the product identity. It is the owner's work; this review does not assign it a licence. If
  the owner wants the mark protected separately from the code (a common choice for open-source
  projects), a short trademark/branding note should be added.
* **Detection rules** (`crates/ilios-detect/rules/builtin`): written for ILIOS, AGPL-3.0-or-later.
  MITRE ATT&CK technique identifiers are referenced by ID only.
* **Vulnerability data**: ILIOS imports OSV-format advisories that the administrator supplies.
  No advisory database is bundled.

## Optional external services

None is required. LLM providers (OpenAI, Anthropic, Google, OpenRouter) and notification
services (Telegram, Discord, Slack, …) are contacted only if an administrator configures them,
under those services' own terms. Local model servers (Ollama, LM Studio, vLLM, LocalAI) are
supported so that AI features work without any external account.

## Open points

1. Ship the full licence texts with release artifacts, e.g. with `cargo-about` and an npm
   licence collector, and copy `THIRD-PARTY-NOTICES.md` into the release archives and packages
   (the release build scripts do not do this yet). Today the notices file lists component,
   version and licence identifier only.
2. Repeat this review whenever `Cargo.lock` or `package-lock.json` changes materially; adding a
   `cargo-deny` licence allow-list to CI would make that automatic.
3. Decide on a trademark note for the name and logo.
