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
are regenerated from the dependency graph by `scripts/dev/gen-third-party-notices.ps1`. The full
licence texts are in `THIRD-PARTY-LICENSES.txt`, generated at release time (see "Open points", 1).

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
* **Vulnerability data**: ILIOS imports OSV-format advisories that the administrator supplies or
  lets the server download (off by default). No advisory database is bundled. The sources behind
  the OSV database have licences of their own, mostly CC-BY 4.0, CC0 and MIT; Ubuntu's data is
  CC-BY-SA. Whoever passes the data on has to observe them.

* **Threat lists**: none is bundled or enabled. The server can download lists that the
  administrator sets up; `GET /threat-lists/suggestions` names five with the terms their publishers
  stated on 2026-12-22: Spamhaus DROP (free, credit required), IPsum (Unlicense), blocklist.de (no
  licence named), HaGeZi Threat Intelligence Feeds (GPL-3.0) and MalwareBazaar (terms of use of
  abuse.ch). The administrator decides whether the terms allow the use.

## Optional external services

None is required. LLM providers (OpenAI, Anthropic, Google, OpenRouter) and notification
services (Telegram, Discord, Slack, …) are contacted only if an administrator configures them,
under those services' own terms. Local model servers (Ollama, LM Studio, vLLM, LocalAI) are
supported so that AI features work without any external account.

## Open points

1. Full licence texts with release artifacts — **done in the generator (2026-12-18); packaging verification pending the next release build.**
   `scripts/build/gen-third-party-licenses.mjs` (Node, offline: `cargo tree` / `cargo metadata`
   plus `web/package-lock.json` and the installed `node_modules`) writes
   `THIRD-PARTY-LICENSES.txt`. It uses the same package set as this review (Rust: ilios-server,
   ilios-agent and ilios-plugin, normal + build edges, Windows-gnu and Linux-gnu targets; npm:
   every non-dev entry of the lock file). For every package it gives the name, version and SPDX
   expression, plus the verbatim content of every licence or notice file it ships (LICENSE*,
   *-LICENSE, LICENCE*, COPYING*, NOTICE*, UNLICENSE, COPYRIGHT, `LICENSES/`, Cargo
   `license-file`). Identical texts are printed once, with every package/file they belong to;
   texts that differ in any byte stay separate.

   The release build scripts generate the file at release time. It ships next to `LICENSE` and
   `THIRD-PARTY-NOTICES.md` in:
   - the zip and tar.gz;
   - `/usr/share/doc/<pkg>/` of the deb and rpm packages;
   - both MSIs (`THIRD-PARTY-LICENSES-ilios-<x>.txt`);
   - the Docker image (`/usr/share/doc/ilios-server/`);
   - the GitHub release, as a standalone asset.

   CI checks that it can be generated.

   Current run (Windows): 389 crates and 83 npm packages, 287 distinct texts, about 0.94 MiB.
   Build-script and proc-macro dependencies follow the build host, so a Linux-hosted run adds
   `rustix 1.1.6` and `linux-raw-sys 0.12.1` (391 crates, 290 texts). Every other package and
   text is identical between the two hosts.

   Nine crates publish no licence file in their crates.io package. The generator covers them
   without inventing text, and lists each one with its resolution in PART 3 of the file:
   - (a) The licence texts of a crate from the same repository with the same licence
     expression, marked "text taken from <crate> <version>, same repository":
     - `asn1-rs-impl 0.2.0` uses `asn1-rs 0.7.2`;
     - `tonic-prost 0.14.11` and `tonic-prost-build 0.14.11` use `tonic 0.14.11`;
     - `winapi-x86_64-pc-windows-gnu 0.4.0` uses `winapi 0.3.9`.
   - (b) Where the expression offers plain Apache-2.0 as a choice, Apache-2.0 is elected and the
     canonical Apache License 2.0 text already in the file is referenced, with the crate's
     manifest `authors`:
     - `wasmi`, `wasmi_collections`, `wasmi_core` and `wasmi_ir` (2.0.6, `MIT/Apache-2.0`);
     - `wasmparser 0.228.0` (`Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`).

     The canonical text is picked by content: the complete licence text with only the
     `[yyyy]` placeholder and no filled-in copyright line, shipped by the most packages (94
     today).
   - (c) None remain uncovered.

   Note for review: the (b) entries carry no copyright line of their own, because none is
   published in those crates; the authors' names are given instead. The npm set also includes
   three type-only packages marked `devOptional` (`@types/react`, `@types/react-dom`,
   `csstype`). They are not in the UI bundle, but this review counts them, so the file includes
   them too.2. Repeat this review whenever `Cargo.lock` or `package-lock.json` changes materially; adding a
   `cargo-deny` licence allow-list to CI would make that automatic.
3. Decide on a trademark note for the name and logo.
