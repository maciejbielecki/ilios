#!/usr/bin/env node
// Generates THIRD-PARTY-LICENSES.txt: the verbatim licence and notice files of every third-party
// package that is distributed in ILIOS binaries and in the bundled web UI.
//
//   node scripts/build/gen-third-party-licenses.mjs --out <file> [--web <dir>] [--check]
//   --web: directory with package-lock.json and an installed node_modules (default: <repo>/web;
//          the release builds pass their npm ci copy in dist/.work).
//
// Package set (same method as docs/legal/LICENSE_REVIEW.md and scripts/dev/gen-third-party-notices.ps1):
//   Rust: `cargo tree -p ilios-server -p ilios-agent -p ilios-plugin -e normal,build` for
//         x86_64-pc-windows-gnu and x86_64-unknown-linux-gnu, merged, workspace members excluded.
//         Sources come from `cargo metadata` (manifest_path of each package; the cargo registry).
//   npm:  every entry of web/package-lock.json that is not marked "dev" (the bundled UI set),
//         read from web/node_modules (run `npm ci` in web/ first).
// For each package: name, version, SPDX expression and the verbatim content of every licence /
// notice file it ships (LICENSE*, *-LICENSE, LICENCE*, COPYING*, NOTICE*, UNLICENSE*, COPYRIGHT*, files in a
// LICENSES/ directory, and Cargo's `license-file`). Identical texts (same SHA-256 after CRLF -> LF)
// are printed once with the list of packages they belong to; texts that differ in any byte (for
// example in a copyright line) are kept separate.
//
// A crate whose published sources contain no licence file is resolved, in this order, and never
// with invented text:
//   (a) same repository: another crate of the shipped set with the same `repository` (normalised)
//       and the same SPDX expression ships licence files -> those texts, marked "text taken from
//       <crate> <version>, same repository";
//   (b) Apache-2.0 election: the expression is a pure OR-choice that includes plain Apache-2.0 ->
//       Apache-2.0 is elected and the canonical Apache License 2.0 text already in this file is
//       referenced (identified by content: the most frequently shipped text that is the complete
//       licence and carries no filled-in copyright line), with the crate's `authors`;
//   (c) otherwise it stays listed as not covered.
// PART 3 lists every package that ships no licence file and how (or whether) it was covered.
//
// Offline only: cargo runs with --offline, nothing is downloaded. The script fails (exit 1) when a
// package's sources cannot be found. Output is deterministic (sorted, LF, no timestamps), so runs
// on Windows and Linux with the same lock files give identical files.
// --check: generate in memory and fail if --out differs (or is missing).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const out = opt("--out");
const check = args.includes("--check");
if (!out || args.includes("-h") || args.includes("--help")) {
  console.error("usage: node scripts/build/gen-third-party-licenses.mjs --out <file> [--web <dir>] [--check]");
  process.exit(2);
}
const die = (m) => { console.error(`gen-third-party-licenses: error: ${m}`); process.exit(1); };

const TARGETS = ["x86_64-pc-windows-gnu", "x86_64-unknown-linux-gnu"];
const ROOTS = ["ilios-server", "ilios-agent", "ilios-plugin"];
// Matches LICENSE, LICENSE-MIT, MIT-LICENSE, Apache-LICENSE, license.md, COPYING, NOTICE, UNLICENSE, COPYRIGHT ...
const LICENCE_FILE = /(^|[-._])(licen[cs]e|copying|notice|unlicense|copyright)([-._]|$)/i;
const NOT_LICENCE = /\.(rs|[cm]?js|ts|json|map|toml|ya?ml|html|css|lock)$/i;

function cargo(argv) {
  try {
    return execFileSync("cargo", argv, { cwd: repo, encoding: "utf8", maxBuffer: 256 << 20, stdio: ["ignore", "pipe", "pipe"] });
  } catch (e) {
    die(`cargo ${argv.join(" ")} failed (sources missing from the local cargo registry? this script never downloads):\n${e.stderr || e.message}`);
  }
}

// ---------------------------------------------------------------- Rust package set
const rustSet = new Map(); // "name@version" -> { name, version }
for (const t of TARGETS) {
  const txt = cargo(["tree", "--offline", "--locked", ...ROOTS.flatMap((r) => ["-p", r]), "--target", t,
    "-e", "normal,build", "--prefix", "none", "--format", "{p}"]);
  for (const line of txt.split(/\r?\n/)) {
    if (!line || / \(\*\)$/.test(line)) continue;
    const m = /^(\S+) v(\S+)((?: \([^)]*\))*)$/.exec(line.trim());
    if (!m) continue;
    if (/[\\/]/.test(m[3])) continue; // workspace members: "name v0.1.0 (F:\...)"
    rustSet.set(`${m[1]}@${m[2]}`, { name: m[1], version: m[2] });
  }
}
if (rustSet.size === 0) die("cargo tree returned no packages");
const meta = JSON.parse(cargo(["metadata", "--offline", "--locked", "--format-version", "1"]));
const metaByKey = new Map();
for (const p of meta.packages) metaByKey.set(`${p.name}@${p.version}`, p);

const packages = [];
for (const key of rustSet.keys()) {
  const p = metaByKey.get(key);
  if (!p) die(`${key}: not in cargo metadata`);
  const dir = path.dirname(p.manifest_path);
  if (!fs.existsSync(p.manifest_path)) die(`${key}: sources not found at ${dir}`);
  const files = licenceFiles(dir);
  if (p.license_file) {
    const lf = path.resolve(dir, p.license_file);
    if (!fs.existsSync(lf)) die(`${key}: license-file ${p.license_file} not found in ${dir}`);
    files.add(lf);
  }
  packages.push({ eco: "crate", name: p.name, version: p.version,
    spdx: p.license || (p.license_file ? `see ${p.license_file}` : "(none declared)"),
    repo: p.repository || "", authors: p.authors || [], dir, files: [...files] });
}

// ---------------------------------------------------------------- npm package set (bundled UI)
const webDir = path.resolve(opt("--web") || path.join(repo, "web"));
const lock = JSON.parse(fs.readFileSync(path.join(webDir, "package-lock.json"), "utf8"));
let npmCount = 0;
for (const [k, v] of Object.entries(lock.packages || {})) {
  if (!k || v.dev) continue;
  npmCount++;
  const dir = path.join(webDir, ...k.split("/"));
  const pj = path.join(dir, "package.json");
  if (!fs.existsSync(pj)) die(`npm ${k}@${v.version}: not installed at ${dir} (run "npm ci" in web/ first)`);
  const pkg = JSON.parse(fs.readFileSync(pj, "utf8"));
  if (pkg.version !== v.version) die(`npm ${k}: installed ${pkg.version}, lock file says ${v.version} (run "npm ci" in web/)`);
  const repoField = typeof pkg.repository === "string" ? pkg.repository : (pkg.repository && pkg.repository.url) || "";
  packages.push({ eco: "npm", name: k.replace(/^.*node_modules\//, ""), version: v.version,
    spdx: v.license || (typeof pkg.license === "string" ? pkg.license : "") || "(none declared)",
    repo: repoField, dir, files: [...licenceFiles(dir)] });
}

function licenceFiles(dir) {
  const found = new Set();
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isFile() && LICENCE_FILE.test(e.name) && !NOT_LICENCE.test(e.name)) found.add(full);
    else if (e.isDirectory() && /^licen[cs]es?$/i.test(e.name)) {
      for (const f of fs.readdirSync(full, { withFileTypes: true })) if (f.isFile()) found.add(path.join(full, f.name));
    }
  }
  return found;
}

// ---------------------------------------------------------------- texts, de-duplicated by hash
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
packages.sort((a, b) => cmp(a.eco, b.eco) || cmp(a.name, b.name) || cmp(a.version, b.version));
const texts = new Map(); // sha -> { id, body, users: [] }
const withoutFiles = [];
for (const p of packages) {
  p.refs = [];
  const rel = p.files.map((f) => ({ f, r: path.relative(p.dir, f).split(path.sep).join("/") })).sort((a, b) => cmp(a.r, b.r));
  for (const { f, r } of rel) {
    let body = fs.readFileSync(f, "utf8").replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
    if (!body.endsWith("\n")) body += "\n";
    const sha = createHash("sha256").update(body).digest("hex");
    if (!texts.has(sha)) texts.set(sha, { id: `T${String(texts.size + 1).padStart(4, "0")}`, sha, body, users: [] });
    const t = texts.get(sha);
    t.users.push(`${p.name} ${p.version} (${r})`);
    p.refs.push(`${t.id} ${r}`);
  }
  if (rel.length === 0) withoutFiles.push(p);
}

// ---------------------------------------------------------------- packages without own licence files
const normRepo = (r) => (r || "").trim().toLowerCase().replace(/^git\+/, "").replace(/^http:/, "https:")
  .replace(/^(https:\/\/(?:www\.)?github\.com\/[^/]+\/[^/#?]+).*$/, "$1").replace(/\.git$/, "").replace(/\/+$/, "");
const normSpdx = (s) => (s || "").replace(/\s*\/\s*/g, " OR ").replace(/\s+/g, " ").trim();
// Alternatives of a pure OR-expression (null when it contains AND or parentheses).
const orChoices = (s) => { const n = normSpdx(s); return /\(|\)|\bAND\b/.test(n) ? null : n.split(/ OR /); };

// The canonical Apache License 2.0 text: complete (TERMS ... END OF TERMS AND CONDITIONS), no
// filled-in copyright line (only the appendix placeholder may be present), most packages using it.
const isCanonicalApache = (b) => /Apache License\s*\n\s*Version 2\.0, January 2004/.test(b)
  && /END OF TERMS AND CONDITIONS/.test(b)
  && !b.split("\n").some((l) => /\bcopyright\b/i.test(l) && /(\d{4}|\(c\)|©)/i.test(l) && !/\[yyyy\]/.test(l));
const apache = [...texts.values()].filter((t) => isCanonicalApache(t.body))
  .sort((a, b) => b.users.length - a.users.length || cmp(a.id, b.id))[0];

const covered = new Map(); // package -> "a" | "b"
for (const p of withoutFiles) {
  if (p.eco !== "crate") continue;
  // (a) same repository, same licence expression, own licence files
  const donor = packages
    .filter((q) => q !== p && q.eco === "crate" && q.files.length > 0 && normRepo(q.repo) && normRepo(q.repo) === normRepo(p.repo)
      && normSpdx(q.spdx) === normSpdx(p.spdx))
    .sort((x, y) => (x.version === p.version ? 0 : 1) - (y.version === p.version ? 0 : 1) || cmp(x.name, y.name) || cmp(x.version, y.version))[0];
  if (donor) {
    p.refs = donor.refs.map((r) => `${r}   (text taken from ${donor.name} ${donor.version}, same repository)`);
    for (const r of donor.refs) {
      const t = [...texts.values()].find((x) => x.id === r.split(" ")[0]);
      t.users.push(`${p.name} ${p.version} (no own file: text of ${donor.name} ${donor.version}, same repository)`);
    }
    p.resolution = `(a) texts taken from ${donor.name} ${donor.version}, same repository (${normRepo(p.repo)})`;
    covered.set(p, "a");
    continue;
  }
  // (b) Apache-2.0 offered as one alternative -> elect it, reference the canonical text
  const choices = orChoices(p.spdx);
  if (apache && choices && choices.includes("Apache-2.0")) {
    const who = p.authors.length ? p.authors.join(", ") : "(no authors in the manifest)";
    p.refs = [`${apache.id} (Apache-2.0 elected from "${p.spdx}"; canonical Apache License 2.0 text; authors: ${who})`];
    apache.users.push(`${p.name} ${p.version} (no own file: Apache-2.0 elected; authors: ${who})`);
    p.resolution = `(b) Apache-2.0 elected from "${p.spdx}"; canonical text ${apache.id}; authors: ${who}`;
    covered.set(p, "b");
    continue;
  }
  p.resolution = "(c) NOT COVERED - no licence text shipped for this package";
}
for (const p of withoutFiles) if (!p.resolution) p.resolution = "(c) NOT COVERED - no licence text shipped for this package";
const uncovered = withoutFiles.filter((p) => !covered.has(p));

const ver = (meta.packages.find((p) => p.name === "ilios-server") || {}).version || "unknown";
const rustN = packages.filter((p) => p.eco === "crate").length;
const L = [];
const rule = "=".repeat(78);
L.push("THIRD-PARTY LICENSES - ILIOS " + ver, "",
  "ILIOS itself is licensed under AGPL-3.0-or-later (see LICENSE). The ILIOS binaries and the",
  "bundled web UI contain the third-party packages listed below. This file reproduces the licence",
  "and notice files that each package ships, verbatim (line endings normalised to LF). Identical",
  "texts are printed once and list every package/file they belong to; texts that differ in any",
  "way, including copyright lines, are printed separately. THIRD-PARTY-NOTICES.md gives the same",
  "package list as a table.",
  "",
  `Generated by scripts/build/gen-third-party-licenses.mjs from Cargo.lock / cargo metadata`,
  `(ilios-server, ilios-agent, ilios-plugin; normal + build dependencies; ${TARGETS.join(", ")})`,
  "and web/package-lock.json (packages bundled into the web UI). Build-script and proc-macro",
  "dependencies are resolved by cargo for the build host, so a file generated on Linux can list a",
  "few more crates than one generated on Windows. Do not edit by hand.",
  "",
  `Rust crates: ${rustN}   npm packages: ${npmCount}   distinct licence texts: ${texts.size}`,
  "", rule, "PART 1 - PACKAGES", rule, "");
for (const p of packages) {
  L.push(`${p.eco === "crate" ? "crate" : "npm  "} ${p.name} ${p.version}`, `      licence: ${p.spdx}`);
  if (p.refs.length) for (const r of p.refs) L.push(`      text:    ${r}`);
  else L.push("      text:    NONE - not covered, see PART 3");
  L.push("");
}
L.push(rule, "PART 2 - LICENCE AND NOTICE TEXTS", rule, "");
for (const t of texts.values()) {
  L.push("-".repeat(78), `${t.id}  sha256:${t.sha}`, "Applies to:");
  for (const u of t.users) L.push(`  ${u}`);
  L.push("-".repeat(78), "", t.body.replace(/\n$/, ""), "");
}
L.push(rule, "PART 3 - PACKAGES THAT SHIP NO LICENCE FILE", rule, "",
  "These packages declare a licence in their metadata but their published sources contain no",
  "licence or notice file. Each is covered (a) by the texts of a crate from the same repository",
  "with the same licence expression, or (b) by electing Apache-2.0 where the expression offers it",
  "and referencing the canonical Apache License 2.0 text above; (c) marks packages that remain",
  "uncovered. No text has been invented.", "",
  `Canonical Apache License 2.0 text used for (b): ${apache ? `${apache.id} (shipped by ${apache.users.filter((u) => !u.includes("no own file")).length} packages)` : "none found"}`, "");
if (withoutFiles.length === 0) L.push("(none)");
for (const p of withoutFiles) {
  L.push(`${p.eco === "crate" ? "crate" : "npm  "} ${p.name} ${p.version}  licence: ${p.spdx}  repository: ${p.repo || "(none given)"}`, `      ${p.resolution}`);
}
L.push("");
const content = L.join("\n");

const summary = `rust crates ${rustN}, npm packages ${npmCount}, distinct texts ${texts.size}, without own licence files ${withoutFiles.length} (a ${[...covered.values()].filter((v) => v === "a").length}, b ${[...covered.values()].filter((v) => v === "b").length}, not covered ${uncovered.length}), ${Buffer.byteLength(content)} bytes`;
if (check) {
  const cur = fs.existsSync(out) ? fs.readFileSync(out, "utf8") : null;
  if (cur !== content) die(`${out} is missing or out of date (${summary})`);
  console.log(`up to date: ${out} (${summary})`);
} else {
  fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  fs.writeFileSync(out, content);
  console.log(`wrote ${out}: ${summary}`);
  if (apache) console.log(`  canonical Apache-2.0 text: ${apache.id} sha256:${apache.sha.slice(0, 16)}...`);
  for (const p of withoutFiles) console.log(`  no own licence file: ${p.eco} ${p.name} ${p.version}: ${p.resolution}`);
}
