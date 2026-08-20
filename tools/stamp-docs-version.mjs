#!/usr/bin/env node
/**
 * Stamp (or check) the release version carried by the published API artifacts.
 *
 * B54-DOC-005: Build 54 shipped as v2.1062.0 while the in-product API
 * Documentation page served `docs/openapi-spec.yaml` with `info.version:
 * 2.1011.0` and `docs/API_DOCUMENTATION.md` headed "Version 2.1011.0" — fifty
 * releases behind the application banner, VERSION and package.json. An
 * integrator generating a client from the advertised contract, or diffing it
 * across releases, had no way to tell which build it described.
 *
 * The generator is not the problem: scripts/generate-openapi.ts reads the
 * canonical VERSION file and writes both artifacts, which is why its header
 * claims they "can never drift from reality". The release workflow was — the
 * generator needs a running instance for its route inventory (GET
 * /api/meta/routes), so it is not run on every cut, and the committed
 * artifacts kept whatever version they were last generated with.
 *
 * So the version-bearing lines are stamped from VERSION as part of cutting a
 * release (tools/release-notes.mjs calls this), and CI fails when they drift.
 * This deliberately touches ONLY the version lines: the route content still
 * comes from the generator against a live route table, and rewriting it here
 * from a source scan would publish a less complete contract than the one the
 * server actually serves.
 *
 * Usage:
 *   node tools/stamp-docs-version.mjs           # stamp VERSION into both artifacts
 *   node tools/stamp-docs-version.mjs --check   # exit 1 on drift, change nothing
 */
import { readFileSync, writeFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const check = process.argv.includes("--check");

const VERSION = readFileSync(join(ROOT, "VERSION"), "utf8").trim();
if (!/^\d+\.\d+\.\d+$/.test(VERSION)) {
  console.error(`VERSION is not X.Y.Z: ${VERSION}`);
  process.exit(1);
}

/**
 * Each artifact declares its version on exactly one line, in the shape the
 * generator emits. The patterns are anchored so a `version:` elsewhere in a
 * 700KB spec (a path parameter, a schema property) can never be rewritten —
 * and a pattern that stops matching is reported as an error rather than
 * silently stamping nothing.
 */
const SURFACES = [
  {
    file: join("docs", "openapi-spec.yaml"),
    // `info:` block, first `  version: X.Y.Z` under it (two-space indent).
    pattern: /^(info:\n(?:[ \t]+.*\n)*?[ \t]{2}version:[ \t]+)(\d+\.\d+\.\d+)$/m,
    what: "openapi info.version",
  },
  {
    file: join("docs", "API_DOCUMENTATION.md"),
    pattern: /^(> Version )(\d+\.\d+\.\d+)(?= ·)/m,
    what: "API reference header version",
  },
];

let drifted = 0, missing = 0, stamped = 0;
for (const s of SURFACES) {
  const path = join(ROOT, s.file);
  let raw;
  try { raw = readFileSync(path, "utf8"); }
  catch (e) { console.error(`✗ ${s.file}: cannot read (${e.message})`); missing++; continue; }

  const m = raw.match(s.pattern);
  if (!m) {
    console.error(`✗ ${s.file}: no ${s.what} line found — the generator's output shape changed and this stamper must be updated alongside it`);
    missing++;
    continue;
  }
  const found = m[2];
  if (found === VERSION) { console.log(`✓ ${s.file}: ${s.what} is ${VERSION}`); continue; }
  drifted++;
  if (check) {
    console.error(`✗ ${s.file}: ${s.what} is ${found}, but this build is ${VERSION}`);
    continue;
  }
  writeFileSync(path, raw.replace(s.pattern, `$1${VERSION}`));
  stamped++;
  console.log(`→ ${s.file}: ${s.what} ${found} → ${VERSION}`);
}

if (missing) process.exit(1);
if (check && drifted) {
  console.error(
    `\nPublished API artifacts disagree with VERSION (${VERSION}). Run:\n` +
    `  node tools/stamp-docs-version.mjs\n` +
    `and, when the route surface itself changed, regenerate against a live instance:\n` +
    `  curl -s -b cookies.txt http://localhost:5000/api/meta/routes > inv.json && npx tsx scripts/generate-openapi.ts inv.json`,
  );
  process.exit(1);
}
console.log(check ? `\nAPI artifacts agree with VERSION ${VERSION}.` : `\nStamped ${stamped} file(s) with VERSION ${VERSION}.`);
