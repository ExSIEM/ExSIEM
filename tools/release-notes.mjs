#!/usr/bin/env node
// Bump the four version surfaces and prepend the release notes, atomically.
//
// Written after a release shipped BROKEN: an inline script bumped VERSION,
// package.json and the README version line, then aborted on a percent sign in
// the notes body before writing the banner or the CHANGELOG entry — leaving
// three surfaces claiming a version with no notes behind it, and a commit
// message naming a different version again.
//
// Two rules follow from that, and this tool enforces both:
//   1. Notes come from FILES. No format strings, no interpolation, no escaping
//      — a body containing %, backticks or ${} is just bytes.
//   2. Every file is validated and rendered in memory FIRST, and only written
//      once all of them are ready. A failure leaves the tree untouched.
//
// Usage: node tools/release-notes.mjs --banner <file> --changelog <file>
//                                     [--version X.Y.Z] [--date YYYY-MM-DD]
// Default version is a minor bump of VERSION. Prints the version it wrote.
import { readFileSync, writeFileSync } from "fs";

const args = process.argv.slice(2);
const arg = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const bannerPath = arg("--banner"), changelogPath = arg("--changelog");
if (!bannerPath || !changelogPath) {
  console.error("usage: release-notes.mjs --banner <file> --changelog <file> [--version X.Y.Z] [--date YYYY-MM-DD]");
  process.exit(2);
}

const cur = readFileSync("VERSION", "utf8").trim();
if (!/^\d+\.\d+\.\d+$/.test(cur)) { console.error(`VERSION is not X.Y.Z: ${cur}`); process.exit(1); }
const [maj, min] = cur.split(".");
const next = arg("--version") ?? `${maj}.${Number(min) + 1}.0`;
if (!/^\d+\.\d+\.\d+$/.test(next)) { console.error(`--version is not X.Y.Z: ${next}`); process.exit(1); }
const date = arg("--date") ?? new Date().toISOString().slice(0, 10);

const banner = readFileSync(bannerPath, "utf8").trimEnd();
const notes = readFileSync(changelogPath, "utf8").trimEnd();
if (!banner.startsWith("> ")) { console.error("banner must start with '> ' (a markdown blockquote)"); process.exit(1); }
if (!banner.includes(next)) { console.error(`banner does not mention ${next}`); process.exit(1); }

// ── Render every file in memory before touching the tree ────────────────────
const out = new Map();
out.set("VERSION", next + "\n");

const pkg = readFileSync("package.json", "utf8");
const pkgFrom = `"version": "${cur}"`;
if (pkg.split(pkgFrom).length - 1 !== 1) { console.error(`package.json: expected exactly one ${pkgFrom}`); process.exit(1); }
out.set("package.json", pkg.replace(pkgFrom, `"version": "${next}"`));

const readme = readFileSync("README.md", "utf8");
const rmFrom = `**Version ${cur}**`;
if (readme.split(rmFrom).length - 1 !== 1) { console.error(`README.md: expected exactly one ${rmFrom}`); process.exit(1); }
const bannerAt = readme.search(/^> \*\*Latest \(/m);
if (bannerAt < 0) { console.error("README.md: no '> **Latest (' banner to insert above"); process.exit(1); }
const readmeVersioned = readme.replace(rmFrom, `**Version ${next}**`);
const at = readmeVersioned.search(/^> \*\*Latest \(/m);
out.set("README.md", readmeVersioned.slice(0, at) + banner + "\n\n" + readmeVersioned.slice(at));

const changelog = readFileSync("CHANGELOG.md", "utf8");
const clAt = changelog.search(/^## \[/m);
if (clAt < 0) { console.error("CHANGELOG.md: no '## [' entry to insert above"); process.exit(1); }
if (changelog.includes(`## [${next}]`)) { console.error(`CHANGELOG.md already has ${next}`); process.exit(1); }
const head = notes.startsWith("## [") ? notes : `## [${next}] - ${date}\n\n${notes}`;
out.set("CHANGELOG.md", changelog.slice(0, clAt) + head + "\n\n" + changelog.slice(clAt));

for (const [f, content] of out) writeFileSync(f, content);
console.log(next);
