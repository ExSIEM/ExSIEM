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
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "fs";
import { dirname } from "path";
import { archiveReadmeBanners, RELEASE_HISTORY_FILE } from "./lib/readme-banners.mjs";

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

// ── Refuse to cut a version that is not ahead of what already exists ────────
// Four releases in one session were cut at a number main had already taken,
// each needing the bump backed out and re-cut. The tool could not see it: it
// only checked for an exact duplicate in the LOCAL CHANGELOG, which is silent
// when the branch is simply behind.
//
// Two checks, both local and both cheap. `--force` overrides for the rare
// deliberate out-of-order cut.
const cmp = (a, b) => {
  const [A, B] = [a, b].map((v) => v.split(".").map(Number));
  for (let i = 0; i < 3; i++) { if (A[i] !== B[i]) return A[i] < B[i] ? -1 : 1; }
  return 0;
};
const force = args.includes("--force");

// 1. Strictly ahead of the newest entry already in the changelog.
const topEntry = readFileSync("CHANGELOG.md", "utf8").match(/^## \[(\d+\.\d+\.\d+)\]/m)?.[1];
if (topEntry && cmp(next, topEntry) <= 0 && !force) {
  console.error(`refusing to cut ${next}: CHANGELOG.md already has ${topEntry} at the top.`);
  console.error(`  Merge the newer history first, then cut ${topEntry.replace(/(\d+)\.(\d+)\.\d+/, (_, a, b) => `${a}.${Number(b) + 1}.0`)}. Use --force to override.`);
  process.exit(1);
}

// 2. Strictly ahead of whatever the tracked remote branch is on. This is the
//    check that would have caught all four: the branch is behind, so the local
//    CHANGELOG looks fine while the number is already taken upstream.
try {
  const { execFileSync } = await import("child_process");
  const git = (a) => execFileSync("git", a, { encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).trim();
  // Refresh the ref FIRST. The check below is only as good as the last fetch,
  // and the gap that matters is exactly the one this tool sits in: you fetch,
  // you run the suites for several minutes, you cut — and main moved during the
  // suites. Three releases in a row were renumbered for that, each time with a
  // fetch that had been current when it ran. Fetching here makes the check use
  // the state at CUT time instead of at start-of-work time. It is a network
  // call in a build tool, so it is bounded, quiet, and non-fatal: an offline or
  // slow remote falls through to the stale ref, which is still better than no
  // check at all. --force skips it, since the answer will be ignored anyway.
  if (!force) {
    try {
      execFileSync("git", ["fetch", "--quiet", "origin", "main", "master"],
        { timeout: 20000, stdio: "ignore" });
    } catch {
      try {
        execFileSync("git", ["fetch", "--quiet", "origin", "main"], { timeout: 20000, stdio: "ignore" });
      } catch { /* offline, or neither branch exists — fall through to the cached ref */ }
    }
  }
  for (const ref of ["origin/main", "origin/master"]) {
    let remoteVersion;
    try { remoteVersion = git(["show", `${ref}:VERSION`]).trim(); } catch { continue; }
    if (!/^\d+\.\d+\.\d+$/.test(remoteVersion)) continue;
    if (cmp(next, remoteVersion) <= 0 && !force) {
      const [ma, mi] = remoteVersion.split(".");
      console.error(`refusing to cut ${next}: ${ref} is already on ${remoteVersion}.`);
      console.error(`  Someone released while you were working. Merge ${ref}, re-measure, then cut ${ma}.${Number(mi) + 1}.0.`);
      console.error(`  (This ref was refreshed just now, so it reflects the remote at cut time. Use --force to override.)`);
      process.exit(1);
    }
    break;
  }
} catch { /* not a git checkout, or git unavailable — the local check still applies */ }

const bannerRaw = readFileSync(bannerPath, "utf8").trimEnd();
const notes = readFileSync(changelogPath, "utf8").trimEnd();
if (!bannerRaw.startsWith("> ")) { console.error("banner must start with '> ' (a markdown blockquote)"); process.exit(1); }
if (!bannerRaw.includes(next)) { console.error(`banner does not mention ${next}`); process.exit(1); }

// The tool demotes the previous "Latest" a few lines below, but it used to
// insert the author's banner VERBATIM — so a banner written `> **X.Y.Z** — …`
// (the same spelling the demotion produces, and the obvious one to copy from
// the release above) left a README with no "Latest" label at all. That is a
// red `parser-count-consistency` on main — "found 0" — and it also strands the
// next release: the label is the anchor the demotion pass looks for. Owning
// the retirement of the old label and not the creation of the new one is half
// a job; the tool now promotes the banner it was given.
const banner = /^> \*\*Latest \(/.test(bannerRaw)
  ? bannerRaw
  : bannerRaw
      .replace(/^> \*\*v?(\d+\.\d+\.\d+)\*\* — /, "> **Latest ($1)** — ")
      .replace(/^> \*\*v?(\d+\.\d+\.\d+)\*\*(?! — )/, "> **Latest ($1)**");
if (!/^> \*\*Latest \(/.test(banner)) {
  console.error(`banner must name the release as its first bold span, so it can be`);
  console.error(`labelled "Latest (${next})". Write it as:`);
  console.error(`  > **${next}** — **headline.** body…`);
  process.exit(1);
}

// ── Render every file in memory before touching the tree ────────────────────
const out = new Map();
out.set("VERSION", next + "\n");

const pkg = readFileSync("package.json", "utf8");
const pkgFrom = `"version": "${cur}"`;
if (pkg.split(pkgFrom).length - 1 !== 1) { console.error(`package.json: expected exactly one ${pkgFrom}`); process.exit(1); }
out.set("package.json", pkg.replace(pkgFrom, `"version": "${next}"`));

// package-lock.json is a FIFTH version surface, and it drifted: a lock file
// still claiming 2.985.0 while package.json said 2.990.0 makes `npm ci` warn
// about a mismatch, and `npm ci --ignore-scripts` in a clean checkout can fail
// outright depending on npm version. It was last resynced by hand, in its own
// commit, which is precisely the manual step this tool exists to remove. Only
// the root project's two `version` keys move — never a dependency's.
// Stump Industries, LLC
{
  const lockRaw = readFileSync("package-lock.json", "utf8");
  let lock;
  try { lock = JSON.parse(lockRaw); } catch (e) { console.error(`package-lock.json does not parse: ${e.message}`); process.exit(1); }
  lock.version = next;
  if (lock.packages?.[""]) lock.packages[""].version = next;
  out.set("package-lock.json", JSON.stringify(lock, null, 2) + "\n");
}

const readme = readFileSync("README.md", "utf8");
const rmFrom = `**Version ${cur}**`;
if (readme.split(rmFrom).length - 1 !== 1) { console.error(`README.md: expected exactly one ${rmFrom}`); process.exit(1); }
// A banner to anchor on — EITHER a "Latest" one or an already-demoted
// versioned one. This used to demand the "Latest" form specifically, which was
// a stale precondition: the insertion point computed below already accepts
// both, and a release cut by hand (or by a process that writes the banner
// without the label) leaves a README with versioned banners and no "Latest" at
// all. The tool then refused to run on a tree it could handle perfectly well,
// on the one gate — "exactly one Latest banner" — that a missing label makes
// red. Same shape as the `v`-prefix bug this file already carries a note for:
// the tool assumed a README shape the README had drifted from.
const bannerAt = readme.search(/^> \*\*(?:Latest \(|v?\d+\.\d+\.\d+\*\*)/m);
if (bannerAt < 0) { console.error("README.md: no release banner to insert above"); process.exit(1); }
// Demote whatever is currently labelled "Latest" before inserting the new
// banner. This used to be left to the author, and it was forgotten often
// enough — especially when two sessions cut releases close together — that a
// red build from "found 2 Latest banners" became routine. The label means
// exactly one thing, so the tool that creates it is the right place to retire
// the previous one. Both spellings the README has used are handled:
//   > **Latest (X.Y.Z)** — text     and     > **Latest (X.Y.Z) — text**
// The `v` prefix is optional: banners have been written both ways, and a
// pattern that missed one form left two "Latest" banners and a red build.
const readmeDemoted = readme
  .replace(/^> \*\*Latest \(v?(\d+\.\d+\.\d+)\)\*\*/gm, "> **$1**")
  .replace(/^> \*\*Latest \(v?(\d+\.\d+\.\d+)\) — /gm, "> **$1** — **")
  // A THIRD spelling reached main: `> **Latest (2.1158.0):** text`, with the
  // colon inside the bold span. Neither pattern above matches it, so the
  // previous release was never demoted and the next cut left TWO "Latest"
  // banners — the exact red build the demotion pass exists to prevent, and the
  // second time this tool has been caught knowing fewer spellings than the
  // README uses. Handled here rather than by normalising the README, because
  // the README is written by whatever cut the last release and this tool is
  // the thing that has to cope with what it finds.
  .replace(/^> \*\*Latest \(v?(\d+\.\d+\.\d+)\):\*\*/gm, "> **$1**:");
const readmeVersioned = readmeDemoted.replace(rmFrom, `**Version ${next}**`);
// After demotion there is no "Latest" left, so insert above the first versioned
// banner instead. Recomputed on the post-replacement text — an index taken
// before `**Version X**` was substituted would be off by the length change.
const insertAt = readmeVersioned.search(/^> \*\*(?:Latest \(|\d+\.\d+\.\d+\*\*)/m);
if (insertAt < 0) { console.error("README.md: no release banner to insert above"); process.exit(1); }
// The README keeps the banner just inserted and the few releases before it; the
// one this cut pushes past that limit moves to docs/RELEASE_HISTORY.md in the
// same atomic write. Nothing used to take a banner off the front page, so by
// 2.1405.0 it held 972 of them — 1.7 MB — and "Install on Ubuntu" started on
// line 6,432. A tree with no history file yet (a first cut, or the sandbox the
// release-hygiene gate builds) gets one.
{
  const withBanner = readmeVersioned.slice(0, insertAt) + banner + "\n\n" + readmeVersioned.slice(insertAt);
  const historyNow = existsSync(RELEASE_HISTORY_FILE) ? readFileSync(RELEASE_HISTORY_FILE, "utf8") : null;
  let archived;
  try { archived = archiveReadmeBanners(withBanner, historyNow); }
  catch (e) { console.error(`README.md: ${e.message}`); process.exit(1); }
  out.set("README.md", archived.readme);
  if (archived.moved > 0 || historyNow === null) out.set(RELEASE_HISTORY_FILE, archived.history);
}

// The published API artifacts are a SIXTH and SEVENTH version surface, and
// they drifted furthest of all: Build 54 shipped as 2.1062.0 while
// docs/openapi-spec.yaml and docs/API_DOCUMENTATION.md still advertised
// 2.1011.0 — fifty releases of an API contract that named the wrong build
// (B54-DOC-005). They carry only their version line here; the route content
// comes from scripts/generate-openapi.ts run against a live route table, which
// is exactly why they cannot be regenerated at cut time and why they were left
// behind by every release that did not think to touch them. Same rule as the
// other five: written atomically by this tool, not by hand.
//
// The Helm chart's appVersion is the same kind of literal: Helm cannot read
// VERSION at template time, the image tag and the version label default to
// appVersion, and tests/helm-chart.test.ts fails when it disagrees with
// VERSION. It sat nine releases behind (2.1298.0 against 2.1307.0) because
// this tool did not write it and the gate that would have said so had never
// executed on main. Same rule again: written here, never by hand.
for (const { file, pattern, what } of [
  { file: "docs/openapi-spec.yaml", pattern: /^(info:\n(?:[ \t]+.*\n)*?[ \t]{2}version:[ \t]+)(\d+\.\d+\.\d+)$/m, what: "openapi info.version" },
  { file: "docs/API_DOCUMENTATION.md", pattern: /^(> Version )(\d+\.\d+\.\d+)(?= ·)/m, what: "API reference header version" },
  { file: "deploy/helm/exsiem/Chart.yaml", pattern: /^(appVersion:[ \t]+")(\d+\.\d+\.\d+)(?=")/m, what: "Helm chart appVersion" },
]) {
  const raw = readFileSync(file, "utf8");
  if (!pattern.test(raw)) { console.error(`${file}: no ${what} line to stamp — update tools/stamp-docs-version.mjs alongside the generator`); process.exit(1); }
  out.set(file, raw.replace(pattern, `$1${next}`));
}

const changelog = readFileSync("CHANGELOG.md", "utf8");
const clAt = changelog.search(/^## \[/m);
if (clAt < 0) { console.error("CHANGELOG.md: no '## [' entry to insert above"); process.exit(1); }
if (changelog.includes(`## [${next}]`)) { console.error(`CHANGELOG.md already has ${next}`); process.exit(1); }
const head = notes.startsWith("## [") ? notes : `## [${next}] - ${date}\n\n${notes}`;
out.set("CHANGELOG.md", changelog.slice(0, clAt) + head + "\n\n" + changelog.slice(clAt));

for (const [f, content] of out) { mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, content); }
console.log(next);
