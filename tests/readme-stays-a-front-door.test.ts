/** ExSIEM — release regression test. */
/**
 * README.md keeps the latest release banner and the few before it; the rest are
 * in docs/RELEASE_HISTORY.md.
 *
 * Every release put a banner on the README and nothing took one off. At
 * 2.1405.0 it held 972 banner blocks — 1.7 MB of a 2.1 MB file — and "Install
 * on Ubuntu" began on line 6,432, under the note for every build since 2.1.0.
 *
 * Three things are checked, each against the real thing rather than a copy:
 *   1. the README in this tree is within the limit;
 *   2. the real release tool, run in a scratch tree that is AT the limit, moves
 *      the oldest banner to the history file in the same cut — byte for byte —
 *      and a second cut files above the first;
 *   3. the archive function loses nothing on the shapes main has carried
 *      (continuation paragraphs, a banner above "Latest", an emptied <details>).
 *
 * Run: npx tsx tests/readme-stays-a-front-door.test.ts
 */
import fs from "fs";
import os from "os";
import path from "path";
import { execFileSync } from "child_process";
import { fileURLToPath } from "url";
// @ts-ignore — plain ESM helper shared with the release tool
import { archiveReadmeBanners, findBanners, README_BANNERS_KEPT, RELEASE_HISTORY_FILE, HISTORY_POINTER_MARKER } from "../tools/lib/readme-banners.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0;
const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`); }
}

// ── 1. This tree ────────────────────────────────────────────────────────────
{
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  const { banners } = findBanners(readme);
  check(`1a README.md holds at most ${README_BANNERS_KEPT} release banners`,
    banners.length <= README_BANNERS_KEPT,
    `found ${banners.length} — run: node tools/archive-readme-banners.mjs`);
  check("1b README.md points at the release history", readme.includes(HISTORY_POINTER_MARKER) && readme.includes(`](${RELEASE_HISTORY_FILE})`));
  const historyPath = path.join(ROOT, RELEASE_HISTORY_FILE);
  check(`1c ${RELEASE_HISTORY_FILE} exists`, fs.existsSync(historyPath));
  if (fs.existsSync(historyPath)) {
    const history = fs.readFileSync(historyPath, "utf8");
    const kept = banners.map((b: any) => findBanners(readme).lines.slice(b.start, b.end).join("\n"));
    check("1d no banner is on the front page and in the history at once",
      kept.every((t: string) => !history.includes(t)));
  }
  // The headings a new reader needs come before the engineering log, not after it.
  const lines = readme.split("\n");
  const installAt = lines.findIndex((l) => l.startsWith("## Install on Ubuntu"));
  check("1e 'Install on Ubuntu' is reachable — within the first 1,000 lines",
    installAt >= 0 && installAt < 1000, `line ${installAt + 1}`);
}

// ── 2. The real release tool, at the limit ──────────────────────────────────
{
  const sand = fs.mkdtempSync(path.join(os.tmpdir(), "frontdoor-"));
  try {
    const w = (rel: string, content: string) => {
      fs.mkdirSync(path.dirname(path.join(sand, rel)), { recursive: true });
      fs.writeFileSync(path.join(sand, rel), content);
    };
    w("VERSION", "9.0.0\n");
    w("package.json", JSON.stringify({ name: "x", version: "9.0.0" }, null, 2) + "\n");
    w("package-lock.json", JSON.stringify({ name: "x", version: "9.0.0", lockfileVersion: 3, packages: { "": { name: "x", version: "9.0.0" } } }, null, 2) + "\n");
    w("CHANGELOG.md", "# Changelog\n\n## [9.0.0] - 2026-01-01\n\n- prior\n");
    w("docs/openapi-spec.yaml", "info:\n  title: x\n  version: 9.0.0\n");
    w("docs/API_DOCUMENTATION.md", "> Version 9.0.0 · generated\n");
    w("deploy/helm/exsiem/Chart.yaml", "apiVersion: v2\nname: exsiem\nversion: 0.1.0\nappVersion: \"9.0.0\"\n");
    // Exactly at the limit: Latest plus KEPT-1 older, the oldest with a
    // continuation paragraph and characters a careless rewrite would mangle.
    const older: string[] = [];
    for (let i = 1; i < README_BANNERS_KEPT - 1; i++) older.push(`> **8.${9 - i}.0** — **older ${i}.** body`);
    const oldest = "> **8.0.0** — **the oldest.** 100% of `${x}` & a \\backslash\n> second line\n\n> a continuation paragraph that names no release";
    w("README.md",
      "# x\n\n**Version 9.0.0** | 1 Log Parsers\n\n## Quick Start\n\n" +
      "> **Latest (9.0.0)** — **prior.** body\n\n" + older.join("\n\n") + "\n\n" + oldest + "\n\n" +
      "## Install on Ubuntu\n\nsteps\n");
    w("banner.md", "> **9.1.0** — **first cut.** body\n");
    w("notes.md", "### Fixed\n- a thing\n");
    const cut = () => execFileSync(process.execPath,
      [path.join(ROOT, "tools", "release-notes.mjs"), "--banner", "banner.md", "--changelog", "notes.md"],
      { cwd: sand, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

    let ran = true, err = "";
    try { cut(); } catch (e: any) { ran = false; err = String(e?.stderr ?? e?.message ?? e); }
    check("2a the tool cuts a release from a README at the limit", ran, err.slice(0, 300));
    if (ran) {
      const readme = fs.readFileSync(path.join(sand, "README.md"), "utf8");
      const historyFile = path.join(sand, RELEASE_HISTORY_FILE);
      check("2b the README still holds exactly the kept number of banners",
        findBanners(readme).banners.length === README_BANNERS_KEPT, `found ${findBanners(readme).banners.length}`);
      check("2c the new banner is on the front page, labelled Latest", /^> \*\*Latest \(9\.1\.0\)\*\* — \*\*first cut\.\*\*/m.test(readme));
      check("2d the oldest banner has left the README", !readme.includes("the oldest.") && !readme.includes("a continuation paragraph"));
      check("2e the history file was created by the cut", fs.existsSync(historyFile));
      const history = fs.existsSync(historyFile) ? fs.readFileSync(historyFile, "utf8") : "";
      check("2f the oldest banner is in the history byte for byte, continuation included", history.includes(oldest),
        history.slice(-300));
      check("2g the README names the history file", readme.includes(HISTORY_POINTER_MARKER));
      check("2h content after the banners is untouched", readme.includes("## Install on Ubuntu\n\nsteps\n"));

      // A second cut: its overflow goes ABOVE what the first one filed.
      fs.writeFileSync(path.join(sand, "banner.md"), "> **9.2.0** — **second cut.** body\n");
      let ran2 = true, err2 = "";
      try { cut(); } catch (e: any) { ran2 = false; err2 = String(e?.stderr ?? e?.message ?? e); }
      check("2i a second cut succeeds", ran2, err2.slice(0, 300));
      if (ran2) {
        const readme2 = fs.readFileSync(path.join(sand, "README.md"), "utf8");
        const history2 = fs.readFileSync(historyFile, "utf8");
        const newer = history2.indexOf(`> **8.${9 - (README_BANNERS_KEPT - 2)}.0**`);
        const olderAt = history2.indexOf("> **8.0.0**");
        check("2j the second overflow is filed above the first (most recent first)",
          newer >= 0 && olderAt >= 0 && newer < olderAt, `newer@${newer} older@${olderAt}`);
        check("2k still exactly the kept number on the front page",
          findBanners(readme2).banners.length === README_BANNERS_KEPT);
        check("2l exactly one pointer line, not one per cut",
          readme2.split(HISTORY_POINTER_MARKER).length - 1 === 1);
        check("2m exactly one Latest label", (readme2.match(/^> \*\*Latest \(/gm) || []).length === 1);
      }
    }
  } finally {
    fs.rmSync(sand, { recursive: true, force: true });
  }
}

// ── 3. The archive function on the shapes main has carried ──────────────────
{
  const pinned = "> **v2.904.0 — pinned above.** body";
  const inBox = "> **(2.583.0) — inside the box.** body\n> more";
  const readme =
    "# x\n\n> **No license key needed.** not a release banner\n\n" +
    pinned + "\n\n> **Latest (3.0.0)** — **now.** body\n\n> **2.9.0** — **kept.** body\n\n" +
    "<details>\n<summary><b>archive</b></summary>\n\n" + inBox + "\n\n</details>\n\n" +
    "Product description paragraph.\n\n> **Note:** an ordinary callout further down\n";
  const r = archiveReadmeBanners(readme, null, 2);
  check("3a a banner pinned above Latest moves; Latest and the next one stay", r.moved === 2 && r.kept === 2, `moved ${r.moved} kept ${r.kept}`);
  check("3b both moved banners are in the history verbatim", r.history.includes(pinned) && r.history.includes(inBox));
  check("3c the emptied <details> wrapper is removed", !r.readme.includes("<details>") && !r.readme.includes("</details>"));
  check("3d blockquotes that name no release are left alone",
    r.readme.includes("> **No license key needed.** not a release banner") && r.readme.includes("> **Note:** an ordinary callout further down"));
  check("3e the paragraph after the archive survives", r.readme.includes("Product description paragraph."));
  const again = archiveReadmeBanners(r.readme, r.history, 2);
  check("3f running it again changes nothing", again.moved === 0 && again.readme === r.readme && again.history === r.history);
  const lone = "# x\n\n<details>\n<summary>kept</summary>\n\nreal content\n\n</details>\n\n> **Latest (1.0.0)** — a\n";
  check("3g a <details> with content of its own is not removed", archiveReadmeBanners(lone, null, 2).readme.includes("real content\n\n</details>"));
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) { console.log(`✓ readme stays a front door: ${passed} assertions passed`); process.exit(0); }
console.log(`✗ ${failures.length} failed: ${failures.join("; ")}`);
process.exit(1);
