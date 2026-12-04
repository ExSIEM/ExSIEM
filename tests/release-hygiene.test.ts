// Release hygiene — the source tree must not carry build-host artifacts.
//
// EX27-004: a shipped source release contained CPython 3.13 __pycache__/*.pyc
// files under art-runner/, deploy/ai-service/ and tools/, and .gitignore had no
// exclusion to stop the next ones. Bytecode caches are interpreter-specific,
// can carry stale implementation state from whatever host last ran the .py
// files, and add provenance/review noise to every release. Nothing generated
// belongs in a source archive.
//
// This walks the real tree rather than trusting `git ls-files`, because the
// release archive is built from the working directory — an untracked-but-
// present cache still ships.
//
// Run:  npx tsx tests/release-hygiene.test.ts
//
//Stump Industries, LLC
import fs from "fs";
import path from "path";

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}

console.log("\n═══ release hygiene ═══\n");

const ROOT = path.join(path.dirname(new URL(import.meta.url).pathname), "..");

// Directories that are not part of a source release and legitimately contain
// generated content. Everything else is walked.
const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "logs", ".exsiem-state", ".cluster-node",
  ".ingest-spool", ".claude",
]);

// Build-host artifacts that must never appear in the tree. Each entry names
// the pattern and why it is banned, so a failure explains itself.
const BANNED: { name: string; why: string; test: (p: string) => boolean }[] = [
  { name: "__pycache__ directory", why: "CPython bytecode cache from whatever host last ran a .py file",
    test: (p) => path.basename(p) === "__pycache__" },
  { name: "Python bytecode (*.pyc/*.pyo/*.pyd)", why: "interpreter-specific generated code, not source",
    test: (p) => /\.py[cod]$/i.test(p) },
  { name: "editor swap file (*.swp/*.swo)", why: "a crashed editor session on a build host",
    test: (p) => /\.sw[po]$/i.test(p) },
  { name: ".DS_Store", why: "macOS Finder metadata",
    test: (p) => path.basename(p) === ".DS_Store" },
];

const offenders: string[] = [];
const walk = (dir: string) => {
  let entries: fs.Dirent[];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    const rel = path.relative(ROOT, full);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      for (const rule of BANNED) {
        if (rule.test(full)) offenders.push(`${rel} (${rule.name}: ${rule.why})`);
      }
      walk(full);
      continue;
    }
    for (const rule of BANNED) {
      if (rule.test(full)) offenders.push(`${rel} (${rule.name}: ${rule.why})`);
    }
  }
};
walk(ROOT);

check("1a no interpreter caches or build-host artifacts in the tree",
  offenders.length === 0, `\n    ${offenders.slice(0, 20).join("\n    ")}`);

// The .gitignore must keep it that way — the caches regenerate the moment
// anyone runs a .py file, and without an exclusion they are one `git add -A`
// from being committed again.
{
  const gitignore = fs.readFileSync(path.join(ROOT, ".gitignore"), "utf8");
  check("2a .gitignore excludes __pycache__/", gitignore.includes("__pycache__/"));
  check("2b .gitignore excludes *.py[cod]", gitignore.includes("*.py[cod]"));
}

// And nothing banned may be TRACKED either — an ignore rule does not evict a
// file that was committed before the rule existed.
{
  let tracked: string[] = [];
  try {
    const { execFileSync } = await import("child_process");
    tracked = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8" })
      .split("\n").filter(Boolean);
  } catch { /* not a git checkout (e.g. an exported archive) — section 1 already covered the tree */ }
  const trackedBad = tracked.filter((f) => BANNED.some((rule) => rule.test(f)));
  check("3a no banned artifact is tracked by git", trackedBad.length === 0, trackedBad.join(", "));
}

// Tracked-but-IGNORED files are the same trap from the other side: the ignore
// rule says "this is not source", git history says "this ships". The one found
// in the wild — .exsiem-state/file-tailer-offsets.json — was runtime state the
// server rewrites on every boot, so every production run dirtied the working
// tree and every release carried one machine's tailer offsets. The two
// allowlisted survivors are deliberate (a template env file with placeholder
// values only, sample data matched by *.log); anything new here is a decision
// someone has to make on purpose. (A third, _a11yrank.mjs, was a one-off
// scratch script and was deleted rather than excused.)
{
  let trackedIgnored: string[] = [];
  try {
    const { execFileSync } = await import("child_process");
    trackedIgnored = execFileSync(
      "git", ["ls-files", "-ci", "--exclude-standard"], { cwd: ROOT, encoding: "utf8" })
      .split("\n").filter(Boolean);
  } catch { /* not a git checkout — nothing to assert */ }
  const KNOWN_INTENTIONAL = new Set([
    "deploy/.env.production",
    "samples/attack-scenario.log",
  ]);
  const surprises = trackedIgnored.filter((f) => !KNOWN_INTENTIONAL.has(f));
  check("3b no tracked file is silently gitignored (runtime state must not ship)",
    surprises.length === 0, surprises.join(", "));
}

// ── 4. The release tool must LABEL the banner it inserts ────────────────────
//
// `parser-count-consistency` requires exactly one README banner labelled
// `Latest (…)`. The tool already demotes the previous one — but it used to
// insert the author's banner verbatim, so a banner written `> **X.Y.Z** — …`
// (the spelling the demotion itself produces, and the obvious one to copy from
// the release above) shipped a README with ZERO Latest labels. main went red
// on "found 0" more than once, and the missing label also strands the NEXT
// release, because the label is the anchor the demotion pass looks for.
//
// This runs the real tool in a throwaway copy of the release surfaces rather
// than re-stating its regexes: a gate that pins a copy of the pattern passes
// happily while the shipped tool does something else, which is exactly how the
// `v`-prefixed banner reached main.
{
  const { execFileSync } = await import("child_process");
  const os = await import("os");
  const sand = fs.mkdtempSync(path.join(os.tmpdir(), "relnotes-"));
  try {
    fs.mkdirSync(path.join(sand, "docs"));
    fs.writeFileSync(path.join(sand, "VERSION"), "9.0.0\n");
    fs.writeFileSync(path.join(sand, "package.json"),
      JSON.stringify({ name: "x", version: "9.0.0" }, null, 2) + "\n");
    fs.writeFileSync(path.join(sand, "package-lock.json"),
      JSON.stringify({ name: "x", version: "9.0.0", lockfileVersion: 3,
        packages: { "": { name: "x", version: "9.0.0" } } }, null, 2) + "\n");
    // …and a SECOND shape that broke: `> **Latest (X.Y.Z):** text`, with the
    // colon inside the bold span. Neither demotion pattern matched it, so the
    // previous release survived as a second "Latest" banner and the build went
    // red on "found 2".
    // A README in the exact shape that broke: a versioned banner, no `Latest`.
    fs.writeFileSync(path.join(sand, "README.md"),
      "# x\n\n**Version 9.0.0** | 1 Log Parsers\n\n" +
      "> **Latest (9.0.0):** prior release body\n\n" +
      "> **8.9.0** — **older.** body\n");
    fs.writeFileSync(path.join(sand, "CHANGELOG.md"),
      "# Changelog\n\n## [9.0.0] - 2026-01-01\n\n- prior\n");
    fs.writeFileSync(path.join(sand, "docs", "openapi-spec.yaml"),
      "info:\n  title: x\n  version: 9.0.0\n");
    fs.writeFileSync(path.join(sand, "docs", "API_DOCUMENTATION.md"),
      "> Version 9.0.0 · generated\n");
    // The Helm chart's appVersion: a literal Helm cannot derive, which sat nine
    // releases behind VERSION until the tool learned to write it.
    fs.mkdirSync(path.join(sand, "deploy", "helm", "exsiem"), { recursive: true });
    fs.writeFileSync(path.join(sand, "deploy", "helm", "exsiem", "Chart.yaml"),
      "apiVersion: v2\nname: exsiem\nversion: 0.1.0\nappVersion: \"9.0.0\"\n");
    // The banner an author naturally writes — versioned, unlabelled.
    fs.writeFileSync(path.join(sand, "banner.md"),
      "> **9.1.0** — **the headline.** body text\n");
    fs.writeFileSync(path.join(sand, "notes.md"), "### Fixed\n- a thing\n");

    let ran = true, err = "";
    try {
      execFileSync(process.execPath,
        [path.join(ROOT, "tools", "release-notes.mjs"),
         "--banner", "banner.md", "--changelog", "notes.md"],
        { cwd: sand, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch (e: any) { ran = false; err = String(e?.stderr ?? e?.message ?? e); }
    check("4a the tool cuts a release from an unlabelled banner", ran, err.slice(0, 300));

    if (ran) {
      const readme = fs.readFileSync(path.join(sand, "README.md"), "utf8");
      const labels = readme.match(/^> \*\*Latest \(/gm) || [];
      check("4b exactly one banner is labelled Latest after the cut",
        labels.length === 1, `found ${labels.length}`);
      check("4c the label names the version just cut, not the previous one",
        /^> \*\*Latest \(9\.1\.0\)\*\* — \*\*the headline\.\*\*/m.test(readme),
        readme.split("\n").find((l) => l.startsWith("> **Latest")) ?? "(no Latest banner)");
      check("4d the previous release is demoted, not left labelled",
        /^> \*\*9\.0\.0\*\*:/m.test(readme),
        readme.split("\n").filter((l) => l.startsWith("> **")).join(" | ").slice(0, 200));
      // The headline text must survive promotion intact — a label rewrite that
      // eats or doubles the bold span corrupts every banner it touches.
      check("4e the banner body is unchanged by the labelling",
        readme.includes("**the headline.** body text")
          && !readme.includes("****the headline"),
        readme.split("\n").find((l) => l.startsWith("> **Latest")) ?? "");
      const chart = fs.readFileSync(path.join(sand, "deploy", "helm", "exsiem", "Chart.yaml"), "utf8");
      check("4f the Helm chart appVersion is stamped with the version just cut",
        /^appVersion: "9\.1\.0"$/m.test(chart) && !/9\.0\.0/.test(chart),
        chart.split("\n").find((l) => l.startsWith("appVersion")) ?? "(no appVersion line)");
    }
  } finally {
    fs.rmSync(sand, { recursive: true, force: true });
  }
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ release hygiene: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ release hygiene: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
