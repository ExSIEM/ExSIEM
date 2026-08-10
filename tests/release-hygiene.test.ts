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
// tree and every release carried one machine's tailer offsets. The three
// allowlisted survivors are deliberate (a template env file with placeholder
// values only, sample data matched by *.log, a root tool matched by a
// leading-underscore rule); anything new here is a decision someone has to
// make on purpose.
{
  let trackedIgnored: string[] = [];
  try {
    const { execFileSync } = await import("child_process");
    trackedIgnored = execFileSync(
      "git", ["ls-files", "-ci", "--exclude-standard"], { cwd: ROOT, encoding: "utf8" })
      .split("\n").filter(Boolean);
  } catch { /* not a git checkout — nothing to assert */ }
  const KNOWN_INTENTIONAL = new Set([
    "_a11yrank.mjs",
    "deploy/.env.production",
    "samples/attack-scenario.log",
  ]);
  const surprises = trackedIgnored.filter((f) => !KNOWN_INTENTIONAL.has(f));
  check("3b no tracked file is silently gitignored (runtime state must not ship)",
    surprises.length === 0, surprises.join(", "));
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
