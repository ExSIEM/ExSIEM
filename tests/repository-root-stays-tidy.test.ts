/** ExSIEM — release regression test. */
/**
 * The top level of the repository is the first thing a visitor sees, and it
 * had become a drawer: eleven audit and review reports, a dozen one-off
 * test-*.ts harnesses, benchmark and seeding scratch scripts, four
 * hand-run shell suites (one with a hardcoded /home/user/... path) and a
 * Playwright script that read its session cookie from an agent's scratchpad.
 * None of it was product; all of it had arrived one file at a time, because
 * the root is the default place a new file lands.
 *
 * They now live where they belong — reports in docs/audits/, hand-run
 * harnesses in scripts/dev/ — and this gate makes the next one a decision:
 * every tracked top-level entry must be on the list below. A file whose job
 * is to sit at the root (a tool's config, a package manager's lockfile, a
 * document GitHub surfaces there) is added here, with a word on why; anything
 * else goes into a directory.
 *
 * Run: npx tsx tests/repository-root-stays-tidy.test.ts
 */
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const ALLOWED = new Set<string>([
  // Documents GitHub and a first-time reader look for at the root.
  "README.md", "LICENSE", "LICENSING.md", "ULA.md", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md",
  "CHANGELOG.md", "CLAUDE.md", "ARCHITECTURE.md", "DEPLOYMENT.md", "GETTING_STARTED.md",
  "BENCHMARKS.md", // the README headline links it as "the receipts"
  "VERSION",       // written by tools/release-notes.mjs
  // Install / uninstall entry points, and the operator commands the README and
  // docs tell people to run as ./<name> (install.sh also places them in /opt/exsiem).
  "install.sh", "uninstall.sh", "generate_seclogs", "watch_seclogs", "mock_seclogs", "logs_collect",
  // Package manager, build, lint and runtime configuration read from the root.
  "package.json", "package-lock.json", "pnpm-lock.yaml", "pnpm-workspace.yaml",
  "tsconfig.json", "vite.config.ts", "tailwind.config.ts", "postcss.config.js", "components.json",
  "drizzle.config.ts", "eslint.config.js", "ecosystem.config.cjs", ".puppeteerrc.cjs",
  "Dockerfile", "Dockerfile.art-runner",
  "docker-compose.yml", "docker-compose.art-test.yml", "docker-compose.clickhouse-only.yml",
  ".env.example", ".dockerignore", ".gitattributes", ".gitignore", ".gitleaks.toml", ".gitleaksignore",
]);

let tracked: string[] = [];
try {
  tracked = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\n").filter(Boolean);
} catch {
  console.log("  - not a git checkout (an exported archive): nothing to assert");
  process.exit(0);
}

const topFiles = [...new Set(tracked.filter((f) => !f.includes("/")))].sort();
ok(topFiles.length >= 20, `${topFiles.length} tracked top-level files enumerated`);

const stray = topFiles.filter((f) => !ALLOWED.has(f));
ok(stray.length === 0,
  `every top-level file is one whose job is to be at the root${stray.length ? ` — move these into a directory (docs/audits/ for reports, scripts/dev/ for hand-run scripts) or, if they truly belong at the root, add them to ALLOWED with the reason: ${stray.join(", ")}` : ""}`);

// The list must not outlive what it excuses, or it stops meaning anything.
const gone = [...ALLOWED].filter((f) => !topFiles.includes(f)).sort();
ok(gone.length === 0, `the allow-list names nothing that is no longer at the root${gone.length ? `: ${gone.join(", ")}` : ""}`);

// The reports and harnesses that were moved stay moved.
for (const f of ["docs/audits/V17_SECURITY_DEFECT_SWEEP.md", "docs/audits/REVIEW_2026-09_FULL_CODEBASE.md",
                 "scripts/dev/installer_test.sh", "scripts/dev/multi_node_test.sh"]) {
  ok(tracked.includes(f), `${f} is where the README, CI and the tests point`);
}

console.log(`\n  Repository root stays tidy: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
