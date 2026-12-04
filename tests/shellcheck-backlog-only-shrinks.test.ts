/** ExSIEM — release regression test. */
/**
 * The ShellCheck info/style backlog in the shipped shell scripts only shrinks.
 *
 * CI's shell-scripts job runs ShellCheck at severity=warning, so everything
 * below it — info and style — was invisible: Assessment 110 counted ~130 such
 * notes. Most are deliberate (single-quoted `$` in grep patterns and nginx
 * variables, `A && B || true` best-effort idioms, functions called through a
 * trap), but the class hides real defects too. One was in install.sh: a
 * Markdown-style `echo` in backticks inside the unquoted heredoc that writes
 * exsiem-update.service, so the installer RAN `echo` and the unit's comment
 * came out as "end in , so a failed update…" (SC2006). It is escaped now; the
 * uninstaller's PM2 report no longer word-splits through `$(echo $ids)`
 * (SC2086/SC2116), and tools/soak-test.sh quotes its /proc path (SC2086).
 *
 * WHAT THIS GATE DOES. Runs ShellCheck 0.9.0 (the version CI pins) at
 * severity=style over the same file set CI checks and compares the count per
 * file and code with tests/fixtures/shellcheck-backlog-baseline.json:
 *   * a count above the baseline — or any note in a file the baseline does not
 *     list — fails: fix it, or disable it on that line with a reason;
 *   * a count below the baseline fails until `--write` lowers it, so the list
 *     cannot outlive what it excuses; `--write` never raises a count.
 * Without ShellCheck 0.9.0 it says so and checks nothing (counts are
 * version-specific: 0.10.0 adds SC2319 notes).
 *
 * Run: npx tsx tests/shellcheck-backlog-only-shrinks.test.ts [--write]
 */
import { readFileSync, writeFileSync, existsSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { spawnSync } from "child_process";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(ROOT, "tests/fixtures/shellcheck-backlog-baseline.json");
const write = process.argv.includes("--write");
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const base = JSON.parse(readFileSync(BASELINE, "utf8")) as { _comment: string; counts: Record<string, Record<string, number>> };

const ver = spawnSync("shellcheck", ["--version"], { encoding: "utf8" });
const version = /version:\s*(\S+)/.exec(ver.stdout || "")?.[1];
if (ver.status !== 0 || version !== "0.9.0") {
  console.log(`  - ShellCheck 0.9.0 not available here (${version ?? "not installed"}): the backlog was not checked. CI's shell-scripts job installs the pinned 0.9.0.`);
  process.exit(0);
}

// The file set CI's ShellCheck step reads; without git (a scratch copy), the baseline's.
const named = ["install.sh", "uninstall.sh", "watch_seclogs", "logs_collect", "generate_seclogs", "mock_seclogs", "scripts/dev/installer_test.sh"];
const ls = spawnSync("git", ["ls-files", "*.sh", ...named], { cwd: ROOT, encoding: "utf8" });
const files = (ls.status === 0 && ls.stdout.trim() ? ls.stdout.trim().split("\n") : Object.keys(base.counts))
  .filter((f, i, a) => a.indexOf(f) === i && existsSync(join(ROOT, f))).sort();

const sc = spawnSync("shellcheck", ["-S", "style", "-f", "json1", ...files], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
let comments: Array<{ file: string; code: number; line: number; level: string; message: string }> = [];
try { comments = JSON.parse(sc.stdout).comments; } catch { ok(false, `ShellCheck output parses (exit ${sc.status}: ${sc.stderr.slice(0, 300)})`); }
const now: Record<string, Record<string, number>> = {};
for (const c of comments) {
  const k = `SC${c.code}`;
  (now[c.file] ??= {})[k] = (now[c.file][k] ?? 0) + 1;
}
const total = (m: Record<string, Record<string, number>>) => Object.values(m).reduce((s, x) => s + Object.values(x).reduce((a, b) => a + b, 0), 0);
console.log(`\n  ShellCheck ${version}, ${files.length} files, ${comments.length} info/style notes (baseline ${total(base.counts)})`);

const grew: string[] = [], shrank: string[] = [];
for (const [file, codes] of Object.entries(now)) {
  for (const [code, n] of Object.entries(codes)) {
    const was = base.counts[file]?.[code] ?? 0;
    if (n > was) {
      const where = comments.filter((c) => c.file === file && `SC${c.code}` === code).map((c) => `${c.line}`).join(",");
      grew.push(`${file} ${code}: ${was} → ${n} (lines ${where}; ${comments.find((c) => c.file === file && `SC${c.code}` === code)?.message.slice(0, 80)})`);
    }
  }
}
for (const [file, codes] of Object.entries(base.counts)) {
  for (const [code, was] of Object.entries(codes)) {
    const n = now[file]?.[code] ?? 0;
    if (n < was) shrank.push(`${file} ${code}: ${was} → ${n}`);
  }
}
ok(grew.length === 0, `no file gained an info/style note${grew.length ? ":\n      " + grew.join("\n      ") : ""}`);

if (write) {
  const next: Record<string, Record<string, number>> = {};
  for (const [file, codes] of Object.entries(base.counts)) {
    for (const [code, was] of Object.entries(codes)) {
      const n = Math.min(was, now[file]?.[code] ?? 0);
      if (n > 0) (next[file] ??= {})[code] = n;
    }
  }
  writeFileSync(BASELINE, JSON.stringify({ _comment: base._comment, counts: next }, null, 2) + "\n");
  console.log(`  wrote ${BASELINE} (${total(next)} notes)`);
} else {
  ok(shrank.length === 0, `the baseline lists nothing that has since been fixed${shrank.length ? " — run with --write:\n      " + shrank.join("\n      ") : ""}`);
}

// The specific defects fixed with this gate stay fixed.
const install = readFileSync(join(ROOT, "install.sh"), "utf8");
const unitStart = install.indexOf("cat > /etc/systemd/system/exsiem-update.service <<EOF");
const unit = install.slice(unitStart, install.indexOf("\nEOF", unitStart));
ok(unitStart > 0 && !/(^|[^\\])`/.test(unit), "the exsiem-update.service heredoc holds no unescaped backtick (it would run as a command at install time)");
ok(!/\$\(echo \$ids\)/.test(readFileSync(join(ROOT, "uninstall.sh"), "utf8")), "uninstall.sh does not word-split the PM2 ids through $(echo $ids)");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
