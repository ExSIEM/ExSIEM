/**
 * Production advisory gate — the release policy, run against the live audit.
 *
 * THE POLICY (EXSIEM-109-004). A release may not ship a production dependency
 * with a known advisory at or above `blockAt` (moderate) unless an explicit,
 * documented, unexpired exception for that exact advisory and package is
 * recorded in security/advisory-exceptions.json — a Code Owner-reviewed file.
 *
 * WHAT IT REPLACES. CI ran `npm audit --omit=dev --audit-level=moderate` and
 * `pnpm audit --prod --audit-level moderate` directly. Those block on every
 * advisory and have no way to record a decision, so the first advisory whose fix
 * is younger than the seven-day release-age window (body-parser 1.20.9 and
 * multer 2.5.0, both 2026-10-22) left two choices: break the age policy, or
 * leave main red until the window passes and train everyone to ignore it. This
 * gate keeps the same audits and the same floor, and adds the one thing that
 * was missing: an exception that is written down, reviewed, mitigated, gated and
 * dated. Expired is the same as absent.
 *
 *   node tools/production-advisory-gate.mjs --npm             runs `npm audit --omit=dev --package-lock-only --json`
 *   node tools/production-advisory-gate.mjs --pnpm            runs `pnpm audit --prod --json` (the pnpm on PATH)
 *   node tools/production-advisory-gate.mjs --npm --report=f  judges a saved report instead of running one
 *
 * FAILS (exit 1) on: an advisory at or above blockAt with no unexpired
 * exception; an expired exception; an invalid register; and any report it cannot
 * read or whose own totals disagree with what was read from it — that is what an
 * offline runner or a changed report format looks like, and it is not a pass.
 * WARNS on an exception the audit no longer reports (the offline test,
 * tests/production-advisories-are-fixed-or-excepted.test.ts, fails on that
 * against the lockfiles, so it is cleaned up in the change that fixes it).
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { judge, normaliseNpmAudit, normalisePnpmAudit, validateRegister } from "./lib/advisory-policy.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const REGISTER = "security/advisory-exceptions.json";
const args = process.argv.slice(2);
const mode = args.includes("--npm") ? "npm" : args.includes("--pnpm") ? "pnpm" : null;
const reportArg = args.find((a) => a.startsWith("--report="))?.slice("--report=".length);

if (!mode) {
  console.error("usage: node tools/production-advisory-gate.mjs --npm|--pnpm [--report=<saved audit json>]");
  process.exit(2);
}

const fail = (lines) => { for (const l of [].concat(lines)) console.error(`✗ ${l}`); };

let register;
try { register = JSON.parse(readFileSync(join(ROOT, REGISTER), "utf8")); }
catch (e) { fail(`${REGISTER} could not be read: ${e.message}`); process.exit(1); }

const now = new Date();
const registerProblems = validateRegister(register, now);

// ── The audit ───────────────────────────────────────────────────────────────
let raw, source;
if (reportArg) {
  source = reportArg;
  try { raw = readFileSync(reportArg, "utf8"); } catch (e) { fail(`report ${reportArg}: ${e.message}`); process.exit(1); }
} else {
  const [cmd, cmdArgs] = mode === "npm"
    ? ["npm", ["audit", "--omit=dev", "--package-lock-only", "--json"]]
    : ["pnpm", ["audit", "--prod", "--json"]];
  source = `${cmd} ${cmdArgs.join(" ")}`;
  // Both exit non-zero when they find anything; the JSON on stdout is the answer.
  const r = spawnSync(cmd, cmdArgs, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, shell: process.platform === "win32" });
  if (r.error) { fail(`${source} could not run: ${r.error.message}`); process.exit(1); }
  raw = r.stdout;
  if (!raw?.trim()) { fail([`${source} printed nothing (exit ${r.status}).`, ...(r.stderr ?? "").trim().split("\n").slice(-5)]); process.exit(1); }
}

let report;
try { report = JSON.parse(raw); }
catch { fail([`${source} did not print JSON — an unreachable registry looks like this, and it is not a clean audit.`, raw.slice(0, 400)]); process.exit(1); }

const { advisories, problems: reportProblems } = (mode === "npm" ? normaliseNpmAudit : normalisePnpmAudit)(report);
const verdict = judge(advisories, register, now);

// ── Report ──────────────────────────────────────────────────────────────────
console.log(`\nProduction advisory gate — ${mode} view (${source})`);
console.log(`  policy: block at ${register.blockAt} and above unless excepted in ${REGISTER}\n`);
for (const a of verdict.excepted) console.log(`  ⚠ excepted  ${a.severity.padEnd(8)} ${a.package} ${a.id} — until ${a.expires}`);
for (const a of verdict.belowFloor) console.log(`  · below     ${String(a.severity).padEnd(8)} ${a.package} ${a.id} — ${a.title ?? ""}`);
for (const a of verdict.blocking) console.log(`  ✗ BLOCKING  ${String(a.severity).padEnd(8)} ${a.package} ${a.id} ${a.range ?? ""} — ${a.title ?? ""}`);
for (const e of verdict.unreported) console.log(`  · stale?    ${e.package} ${e.id} is excepted but not reported by this audit — remove the exception if the fix has landed`);

const failures = [
  ...registerProblems.map((p) => `register: ${p}`),
  ...reportProblems.map((p) => `report: ${p}`),
  ...verdict.expired.map((e) => `${e.package} ${e.id}: exception expired ${e.expires}`),
  ...verdict.blocking.map((a) => `${a.package} ${a.id} (${a.severity}) has no unexpired exception`),
];

if (verdict.blocking.length) {
  console.log("\n  To proceed: upgrade past it, or record it and an exception. The advisory entry for the register:");
  for (const a of verdict.blocking) {
    console.log("  " + JSON.stringify({ id: a.id, package: a.package, severity: a.severity, vulnerable: a.range, title: a.title, recorded: now.toISOString().slice(0, 10) }));
  }
}

console.log(`\n  ${advisories.length} advisory(ies) reported: ${verdict.blocking.length} blocking, ${verdict.excepted.length} excepted, ${verdict.belowFloor.length} below ${register.blockAt}`);
if (failures.length) { console.log(""); fail(failures); console.error(`\n✗ production advisory gate (${mode}): FAILED\n`); process.exit(1); }
console.log(`\n✓ production advisory gate (${mode}): every advisory at or above ${register.blockAt} is fixed or carries an unexpired, documented exception\n`);
