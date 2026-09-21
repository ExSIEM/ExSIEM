/**
 * The modules that must not pull the storage layer in, do not.
 *
 * WHAT WENT WRONG. `server/rbac.ts` imports `./db` at the top of the file, and
 * ES module imports are hoisted — so importing *anything* from rbac, including
 * its five-element role ordering and the pure comparison over it, evaluates
 * `server/db.ts`, which throws `DATABASE_URL must be set` when that variable is
 * unset. The SSE role-loss check added `import { roleAtLeast } from "./rbac"`
 * to `server/liveLogBus.ts`, whose own header says it is on the ingest hot path
 * and must not pull the storage layer in.
 *
 * Nothing caught it. Every gate passed locally, because a developer shell has
 * DATABASE_URL exported. The typecheck passed, because this is a runtime throw,
 * not a type error. And the two gates that import that module are run by ci.yml
 * in a job that deliberately provides no database — so it reached main, and
 * `sse-session-revalidation` and `live-logs-modern-filters` both died on the
 * runner with a stack trace from `server/db.ts` instead of an assertion.
 *
 * WHAT THIS DOES, AND WHAT IT DELIBERATELY DOES NOT. It imports each listed
 * module in its own subprocess with DATABASE_URL UNSET, and requires the import
 * to succeed. That is the actual question — "does loading this reach the
 * database" — asked of Node rather than of a regular expression.
 *
 * The first version of this gate walked every DB-free ci.yml step's import
 * closure statically instead. It reported 113 offenders, and the first three
 * checked all passed with the variable unset: the walk mis-classified deferred
 * and type-only edges as load-time ones. A gate that cries wolf 113 times is
 * worse than no gate, because the next person turns it off. So this one asks a
 * narrower question it can answer exactly. The general walk is worth building;
 * it is not worth shipping half-built.
 *
 * ADDING TO THE LIST. A module belongs here when its own header says it must
 * stay free of the storage layer, or when a DB-free CI step imports it. The
 * deferred `await import("./db")` inside a function — the repo's own pattern
 * for this, used by `server/sessionAssurance.ts` — stays legal, because the
 * import only runs when the function is called.
 *
 * Run:  npx tsx tests/db-free-ci-steps-stay-db-free.test.ts
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); }
  else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

/** Import `mod` in a fresh process with DATABASE_URL unset. */
function importsClean(mod: string): { ok: boolean; why: string } {
  const env = { ...process.env };
  delete env.DATABASE_URL;
  env.SESSION_SECRET = env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
  env.FIELD_ENCRYPTION_KEY = env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
  env.EXSIEM_OFFLINE = "true";
  const r = spawnSync("npx", ["tsx", "-e", `import(${JSON.stringify(join(ROOT, mod))}).then(()=>process.exit(0)).catch((e)=>{console.error(e&&e.message||e);process.exit(1);})`],
    { cwd: ROOT, env, encoding: "utf8", timeout: 120_000 });
  const out = `${r.stdout ?? ""}${r.stderr ?? ""}`;
  if (r.status === 0) return { ok: true, why: "" };
  const m = /DATABASE_URL must be set[^\n]*/.exec(out);
  return { ok: false, why: m ? m[0] : (out.trim().split("\n").slice(-1)[0] || `exit ${r.status}`) };
}

// Modules whose headers say they must stay off the storage layer, plus the two
// the regression actually broke. `server/lib/roleRank.ts` is the ladder the SSE
// check now takes instead of rbac.
const MUST_STAY_CLEAN = [
  "server/liveLogBus.ts",
  "server/lib/roleRank.ts",
  "server/lib/ingestAckContract.ts",
  "server/lib/objectIdentity.ts",
  "server/lib/bootReachability.ts",
  "server/lib/listenAddress.ts",
];

console.log("\n=== the gate can tell the two apart ===");
{
  // A control in each direction, so "everything is clean" cannot be the answer
  // a broken harness gives. server/rbac.ts genuinely reaches the database.
  ok(existsSync(join(ROOT, "server/rbac.ts")), "server/rbac.ts exists to be the positive control");
  const dirty = importsClean("server/rbac.ts");
  ok(!dirty.ok && /DATABASE_URL must be set/.test(dirty.why),
    `server/rbac.ts DOES throw without a database — the control proves this gate can fail (${dirty.why.slice(0, 70)})`);
}

console.log("\n=== the modules that must stay clean ===");
for (const mod of MUST_STAY_CLEAN) {
  if (!existsSync(join(ROOT, mod))) { ok(false, `${mod}: listed here but not on disk`); continue; }
  const r = importsClean(mod);
  ok(r.ok, r.ok
    ? `${mod} imports with DATABASE_URL unset`
    : `${mod} throws without a database — a DB-free CI step importing it dies in server/db.ts instead of an assertion: ${r.why.slice(0, 90)}`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} db-free modules: ${passed} passed, ${failed} failed`);
if (failed) { console.log("Failures:\n  - " + fails.join("\n  - ")); process.exit(1); }
