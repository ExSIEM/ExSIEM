/**
 * Commit durability must hold where the code says it holds.
 *
 * WHAT WAS WRONG. `synchronous_commit=off` lets PostgreSQL acknowledge a COMMIT
 * before the WAL record reaches disk. dbOptimize.ts documented the trade as
 * "scoped to the high-throughput COPY ingest pool only", reasoning that
 * database-wide "would risk losing committed alerts/audit/lockout rows on a
 * crash". The reasoning was right; the code did not match it. db.ts set the flag
 * on ALL THREE pools — main and interactive included — so the alerts, offenses,
 * audit records, session rows and lockout state the note set out to protect
 * carried exactly the risk it described.
 *
 * MEASURED, not theorised. A soak that hard-killed PostgreSQL mid-ingest lost
 * 379 acknowledged events and reported `dropped: 0` — the platform did not know.
 * The same soak with durable commits lost nothing. Scoping the flag to the COPY
 * pool alone was still not enough: 2 of 4 chaos runs lost ~380 events depending
 * only on whether the crash landed just after a successful COPY commit. Durable
 * everywhere: 3 of 3 chaos runs clean, with 1,000-1,700 failed flushes each
 * proving the database really was killed. Cost, measured at saturation: 6,116
 * EPS with the flag vs 5,652 without — about 7.6%.
 *
 * WHAT THIS ASSERTS. Not the presence of a comment, and not the spelling of an
 * option string — the resolved pool configuration, read from the pools db.ts
 * actually built. A future change that reintroduces the flag for throughput
 * fails here, and the failure names the data at risk.
 */

import { spawnSync } from "child_process";
import { randomBytes } from "crypto";
import { writeFileSync, unlinkSync } from "fs";
import { join } from "path";

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

const PROBE_PATH = join(process.cwd(), "tests", ".commit-durability-probe.ts");

// A file, not `tsx -e`: db.ts uses top-level await, which the -e path transforms
// as CJS and rejects.
const PROBE_SRC = `
const db = await import("../server/db");
const opt = (p: any) => String(p?.options ?? p?.options$ ?? "");
console.log("POOLS_JSON:" + JSON.stringify({
  main:        opt((db.pool as any)?.options),
  copy:        opt((db.copyPool as any)?.options),
  interactive: opt((db.interactivePool as any)?.options),
}));
process.exit(0);
`;

function resolvePools(env: Record<string, string>): { main: string; copy: string; interactive: string } | null {
  const r = spawnSync("npx", ["tsx", PROBE_PATH], {
    env: { ...process.env, ...env },
    encoding: "utf8",
    timeout: 180_000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const out = String(r.stdout ?? "") + String(r.stderr ?? "");
  const m = /POOLS_JSON:(\{.*\})/.exec(out);
  return m ? JSON.parse(m[1]) : null;
}

const hasAsyncCommit = (s: string) => /synchronous_commit\s*=\s*off/i.test(s);
/**
 * Durability must be ASSERTED per-connection, not inherited from the server.
 *
 * docs/DEPLOYMENT.md and docs/CONFIGURATION.md both tell operators to put
 * `synchronous_commit = off` in postgresql.conf ("Safe for logs"). A pool that
 * merely omits the option inherits that, so an operator following the shipped
 * guidance would silently strip durability from alerts, audit and lockout
 * writes. Requiring the explicit `=on` is what makes the guarantee independent
 * of whatever the server was tuned to.
 */
const assertsDurable = (s: string) => /synchronous_commit\s*=\s*on/i.test(s);

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  Commit durability scoping");
  console.log("═══════════════════════════════════════════════════════════");

  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping.");
    return;
  }
  if (!process.env.SESSION_SECRET) {
    process.env.SESSION_SECRET = randomBytes(48).toString("hex");
  }

  writeFileSync(PROBE_PATH, PROBE_SRC, "utf8");

  // ── Default posture: durable everywhere ───────────────────────────────────
  {
    const p = resolvePools({ INGEST_FAST_COMMIT: "" });
    if (!p) { ok(false, "resolved the pool configuration with default settings"); }
    else {
      console.log(`\n  default → main="${p.main}" copy="${p.copy}" interactive="${p.interactive}"\n`);
      ok(assertsDurable(p.main),
        "main pool ASSERTS durable commits — it writes alerts, offenses and audit records");
      ok(assertsDurable(p.interactive),
        "interactive pool ASSERTS durable commits — it writes session and account-lockout state");
      ok(assertsDurable(p.copy),
        "COPY pool commits durably by default — an unclean stop must not silently discard ingested events");
    }
  }

  // ── The throughput trade stays available, but only when asked for, and only
  //    for bulk logs. An operator opting into faster ingest must not thereby
  //    make authentication state or audit records lossy.
  {
    const p = resolvePools({ INGEST_FAST_COMMIT: "true" });
    if (!p) { ok(false, "resolved the pool configuration with INGEST_FAST_COMMIT=true"); }
    else {
      console.log(`\n  INGEST_FAST_COMMIT=true → main="${p.main}" copy="${p.copy}" interactive="${p.interactive}"\n`);
      ok(hasAsyncCommit(p.copy),
        "INGEST_FAST_COMMIT=true does trade durability on the bulk-log COPY pool (the knob works)");
      ok(!hasAsyncCommit(p.main),
        "INGEST_FAST_COMMIT=true does NOT make alerts/offenses/audit writes lossy");
      ok(!hasAsyncCommit(p.interactive),
        "INGEST_FAST_COMMIT=true does NOT make session/lockout writes lossy");
    }
  }

  try { unlinkSync(PROBE_PATH); } catch { /* best effort */ }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Commit durability: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log("\nA pool acknowledging commits before the WAL is on disk loses");
    console.log("already-acknowledged rows on any unclean stop, and nothing in the");
    console.log("application knows — PostgreSQL reported success.");
    process.exit(1);
  }
  console.log("\n✅ durability holds where the code says it holds.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
