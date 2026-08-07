/**
 * The connection budget must fit the ceiling the SERVER actually has.
 *
 * WHAT WAS WRONG. server/db.ts carries an F-001 clamp that scales pool sizes
 * down so the cluster total fits `DB_MAX_CONNECTIONS`, and its comment calls
 * that "machine-true instead of advisory". It was not machine-true: the ceiling
 * came from an env var defaulting to 100, and nothing ever asked PostgreSQL what
 * its `max_connections` is.
 *
 * Over-provisioning was harmless — an operator who raised max_connections and
 * left the env var alone merely throttled themselves. The dangerous direction
 * had no protection: tune a small box DOWN to 50, leave the env unset, and the
 * app sizes pools for 85 against a 50-connection server. It boots clean, serves
 * fine while idle, and falls over under exactly the sustained load a 72-hour
 * soak produces, with "remaining connection slots are reserved for
 * non-replication superuser connections" — the precise failure the clamp exists
 * to prevent.
 *
 * WHAT THIS ASSERTS. Not that the code contains a probe — that would pass on a
 * probe that returned nonsense. It asks the running server for its real ceiling
 * and checks the resolved budget fits inside it, which is the property an
 * operator cares about, at several worker counts including ones large enough to
 * force the clamp to bite.
 *
 * Requires DATABASE_URL; skips cleanly without one.
 */

import { execFileSync } from "child_process";
import { writeFileSync, unlinkSync } from "fs";
import { join } from "path";

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

/**
 * Boot db.ts in a CHILD process with a given worker count and report the budget
 * it resolved. A child is required: the pool sizes are computed once at module
 * load from the environment, so every scenario needs a fresh import.
 */
const PROBE_PATH = join(process.cwd(), "tests", ".db-ceiling-probe.ts");

// Written to a FILE rather than passed to `tsx -e`: db.ts uses top-level await,
// which the -e path transforms as CJS and rejects.
const PROBE_SRC = `
const db = await import("../server/db");
const c = await import("../server/cluster");
const main = db.pool?.options?.max ?? 0;
const copy = db.copyPool?.options?.max ?? 0;
const inter = db.interactivePool?.options?.max ?? 0;
const perWorker = main + copy + inter;
console.log("BUDGET_JSON:" + JSON.stringify({
  perWorker, workers: c.RESOLVED_WORKER_COUNT, total: perWorker * c.RESOLVED_WORKER_COUNT,
}));
process.exit(0);
`;

function resolveBudget(env: Record<string, string>): { perWorker: number; total: number; workers: number } | null {
  try {
    const out = execFileSync("npx", ["tsx", PROBE_PATH], {
      env: { ...process.env, ...env },
      encoding: "utf8",
      timeout: 180_000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const m = /BUDGET_JSON:(\{.*\})/.exec(out);
    return m ? JSON.parse(m[1]) : null;
  } catch (e: any) {
    const m = /BUDGET_JSON:(\{.*\})/.exec(String(e?.stdout ?? ""));
    return m ? JSON.parse(m[1]) : null;
  }
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  DB connection budget vs the server's REAL ceiling");
  console.log("═══════════════════════════════════════════════════════════");

  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping.");
    return;
  }
  if (!process.env.SESSION_SECRET) {
    process.env.SESSION_SECRET = require("crypto").randomBytes(48).toString("hex");
  }

  // Ask the server directly — this is the number the app must respect, and
  // reading it here independently means the test does not simply agree with
  // whatever db.ts decided.
  const { Client } = await import("pg");
  const c = new Client({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 5_000 });
  await c.connect();
  const maxConns = Number((await c.query("SELECT setting::int AS m FROM pg_settings WHERE name='max_connections'")).rows[0].m);
  const reserved = Number((await c.query("SELECT setting::int AS r FROM pg_settings WHERE name='superuser_reserved_connections'")).rows[0].r);
  await c.end();
  const usable = maxConns - reserved;
  console.log(`\n  server: max_connections=${maxConns}, superuser_reserved=${reserved} → usable=${usable}\n`);

  ok(usable > 0, `the server reports a usable connection ceiling (${usable})`);

  writeFileSync(PROBE_PATH, PROBE_SRC, "utf8");

  // Several worker counts, including one high enough that an unclamped budget
  // would blow straight past the ceiling.
  for (const workers of ["1", "4", "16"]) {
    const b = resolveBudget({ CLUSTER_WORKERS: workers, DB_MAX_CONNECTIONS: "" });
    if (!b) { ok(false, `resolved a budget for CLUSTER_WORKERS=${workers}`); continue; }
    ok(b.total <= usable,
      `CLUSTER_WORKERS=${workers}: budget ${b.total} (${b.perWorker}/worker × ${b.workers}) fits the real ceiling ${usable}`);
  }

  // The reserved slots are NOT ours. Claiming them is how an admin loses the
  // ability to connect and fix an incident in progress.
  {
    const b = resolveBudget({ CLUSTER_WORKERS: "8", DB_MAX_CONNECTIONS: "" });
    ok(!!b && b.total <= maxConns - reserved,
      `superuser_reserved_connections (${reserved}) stays available for an admin during an incident`);
  }

  // And the headroom the clamp promises is real, not just claimed: 15% is left
  // for session/replication/backup connections the pools do not account for.
  {
    const b = resolveBudget({ CLUSTER_WORKERS: "8", DB_MAX_CONNECTIONS: "" });
    ok(!!b && b.total <= Math.floor(usable * 0.85) + 1,
      `the promised 15% headroom is honoured against the REAL ceiling (budget ${b?.total}, 85% of ${usable} = ${Math.floor(usable * 0.85)})`);
  }

  try { unlinkSync(PROBE_PATH); } catch { /* best effort */ }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  DB connection ceiling: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ the pool budget is sized against the ceiling the server really has.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
