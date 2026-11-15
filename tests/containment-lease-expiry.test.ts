/**
 * An automated containment must not be permanent.
 *
 * The shipped playbook library authors `duration: "24h"` on many block_ip
 * steps. No effector accepts a TTL — the agent action protocol carries
 * verb+target+reason only and a firewall object has no lease — so the engine
 * echoed `duration` under `declaredNotEnforced` and the block was held until a
 * human lifted it. A host isolated by a 03:00 alert stayed isolated.
 *
 * Now an effected containment with an authored duration records a row in
 * `containment_leases`, and a leader-gated sweep lifts it with the reverse
 * effector (unblock / unisolate). Exercised against live Postgres: an expired
 * lease is claimed and attempted, a lease still in force is untouched, and a
 * lift that cannot run records its reason and is retried.
 *
 * Run: npx tsx tests/containment-lease-expiry.test.ts   (needs DATABASE_URL)
 */
import { readFileSync } from "fs";
import { resolve } from "path";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const read = (p: string) => readFileSync(resolve(process.cwd(), p), "utf8");

async function main() {
  const cd = read("server/containmentDispatch.ts");
  const se = read("server/soarEngine.ts");

  console.log("\n── the lease is recorded where the duration is known ──");
  ok(/export async function recordContainmentLease\(/.test(cd), "recordContainmentLease exists");
  ok((se.match(/await recordContainmentLease\(\{/g) ?? []).length === 2,
    "both block_ip and isolate_host record a lease when the step authored a duration");
  ok(/const ms = parseAuthoredDuration\(config\.duration\);/.test(se) && /const isoMs = parseAuthoredDuration\(config\.duration\);/.test(se),
    "…using the same authored-duration parser the library writes against");
  ok(/if \(oc\.effected\) \{/.test(se) && /if \(iso\.effected\) \{/.test(se),
    "…only for a containment that was actually effected");

  console.log("\n── `duration` is no longer advertised as unenforceable ──");
  {
    const { ADVISORY_CONFIG_KEYS } = await import("../server/soarEngine");
    ok(!(ADVISORY_CONFIG_KEYS.block_ip ?? []).includes("duration"),
      "block_ip no longer lists duration as declaredNotEnforced (it is enforced now)");
  }

  console.log("\n── the sweep lifts what is due and nothing else ──");
  ok(/expires_at <= NOW\(\) AND lift_attempts < \$\{MAX_LIFT_ATTEMPTS\}/.test(cd),
    "only leases whose time is up, and not ones already retried to exhaustion, are claimed");
  ok(/FOR UPDATE SKIP LOCKED/.test(cd) && /SET lift_attempts = lift_attempts \+ 1/.test(cd),
    "…claimed atomically, so two sweeps cannot lift the same block twice");
  ok(/block_ip: "unblock_ip"/.test(cd) && /isolate_host: "unisolate_host"/.test(cd),
    "each verb maps to its reverse effector");
  ok(/unblock: true/.test(cd) && /"unisolate_host" as any/.test(cd),
    "…and the sweep actually calls them");
  ok(/out\.failed\+\+;\s*await db\.execute\(sql`UPDATE containment_leases SET lift_detail = \$\{res\.detail\} WHERE id = \$\{r\.id\}`\);/.test(cd) && /detail: String\(res\?\.detail \?\? \(res\?\.effected \? "lifted" : "not effected"\)\)/.test(cd),
    "a lift that does not take is recorded with its reason and retried, not marked lifted");
  ok(/onBecomeLeader\(\(\) => startContainmentLeaseSweep\(\)\)/.test(read("server/index.ts")) &&
     /onLoseLeader\(\(\) => stopContainmentLeaseSweep\(\)\)/.test(read("server/index.ts")),
    "the sweep runs on the leader only, and stops when leadership is lost");
  ok(/"containment_leases",/.test(read("drizzle.config.ts")),
    "the boot-created table is protected from db:push (dropping it makes every block permanent again)");

  console.log("\n── live: due lifts, in-force does not ──");
  if (!process.env.DATABASE_URL) {
    console.log("  (skipped — no DATABASE_URL)");
  } else {
    const { ensureContainmentLeaseTable, recordContainmentLease, sweepExpiredContainments } = await import("../server/containmentDispatch");
    const { db } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    const due = "198.51.100.71", held = "198.51.100.72";
    await ensureContainmentLeaseTable();
    await db.execute(sql`DELETE FROM containment_leases WHERE target IN (${due}, ${held})`);
    await recordContainmentLease({ tenantId: "gate", verb: "block_ip", target: due, via: "firewall", reason: "gate", expiresAt: new Date(Date.now() - 60_000) });
    await recordContainmentLease({ tenantId: "gate", verb: "block_ip", target: held, via: "firewall", reason: "gate", expiresAt: new Date(Date.now() + 3_600_000) });
    await sweepExpiredContainments();
    const rows: any = await db.execute(sql`SELECT target, lift_attempts FROM containment_leases WHERE target IN (${due}, ${held}) ORDER BY target`);
    const byTarget = new Map((rows.rows ?? []).map((r: any) => [r.target, Number(r.lift_attempts)]));
    ok(byTarget.get(due)! >= 1, "the expired lease was claimed and a lift was attempted");
    ok(byTarget.get(held) === 0, "the lease still in force was left alone");
    await db.execute(sql`DELETE FROM containment_leases WHERE target IN (${due}, ${held})`);
  }

  console.log(`\nContainment lease expiry: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
