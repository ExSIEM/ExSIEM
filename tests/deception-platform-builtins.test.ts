/**
 * Platform-owned built-in decoys (deception dispatch architecture, attribution
 * half — owner chose "platform-owned built-ins").
 *
 * Built-in scan-bait paths (/.env, /admin, …) are generic internet noise on the
 * SHARED product origin, not tenant infrastructure. Previously seeded per-tenant,
 * so a probe fired ONE arbitrary tenant's trap (random SOC) while every other
 * tenant's identical built-in silently never fired. Now built-ins are owned once
 * by the platform/system tenant: a probe becomes a single platform-level
 * detection, deterministically attributed — no arbitrary tenant, no silent loss,
 * no fleet-wide background-scan noise. Custom decoys stay tenant-scoped.
 *
 * Behavioral test of the pure selector + source-invariant on the seed/migration.
 * Usage: npx tsx tests/deception-platform-builtins.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { selectAttributionHoneypot } = await import("../server/deceptionEngine");
const PLATFORM = "default"; // DEFAULT_TENANT_ID

console.log("\n=== selectAttributionHoneypot: platform-owned wins, deterministic ===");
// A built-in path where (during migration) several tenants' rows still exist,
// including the platform-owned one — the platform trap must be chosen.
const many = [
  { tenantId: "tenant-z", id: "id9" },
  { tenantId: PLATFORM, id: "idP" },
  { tenantId: "tenant-a", id: "id1" },
];
ok(selectAttributionHoneypot(many)!.tenantId === PLATFORM,
  "the platform-owned honeypot wins even when other tenants' rows are present");

// No platform row → deterministic (tenantId, id) order, NOT DB/array order.
const noPlatform = [
  { tenantId: "tenant-z", id: "id9" },
  { tenantId: "tenant-a", id: "id5" },
  { tenantId: "tenant-a", id: "id1" },
];
const pick1 = selectAttributionHoneypot(noPlatform);
const pick2 = selectAttributionHoneypot([...noPlatform].reverse());
ok(pick1!.tenantId === "tenant-a" && pick1!.id === "id1", "without a platform row, the (tenantId,id)-least row is chosen");
ok(pick2!.id === pick1!.id, "selection is independent of input order (deterministic)");

// Single-owner custom path.
ok(selectAttributionHoneypot([{ tenantId: "tenant-x", id: "only" }])!.id === "only", "single candidate is chosen");
ok(selectAttributionHoneypot([]) === undefined, "empty candidate set → undefined");

console.log("\n=== source: seed once under the platform tenant + idempotent migration ===");
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server", "deceptionEngine.ts"), "utf8");

ok(/const PLATFORM_TENANT_ID = DEFAULT_TENANT_ID/.test(src), "built-ins are owned by DEFAULT_TENANT_ID (platform)");

const initFn = src.slice(src.indexOf("export async function initDeceptionEngine"),
                         src.indexOf("// ── CRUD operations"));
// No more per-tenant fan-out seeding.
ok(!/BUILT_IN_TRAPS\.map\(trap => \(\{ tenantId, /.test(initFn),
  "the old per-tenant built-in seeding loop is gone");
// Seeds only for the platform tenant.
ok(/tenantId: PLATFORM_TENANT_ID,\s*\n?\s*\.\.\.trap/.test(initFn),
  "built-ins are seeded under PLATFORM_TENANT_ID");
// Idempotent, non-destructive migration: deactivate system-seeded non-platform built-ins.
ok(/set\(\{ isActive: false/.test(initFn)
   && /eq\(honeypots\.createdBy, "system"\)/.test(initFn)
   && /ne\(honeypots\.tenantId, PLATFORM_TENANT_ID\)/.test(initFn)
   && /inArray\(honeypots\.path, \[\.\.\.BUILT_IN_TRAP_PATHS\]\)/.test(initFn),
  "migration deactivates SYSTEM-seeded built-in traps owned by non-platform tenants");
ok(/eq\(honeypots\.isActive, true\)/.test(initFn.slice(initFn.indexOf("set({ isActive: false"))) || /isActive, true/.test(initFn),
  "migration only touches currently-active rows (idempotent — re-run is a no-op)");
// Only the leader worker runs seed/migration (no N-worker race).
ok(/if \(workerId\(\) <= 1\)/.test(initFn), "seed/migration runs only on the leader worker");

console.log("\n=== source: dispatcher uses the deterministic selector ===");
ok(/const chosen = selectAttributionHoneypot\(activeHps\)/.test(src),
  "honeypotDispatch attributes via selectAttributionHoneypot (no more arbitrary activeHps[0])");
ok(!/handleTrapTriggered\(req, res, activeHps\[0\]/.test(src), "the arbitrary activeHps[0] fire is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
