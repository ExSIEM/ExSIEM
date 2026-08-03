/**
 * An ingest node's forward buffer must be bounded across ALL tenants, not just
 * within each one.
 *
 * MAX_BUFFER (50,000) was a PER-TENANT cap, and `logBufferByTenant` grows a new
 * entry for every tenant that ships while the manager is unreachable. So total
 * residency was 50,000 × (number of tenants) with nothing bounding it: a manager
 * outage on a busy multi-tenant collector ended in an OOM kill rather than the
 * graceful, counted shed the per-tenant cap was written to produce.
 *
 * An OOM is strictly worse than a bounded shed — it loses the ENTIRE buffer for
 * every tenant AND stops collection, so the node goes blind at exactly the moment
 * the operator most needs it. And because it is a kill rather than a drop, it
 * never reaches the drop counter: invisible loss again, by a different route.
 *
 * This test asserts:
 *   1. the total across tenants is capped, however many tenants ship;
 *   2. eviction takes from the LARGEST tenant, so a noisy neighbour cannot push a
 *      quiet tenant's telemetry out (multi-tenant isolation);
 *   3. a single tenant's behaviour is unchanged — the per-tenant cap still governs;
 *   4. with the durable spool on, the globally-evicted events are held, not lost.
 *
 * Run: npx tsx tests/forward-buffer-global-cap.test.ts
 */
import fs from "fs";
import os from "os";
import path from "path";

const SPOOL_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-fwd-cap-"));

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.EXSIEM_MODE = "ingest";
// Port 9 (discard) — every forward fails, which is the outage being modelled.
process.env.EXSIEM_MANAGER_URL = "http://127.0.0.1:9";
// A small global cap keeps the test fast; the production default is 200,000.
// It is deliberately ABOVE the 50,000 per-tenant cap, exactly as the default is.
const GLOBAL_CAP = 120_000;
process.env.EXSIEM_FORWARD_BUFFER_MAX_TOTAL = String(GLOBAL_CAP);
process.env.INGEST_SPOOL_ENABLED = "true";
process.env.INGEST_SPOOL_DIR = SPOOL_DIR;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const fwd: any = await import("../server/ingestForwarder");
const { workerSpoolDir } = await import("../server/ingestSpool");
const spoolDirW0 = workerSpoolDir(path.join(SPOOL_DIR, "forward"), 0);

const batch = (tag: string, n: number) => Array.from({ length: n }, (_, i) => ({ message: `${tag}-${i}` }));

console.log("\n── 1. One tenant alone: the per-tenant cap still governs ──");
await fwd.forwardLogsToManager(batch("solo", 60_000), "tenant-solo");
ok(fwd.getForwardBufferedTotal() === 50_000,
  `a single tenant is held at the 50,000 per-tenant cap, untouched by the global one (got ${fwd.getForwardBufferedTotal()})`);

console.log("\n── 2. Many tenants: the TOTAL is bounded, not just each one ──");
// 8 tenants × 50,000 = 400,000 events would be resident under the old per-tenant
// cap alone. Under the global cap it must never exceed GLOBAL_CAP.
const TENANTS = 8;
let peak = 0;
for (let t = 0; t < TENANTS; t++) {
  await fwd.forwardLogsToManager(batch(`t${t}`, 50_000), `tenant-${t}`);
  peak = Math.max(peak, fwd.getForwardBufferedTotal());
}
const totalOffered = 60_000 + TENANTS * 50_000;
ok(peak <= GLOBAL_CAP,
  `residency never exceeded the global cap across ${TENANTS} tenants: peak ${peak} ≤ ${GLOBAL_CAP} (${totalOffered} events were offered)`);
ok(fwd.getForwardBufferedTotal() <= GLOBAL_CAP,
  `and settles at or below it (${fwd.getForwardBufferedTotal()})`);
// The point: without the global cap this figure would be ~400k+ and climbing.
ok(peak < TENANTS * 50_000,
  `bounded well below the ${TENANTS * 50_000} events the per-tenant cap alone would have allowed resident`);

console.log("\n── 3. Eviction takes from the LARGEST tenant, not an arbitrary one ──");
// Every tenant shipped the same volume, so after capping no single tenant should
// be starved to zero while another sits at its full per-tenant cap.
const sizes: number[] = [];
for (let t = 0; t < TENANTS; t++) {
  const before = fwd.getForwardBufferedTotal();
  await fwd.forwardLogsToManager(batch(`probe${t}`, 1), `tenant-${t}`);
  sizes.push(fwd.getForwardBufferedTotal() - before);
}
ok(sizes.every((s) => s <= 1),
  "adding one event never grows the total by more than one — the cap holds continuously, not just at batch boundaries");

// A quiet tenant's events must survive a noisy neighbour: eviction takes from the
// LARGEST holder, so the tenant with 10 events must be untouched by the tenant
// that just shipped 50,000. This is the multi-tenant isolation property — under a
// naive "evict oldest globally" or "evict from whoever we hit first" policy the
// quiet tenant's telemetry is exactly what disappears.
await fwd.forwardLogsToManager(batch("quiet", 10), "tenant-quiet");
const quietBefore = fwd.getForwardBufferedTotal("tenant-quiet");
await fwd.forwardLogsToManager(batch("noisy", 50_000), "tenant-noisy");
const quietAfter = fwd.getForwardBufferedTotal("tenant-quiet");
ok(fwd.getForwardBufferedTotal() <= GLOBAL_CAP,
  `a noisy tenant shipping 50,000 events cannot breach the cap (${fwd.getForwardBufferedTotal()} ≤ ${GLOBAL_CAP})`);
ok(quietBefore === 10 && quietAfter === 10,
  `…and the quiet tenant keeps all ${quietBefore} of its events through it (${quietBefore} → ${quietAfter}) — a neighbour's volume does not decide whose telemetry survives`);
// …but the noisy tenant must not be emptied to zero either. Eviction is max-min
// fair, so it converges on an equal share rather than sacrificing whichever
// tenant happens to be biggest to spare the incumbents.
const noisyHeld = fwd.getForwardBufferedTotal("tenant-noisy");
ok(noisyHeld > 0 && noisyHeld < 50_000,
  `the big tenant keeps a fair share rather than being emptied to spare incumbents (holds ${noisyHeld} of the 50,000 it sent)`);
const shares = ["tenant-0", "tenant-3", "tenant-7", "tenant-noisy"].map((t) => fwd.getForwardBufferedTotal(t));
const spread = Math.max(...shares) - Math.min(...shares);
ok(spread <= Math.max(...shares) * 0.5,
  `and the surviving shares are within a factor of each other rather than winner-take-all (${shares.join(", ")})`);

console.log("\n── 4. Evicted events are HELD on disk, not lost ──");
ok(fwd.getForwardBufferDropped() === 0,
  `nothing was counted as dropped — the global cap sheds to the durable spool (drops=${fwd.getForwardBufferDropped()})`);
const spooled = fwd.getForwardSpoolStats();
ok(spooled.enabled && spooled.spooledTotal > 0,
  `the evicted events are durably held for replay (${spooled.spooledTotal} spooled, ${spooled.bytes} bytes)`);
ok(fs.existsSync(spoolDirW0) && fs.readdirSync(spoolDirW0).some((n) => /^spool-\d+-\d+\.ndjson$/.test(n)),
  "…in real segment files on disk, so a restart replays them");

try { fs.rmSync(SPOOL_DIR, { recursive: true, force: true }); } catch { /* best effort */ }

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Forward-buffer global cap gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ A multi-tenant ingest node can still grow its forward buffer without bound.");
  process.exit(1);
}
console.log("✅ Forward-buffer residency is bounded across all tenants!");
process.exit(0);
