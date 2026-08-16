/**
 * Position in the AI-model list means something. Nothing was making it true.
 *
 * `getAiModels` had no ORDER BY and a bare `LIMIT 200`, so both the ORDER and the
 * MEMBERSHIP of the result were unspecified by SQL — while three callers read
 * position as a ranking:
 *
 *   aiModelProvider.getFallbackClient  takes enabledModels[0]
 *   aiModelProvider.getModelsForTask   sorts by tier with a STABLE sort, which
 *                                      preserves the arriving order within a tier
 *   the recommendation route            builds its `installed` set from the rows
 *
 * Both failures were measured before the fix, and both are reproduced here against
 * a real database rather than asserted about:
 *
 *   1. Seeded with 220 models for one tenant, the BEST (priority 2) was absent from
 *      the 200 returned. getModelsForTask could not reach it at all.
 *   2. Two models in the SAME tier at priority 11 and 99 came back in heap order,
 *      so the worse one was offered first.
 *
 * Usage: DATABASE_URL=… npx tsx tests/ai-model-ordering.test.ts
 */
import { db } from "../server/db";
import { aiModels } from "@shared/schema";
import { like, sql } from "drizzle-orm";
import { storage, AI_MODEL_FETCH_CAP } from "../server/storage";
import { aiModelProvider } from "../server/aiModelProvider";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

// Self-isolation (same class as the B34 harness-isolation fix): this suite
// asserts on POSITIONS in the returned list, so any foreign model visible to
// its tenant corrupts the assertions. It used to share tenant "default", where
// other suites' leftover models (encrypted under other runs' keys, arbitrary
// priorities) accumulated and made this test order-of-execution dependent.
// Now it creates a DEDICATED tenant (ai_models.tenant_id is a real FK, so the
// tenant row must exist) and removes it — models included — in the finally.
// Platform-wide (tenant_id IS NULL) models are still visible to every tenant
// by design; any ENABLED ambient ones are parked for the duration of the run
// and restored afterwards so getModelsForTask cannot pick them up.
const TENANT = process.env.BENCH_TENANT ?? "ordtest-tenant";
let parkedAmbient: string[] = [];
async function isolate() {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'ordtest', 'ordtest@test.local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${TENANT}`).catch(() => {});
  const r: any = await db.execute(
    sql`UPDATE ai_models SET is_enabled = false WHERE tenant_id IS NULL AND is_enabled = true RETURNING id`,
  ).catch(() => null);
  parkedAmbient = (r?.rows ?? []).map((x: any) => String(x.id));
}
async function deisolate() {
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${TENANT}`).catch(() => {});
  for (const id of parkedAmbient) {
    await db.execute(sql`UPDATE ai_models SET is_enabled = true WHERE id = ${id}`).catch(() => {});
  }
  if (!process.env.BENCH_TENANT) {
    await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`).catch(() => {});
  }
}
const row = (name: string, priority: number, tier = "gpu_medium") => ({
  name, tenantId: TENANT, displayName: name, modelType: "ollama" as const,
  endpoint: "http://127.0.0.1:11434/api/generate", isEnabled: true, priority,
  maxTokens: 4096, temperature: 0.3, tier, minVramGb: 5,
});

async function clean() { await db.delete(aiModels).where(like(aiModels.name, "ordtest-%")); }

try {
  await isolate();
  // ── 1. The cap must drop the WORST models, not an arbitrary slice ──────────
  await clean();
  const over = AI_MODEL_FETCH_CAP + 20;
  const filler = Array.from({ length: over - 1 }, (_, i) =>
    row(`ordtest-filler-${String(i).padStart(4, "0")}`, 50));
  // The best model is inserted LAST, as a late `ollama pull` on a busy host would
  // be — which is exactly the case an unordered LIMIT drops.
  const all = [...filler, row("ordtest-best", 2)];
  for (let i = 0; i < all.length; i += 50) await db.insert(aiModels).values(all.slice(i, i + 50));

  const got = await storage.getAiModels(TENANT);
  ok(got.length === AI_MODEL_FETCH_CAP,
    `the cap still bounds the result (${got.length} of ${over} rows, cap ${AI_MODEL_FETCH_CAP}) — an unbounded fetch on every routing decision is why it exists`);
  ok(got.some((m) => m.name === "ordtest-best"),
    "the best model survives the cap — before ORDER BY, a tenant over the cap could have its best model silently unreachable");
  ok(got[0]?.name === "ordtest-best",
    `…and leads the result (got '${got[0]?.name}'), because callers read position as a ranking`);

  const sel = await aiModelProvider.getModelsForTask("threat_analysis_high", "cpu_small", "gpu_large", TENANT, null);
  const mine = sel.filter((m) => m.name.startsWith("ordtest-"));
  ok(mine[0]?.name === "ordtest-best",
    `getModelsForTask offers it first (got '${mine[0]?.name}')`);

  // Ordering must be reproducible, not merely usually-stable: `name` breaks the
  // priority tie, so two calls cannot disagree.
  const again = await storage.getAiModels(TENANT);
  ok(got.map((m) => m.name).join() === again.map((m) => m.name).join(),
    "two consecutive calls return the same order — the tie-break makes it reproducible rather than heap-dependent");

  // ── 2. Within a tier, the better model comes first ────────────────────────
  await clean();
  // Inserted WORST FIRST, so a sort that ignores priority leaves it in front.
  await db.insert(aiModels).values([row("ordtest-worst", 99), row("ordtest-better", 11)]);
  const tie = (await aiModelProvider.getModelsForTask("threat_analysis_high", "cpu_small", "gpu_large", TENANT, null))
    .filter((m) => m.name.startsWith("ordtest-"));
  ok(tie.length === 2, `both same-tier models are candidates (got ${tie.length})`);
  ok(tie[0]?.name === "ordtest-better",
    `within one tier the better model is offered first (got '${tie[0]?.name}' at priority ${tie[0]?.priority}) — Array#sort is stable, so an equal-tier comparison left heap order untouched`);

  // ── 3. Tier still dominates priority — small-first routing is the policy ──
  await clean();
  await db.insert(aiModels).values([
    row("ordtest-big-but-best", 2, "gpu_large"),
    row("ordtest-small", 60, "cpu_small"),
  ]);
  const tiered = (await aiModelProvider.getModelsForTask("threat_analysis_high", "cpu_small", "enterprise_large", TENANT, null))
    .filter((m) => m.name.startsWith("ordtest-"));
  ok(tiered[0]?.name === "ordtest-small",
    `a smaller tier still wins over a better priority (got '${tiered[0]?.name}') — the tie-break refines the policy rather than replacing it`);
} finally {
  await clean();
  await deisolate();
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  AI model ordering: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ Position in the model list is a ranking, and the cap drops the worst rather than the arbitrary.");
process.exit(0);
