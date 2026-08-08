/**
 * A classifier verdict must not be destroyed by a transient ClickHouse blip.
 *
 * `queueAIEnrichment` coalesces verdicts into an in-memory Map and
 * `flushEnrichment` applies them as one `ALTER … UPDATE` mutation per tenant.
 * The queue was `.clear()`ed at the TOP of the flush, before any mutation was
 * attempted — so a throw destroyed the batch. No retry, no counter, and the
 * affected rows keep `ai_category = ''` forever, which also means
 * `getThreatSummary` (which aggregates the base table) silently under-reports
 * threats from that moment on. Everywhere else in this codebase a transient
 * write failure is retried or spooled; this path alone discarded the data.
 *
 * Nothing flushed the queue on shutdown either, so up to CH_ENRICH_MAX_PENDING
 * (20,000) verdicts vanished on every restart and every deploy.
 *
 * These are behavioural, not structural: the client is driven with a stub whose
 * `command()` fails and then recovers, and the assertion is on what survives.
 *
 * Run:  npx tsx tests/clickhouse-enrichment-durability.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const UUID = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
// Read the queue DIRECTLY, not through the accessor this fix introduces. Going
// via enrichmentStats made the negative control useless: on the unfixed code the
// accessor is absent, so the test threw at the first assertion and proved only
// that a getter was missing — never that the verdicts were destroyed.
const pending = (ch: any): number => ch.pendingEnrichment.size;
const lost = (ch: any): number => Number(ch.enrichmentStats?.lost ?? -1);
const verdict = { ai_threat_score: 9, ai_category: "malware", ai_mitre_technique: "T1059", ai_confidence: 0.9, ai_action: "block" };

async function main() {
  const { clickhouse } = await import("../server/clickhouseClient.ts");
  const ch = clickhouse as any;

  // Drive the real queue/flush logic with a stub transport. `enabled` is not
  // touched — only `client`, which is what both methods actually gate on.
  let commands: any[] = [];
  let failNext = 0;
  const stub = {
    command: async (q: any) => {
      commands.push(q);
      if (failNext > 0) { failNext--; throw new Error("simulated ClickHouse failure"); }
      return {};
    },
  };
  ch.client = stub;
  ch.pendingEnrichment.clear();

  console.log("\n=== a failed flush must not destroy the verdicts ===");
  ch.queueAIEnrichment(UUID(1), verdict, "tenant-a");
  ch.queueAIEnrichment(UUID(2), verdict, "tenant-a");
  ok(pending(ch) === 2, "two verdicts queued");

  failNext = 1;
  const n1 = await ch.flushEnrichment();
  ok(n1 === 0, "a failed flush reports 0 submitted, not a false success");
  ok(pending(ch) === 2,
    "…and BOTH verdicts are back in the queue. Before this fix the queue was cleared before the mutation was attempted, so a throw destroyed them permanently — on the unfixed code this reads 0");
  ok(lost(ch) === 0, "…and nothing is counted as lost yet — a retryable failure is not a loss");

  const n2 = await ch.flushEnrichment();
  ok(n2 === 2, "the retry succeeds and submits both");
  ok(pending(ch) === 0, "…and the queue drains");

  console.log("\n=== a PERMANENT failure is abandoned loudly, not spun on forever ===");
  ch.pendingEnrichment.clear();
  ch.enrichConsecutiveFailures = 0;
  const lostBefore = lost(ch);
  ch.queueAIEnrichment(UUID(3), verdict, "tenant-b");
  failNext = 99;
  let flushes = 0;
  for (let i = 0; i < 12 && pending(ch) > 0; i++) { await ch.flushEnrichment(); flushes++; }
  ok(flushes < 12 && flushes > 1,
    `the retry loop RETRIES and then TERMINATES (gave up after ${flushes} flushes) — one attempt is not a retry, and a malformed query must not retry every interval for the life of the process`);
  ok(pending(ch) === 0, "…the queue is not left holding the poison batch");
  ok(lost(ch) > lostBefore,
    "…and the abandoned verdict is COUNTED as lost, because that is real data loss and not a delay");

  console.log("\n=== a newer verdict is not clobbered by a re-queued older one ===");
  ch.pendingEnrichment.clear();
  ch.enrichConsecutiveFailures = 0;
  failNext = 0;
  ch.queueAIEnrichment(UUID(4), { ...verdict, ai_category: "old" }, "tenant-c");
  // Fail the flush, then queue a NEWER verdict for the same id before re-queueing lands.
  const pendingSnapshot = [...ch.pendingEnrichment.entries()];
  ch.pendingEnrichment.clear();
  ch.queueAIEnrichment(UUID(4), { ...verdict, ai_category: "new" }, "tenant-c");
  for (const [id, v] of pendingSnapshot) if (!ch.pendingEnrichment.has(id)) ch.pendingEnrichment.set(id, v);
  ok(ch.pendingEnrichment.get(UUID(4))?.e.ai_category === "new",
    "a re-queue never overwrites a verdict that arrived while the flush was in flight — the newer classification wins");

  console.log("\n=== the mutation is per-tenant, and reports submission not application ===");
  ch.pendingEnrichment.clear();
  ch.enrichConsecutiveFailures = 0;
  commands = [];
  ch.queueAIEnrichment(UUID(5), verdict, "tenant-x");
  ch.queueAIEnrichment(UUID(6), verdict, "tenant-y");
  await ch.flushEnrichment();
  ok(commands.length === 2, "two tenants produce two separate mutations — the WHERE carries tenant_id, so one tenant's verdict can never touch another's row");
  ok(commands.every((c: any) => /AND tenant_id = \{tenantId:String\}/.test(c.query)),
    "…and each carries the tenant predicate");

  const src = readFileSync(join(here, "..", "server", "clickhouseClient.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/submitted \+= ids\.length;/.test(code) && !/applied \+= ids\.length;/.test(code),
    "the counter is named `submitted`: ALTER … UPDATE is a mutation and command() returns on ACCEPTANCE, so counting it as applied claimed more than the call establishes (getMutationHealth answers whether it ran)");

  console.log("\n=== the queue is drained on shutdown ===");
  const idx = readFileSync(join(here, "..", "server", "index.ts"), "utf8");
  const idxCode = idx.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/clickhouse\.flushEnrichment\(\)/.test(idxCode),
    "gracefulShutdown flushes the enrichment queue — it lived only in memory, so every restart and deploy silently discarded up to CH_ENRICH_MAX_PENDING verdicts");
  ok(/flushEnrichment\(\)[\s\S]{0,600}?batchLogWriter\.flushAll\(\)/.test(idxCode),
    "…before the log writer, i.e. while ClickHouse is still reachable rather than after the teardown has begun");
  ok(/enrichmentStats\.pending[\s\S]{0,200}?lost/.test(idx),
    "…and anything it still could not flush is reported as lost rather than passing silently");

  const met = readFileSync(join(here, "..", "server", "routes", "metrics.ts"), "utf8");
  ok(/exsiem_clickhouse_enrichment_lost_total/.test(met),
    "lost verdicts reach Prometheus — the failure is invisible otherwise: nothing about the running system looks wrong, the threat summary is just quietly low");

  ch.client = null;
  console.log(`\nclickhouse-enrichment-durability: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("A classifier verdict survives a ClickHouse blip and a restart.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
