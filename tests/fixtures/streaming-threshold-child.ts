/** ExSIEM — release regression test. */
/**
 * A second "node" for tests/streaming-threshold-engine.test.ts: records N hits
 * for one (rule, tenant, group) key through server/thresholdCounters.ts
 * against the same database and flushes, then exits. The parent records the
 * rest and must see the sum — the property a per-process counter cannot have.
 *
 * argv: ruleId tenantId groupKey n thresholdN windowMs
 */
import { randomUUID } from "node:crypto";
import { startThresholdCounters, recordThresholdHit, flushThresholdCounters, getThresholdCounterStats } from "../../server/thresholdCounters";

const [ruleId, tenantId, groupKey, nStr, thresholdStr, windowStr] = process.argv.slice(2);
const n = Number(nStr);
const rule = { id: ruleId, tenantId, threshold: Number(thresholdStr), timeWindowMs: Number(windowStr), groupByField: "sourceIp", uniqueField: null };
let fired = 0;
startThresholdCounters({
  fire: async () => { fired++; },
  resolveGroupKey: (e: any) => String(e.sourceIp ?? "").toLowerCase(),
  resolveEntryField: (e: any, f: string) => String(e?.[f] ?? ""),
  isSimulated: () => false,
  maxWindowMs: () => Number(windowStr),
});
const now = Date.now();
for (let i = 0; i < n; i++) {
  recordThresholdHit(rule, { id: randomUUID(), tenantId, timestamp: new Date(now), sourceIp: groupKey, message: `child hit ${i}` } as any);
}
const report = await flushThresholdCounters();
const s = getThresholdCounterStats();
console.log(JSON.stringify({ buckets: report.buckets, checked: report.checked, fired, lost: s.lostTotal, flushErrors: s.flushErrors, lastError: s.lastError }));
process.exit(s.flushErrors ? 1 : 0);
