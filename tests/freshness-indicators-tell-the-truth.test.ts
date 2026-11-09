/**
 * A page's freshness indicators say what the page is actually doing.
 *
 * WHAT WAS WRONG. SOC Command Center: the LIVE badge
 * (soc-command-center.tsx:467-473) was unconditional, lit while auto-refresh
 * was paused; the Auto/Paused button called handleManualRefresh, which only
 * stamped lastRefresh (:455, :484) — so pausing printed "Refreshed just now"
 * over numbers that were not refetched — and nothing ticked the "Refreshed Nm
 * ago" label (:476-478). Operations dashboard: the alert-trends query had no
 * refetchInterval while its neighbours polled every 30s (:85-108), and the
 * Refresh button refetched only summary and health (:260).
 *
 * WHAT THIS PINS. SOC: the badge reads autoRefresh (LIVE / PAUSED), the toggle
 * only toggles, a separate Refresh invalidates every query the page owns, the
 * stamp follows the overview's dataUpdatedAt and a 30s tick re-renders the
 * label. Operations: one refreshInterval on all four queries, Refresh refetches
 * all four, and the header shows when the data was last updated.
 *
 * Run: npx tsx tests/freshness-indicators-tell-the-truth.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. SOC Command Center ===");
{
  const soc = read("client/src/pages/soc-command-center.tsx");
  ok(/data-testid="soc-freshness-badge"/.test(soc) && /\{autoRefresh \? "LIVE" : "PAUSED"\}/.test(soc),
    "the badge reads autoRefresh: LIVE while polling, PAUSED otherwise");
  ok(/\{autoRefresh && <span className="animate-ping/.test(soc), "…and the pulse only while live");
  ok(!/<span className="text-xs font-semibold text-green-400 tracking-wider">LIVE<\/span>/.test(soc), "the unconditional LIVE is gone");
  ok(/onClick=\{\(\) => setAutoRefresh\(\(v\) => !v\)\}/.test(soc) && !/setAutoRefresh\(\(v\) => !v\); handleManualRefresh\(\);/.test(soc),
    "the Auto/Paused toggle only toggles");
  ok(/const handleManualRefresh = useCallback\(\(\) => \{\s*void queryClient\.invalidateQueries\(\{\s*predicate: \(q\) => SOC_QUERY_PREFIXES\.some\(\(p\) => String\(q\.queryKey\[0\] \?\? ""\)\.startsWith\(p\)\),\s*\}\);\s*\}, \[queryClient\]\);/.test(soc),
    "a manual refresh invalidates every query the page owns");
  ok(!/const handleManualRefresh = useCallback\(\(\) => setLastRefresh\(new Date\(\)\), \[\]\);/.test(soc), "…it no longer merely stamps the clock");
  for (const key of ["/api/soc-command-center/overview", "/api/offenses/counts", "/api/offenses?status=active&sort=risk", "/api/attack-chains/active", "/api/breach-likelihood"]) {
    ok(soc.includes(`"${key}"`) && new RegExp(`SOC_QUERY_PREFIXES = \\[[^\\]]*"${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`).test(soc), `…including ${key}`);
  }
  ok(/data-testid="soc-refresh-now"/.test(soc) && /onClick=\{handleManualRefresh\}/.test(soc), "there is a Refresh button that calls it");
  ok(/if \(offensesUpdatedAt\) setLastRefresh\(new Date\(offensesUpdatedAt\)\);/.test(soc) && /dataUpdatedAt: offensesUpdatedAt,/.test(soc),
    "the stamp follows the overview's dataUpdatedAt");
  ok(/const t = setInterval\(\(\) => setTick\(\(n\) => n \+ 1\), 30_000\);/.test(soc) && /data-testid="soc-last-refresh"/.test(soc),
    "a 30s tick re-renders 'Refreshed Nm ago'");
}

console.log("\n=== 2. Operations dashboard ===");
{
  const ops = read("client/src/pages/operations-dashboard.tsx");
  const queries = [...ops.matchAll(/useQuery<[^>]+>\(\{\s*queryKey: \['([^']+)'\],\s*refetchInterval: refreshInterval,/g)].map((m) => m[1]);
  for (const key of ["/api/siem/dashboard/summary", "/api/siem/system-health", "/api/siem/metrics/alert-trends", "/api/siem/metrics/realtime"]) {
    ok(queries.includes(key), `${key} polls on the page's one interval`);
  }
  ok(!/queryKey: \['\/api\/siem\/metrics\/alert-trends'\],\s*\}\)/.test(ops), "the trend chart no longer sits at its first fetch");
  ok(/onClick=\{\(\) => \{ void refetchSummary\(\); void refetchHealth\(\); void refetchTrends\(\); void refetchMetrics\(\); \}\}/.test(ops),
    "Refresh refetches all four");
  ok(/data-testid="ops-last-updated"/.test(ops) && /Updated \{summaryUpdatedAt \? timeAgo\(summaryUpdatedAt\) : "—"\}/.test(ops),
    "the header shows when the data was last updated");
}

console.log(`\n=== freshness-indicators-tell-the-truth: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
