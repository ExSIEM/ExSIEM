/**
 * Regression: two panels on the primary dashboard reported fabricated status.
 *
 * DEFECT A (client/src/components/ProcessingPipeline.tsx): the "Processing
 * Pipeline" card was five hardcoded object literals. Nothing in it derived from
 * the server:
 *   • "Data Ingestion"           status "completed", time "2 min ago"
 *   • "BizPlane Agent Analysis"  status "completed", time "5 min ago"
 *       — the name of an unrelated product, and no such stage exists in ExSIEM
 *   • "Multi-LLM Processing"     status "processing", "Running on 3 models"
 *       — a permanent spinner; no models were running, and on a default install
 *         /api/system-status reports aiModelsActive: 0
 *   • "Report Generation"        permanently "Queued"
 *   • "Human Validation"         permanently "Pending"
 * A brand-new install with zero events ingested therefore displayed two green
 * completed stages and an in-flight spinner on the primary dashboard.
 *
 * DEFECT B (client/src/pages/dashboard.tsx): the "System Status" panel was three
 * <div>s with literal colours — Cloud Storage green, AI Models green, Processing
 * Queue yellow. No condition could turn any of them red, and AI Models sat green
 * on installs with no models configured at all. A health light that is green by
 * construction is worse than no light.
 *
 * FIX: both panels now derive from GET /api/system-status, whose `pipeline`
 * field is realtimePipeline.getPipelineStats() and whose `ingestion` field is
 * batchLogWriter.getStats().
 *
 * Run:
 *   npx tsx tests/dashboard-status-panels-not-fabricated.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const pipeline = readFileSync(join(here, "..", "client", "src", "components", "ProcessingPipeline.tsx"), "utf8");
const dash = readFileSync(join(here, "..", "client", "src", "pages", "dashboard.tsx"), "utf8");
const routes = readRouteSource();

// ── 1. The endpoint both panels rely on exists and returns the real counters ──
ok(/app\.get\(\["\/api\/system-status", "\/api\/system\/status"\]/.test(routes),
  "GET /api/system-status is registered");
// Pin what these fields must BE DERIVED FROM, not one exact spelling. The
// original assertions matched `pipeline: getPipelineStats()` literally, which
// made a strictly better implementation read as a regression: the counters are
// now overlaid with the cluster-wide totals, because both readers are
// process-local and an API worker serving this route has ingested nothing —
// so the panels flickered between the true numbers and all-zeros depending on
// which worker answered the poll. What matters here is unchanged: the values
// come from the real counters and are not invented.
ok(/pipeline:[^\n]*getPipelineStats\(\)/.test(routes),
  "/api/system-status derives `pipeline` from realtimePipeline.getPipelineStats()");
ok(/ingestion:[^\n]*batchLogWriter\.getStats\(\)/.test(routes),
  "/api/system-status derives `ingestion` from batchLogWriter.getStats()");

// ── 2. DEFECT A — no fabricated pipeline stages remain ──────────────────────
// Strip comments first: the fix's own doc comment names the strings it removed.
const stripComments = (src: string) =>
  src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
const pipelineCode = stripComments(pipeline);

for (const invented of [
  "BizPlane Agent Analysis",
  "Multi-LLM Processing",
  "AI preprocessing complete",
  "Running on 3 models",
  "Human Validation",
  "2 min ago",
  "5 min ago",
]) {
  ok(!pipelineCode.includes(invented),
    `the fabricated pipeline string ${JSON.stringify(invented)} is gone`);
}
ok(!/status:\s*"completed"/.test(pipelineCode),
  "no stage hardcodes a 'completed' status");
ok(!/status:\s*"processing"/.test(pipelineCode),
  "no stage hardcodes an in-progress spinner");

ok(/queryKey:\s*\["\/api\/system-status"\]/.test(pipelineCode),
  "the pipeline panel queries /api/system-status");
for (const counter of ["totalEnqueued", "totalWritten", "totalDropped", "aiAnalyzed", "correlationMatches", "alertsCreated", "offensesCreated"]) {
  ok(pipelineCode.includes(counter), `the panel reads the real \`${counter}\` counter`);
}
ok(/const state = \(throughput: number, bad = 0\): StageState =>/.test(pipelineCode),
  "stage state is derived from throughput and error counts, not asserted");

// ── 3. DEFECT B — the System Status lights are derived, not literal ──────────
ok(!/bg-green-50 dark:bg-green-900\/20 rounded">\s*<span className="text-sm text-gray-700 dark:text-gray-300">AI Models/.test(dash),
  "the always-green hardcoded AI Models row is gone");
ok(!dash.includes("Processing Queue</span>\n                    <span className=\"w-2 h-2 bg-yellow-500"),
  "the permanently-yellow Processing Queue row is gone");
ok(/queryKey:\s*\["\/api\/system-status"\]/.test(dash),
  "the dashboard queries /api/system-status for its health lights");
ok(/const systemHealth = useMemo/.test(dash),
  "the lights are computed from that response");
ok(/\{systemHealth\.map\(\(item\)/.test(dash),
  "the panel renders the computed list rather than fixed markup");

// ── 4. A light can actually go red, and is never green when state is unknown ─
ok(/type HealthTone = "good" \| "warn" \| "bad" \| "unknown"/.test(dash),
  "there is a distinct 'unknown' tone, so an undeterminable light is never green");
ok(/HEALTH_DOT_CLASS[\s\S]{0,200}?bad:\s*"bg-red-500"/.test(dash),
  "a red state exists in the palette");
ok(/tone:\s*online \?\s*"good"\s*:\s*"bad"/.test(dash),
  "the API light goes red when the server does not report itself online");
ok(/tone:\s*dropped > 0 \?\s*"bad"/.test(dash),
  "the ingest-queue light goes red when the batch writer has dropped events");
ok(/systemStatusError \|\| !systemStatus/.test(dash),
  "a failed status fetch is surfaced rather than silently rendering healthy");

// ── 5. Replicate the derivation and check each outcome ──────────────────────
type Tone = "good" | "warn" | "bad" | "unknown";
const derive = (s: any, err = false): Array<{ label: string; detail: string; tone: Tone }> => {
  if (err || !s) {
    return [
      { label: "API", detail: "Unreachable", tone: "bad" },
      { label: "AI Models", detail: "Unknown", tone: "unknown" },
      { label: "Ingest Queue", detail: "Unknown", tone: "unknown" },
    ];
  }
  const online = s.systemStatus === "online";
  const active = s.aiModelsActive ?? 0;
  const total = s.aiModelsTotal ?? 0;
  const ing = s.ingestion ?? {};
  const depth = Object.values(ing.queueDepths ?? {}).reduce<number>(
    (acc, n) => acc + (typeof n === "number" && Number.isFinite(n) ? n : 0), 0);
  const dropped = ing.totalDropped ?? 0;
  return [
    { label: "API", detail: online ? "Online" : "Degraded", tone: online ? "good" : "bad" },
    {
      label: "AI Models",
      detail: total === 0 ? "Not configured" : `${active} of ${total} active`,
      tone: total === 0 ? "unknown" : active > 0 ? "good" : "bad",
    },
    {
      label: "Ingest Queue",
      detail: dropped > 0 ? `${dropped.toLocaleString()} dropped` : depth > 0 ? `${depth.toLocaleString()} queued` : "Empty",
      tone: dropped > 0 ? "bad" : depth > 10_000 ? "warn" : "good",
    },
  ];
};

// Exactly what a default install returns (captured from a live server).
const freshInstall = {
  systemStatus: "online",
  aiModelsActive: 0,
  aiModelsTotal: 0,
  ingestion: { totalWritten: 0, totalDropped: 0, queueDepths: { critical: 0, high: 0, medium: 0, low: 0 } },
};
const fresh = derive(freshInstall);
ok(fresh[1].tone === "unknown" && fresh[1].detail === "Not configured",
  "on a fresh install with zero AI models the light is NOT green — the exact case the old panel got wrong");
ok(fresh[0].tone === "good", "the API light is green when the server reports online");
ok(fresh[2].tone === "good" && fresh[2].detail === "Empty", "an empty ingest queue is green");

const dropping = derive({ ...freshInstall, ingestion: { totalDropped: 4210, queueDepths: { critical: 50_000 } } });
ok(dropping[2].tone === "bad" && dropping[2].detail === "4,210 dropped",
  "dropped events turn the ingest light red and say how many");

const backedUp = derive({ ...freshInstall, ingestion: { totalDropped: 0, queueDepths: { low: 25_000 } } });
ok(backedUp[2].tone === "warn" && backedUp[2].detail === "25,000 queued",
  "a deep-but-not-shedding queue warns rather than reading healthy");

const degraded = derive({ ...freshInstall, systemStatus: "error" });
ok(degraded[0].tone === "bad", "a non-online server turns the API light red");

const modelsDown = derive({ ...freshInstall, aiModelsActive: 0, aiModelsTotal: 3 });
ok(modelsDown[1].tone === "bad" && modelsDown[1].detail === "0 of 3 active",
  "configured-but-inactive models read red, not green");

const unreachable = derive(null, true);
ok(unreachable.every((l) => l.tone !== "good"),
  "when the status endpoint fails, NO light reads green");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
