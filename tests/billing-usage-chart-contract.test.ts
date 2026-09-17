/**
 * Client↔server contract: billing-dashboard usage charts.
 *
 * Drift found + fixed: billing-dashboard.tsx derived its `usageHistory` chart
 * rows from /api/system-status fields `totalLogs`, `diskUsed`, and `aiInsights`
 * — fields that endpoint has NEVER returned (it returns systemStatus,
 * aiModelsActive/Total, pipeline, ingestion, recentAlerts, threatScore). Every
 * usage chart on the billing page (Cost Trends, Log Volume Trend, AI Query
 * Usage) therefore rendered a permanently-zero bar even on a busy tenant.
 *
 * The page already fetches /api/billing/usage (missingRoutes.ts), which computes
 * the real 30-day usage (logsIngested, storageUsedMB, aiAnalyses, …); the charts
 * now derive from that response via the existing `usageMetrics` mapping.
 *
 * This test pins both sides of the contract:
 *   1. the server's /api/system-status handler still does not emit the phantom
 *      fields (if it ever grows them, revisit — but never re-read them blindly);
 *   2. the client no longer reads them, and no longer queries /api/system-status;
 *   3. the client's usage mapping reads exactly the field names the
 *      /api/billing/usage handler emits.
 *
 * Usage: npx tsx tests/billing-usage-chart-contract.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

function main() {
  const routes = readRouteSource();
  const missing = read("server/routes/missingRoutes.ts");
  const client = read("client/src/pages/billing-dashboard.tsx");

  console.log("\n=== 1. /api/system-status response shape (server side of the drift) ===");
  // Slice the system-status handler: from its registration to the next app.get.
  const regIdx = routes.indexOf('app.get(["/api/system-status"');
  ok(regIdx > -1, "the /api/system-status handler is registered in server/routes.ts");
  const handler = routes.slice(regIdx, routes.indexOf("app.get(", regIdx + 10));
  for (const phantom of ["totalLogs", "diskUsed", "aiInsights"]) {
    ok(!new RegExp(`\\b${phantom}\\b`).test(handler),
      `/api/system-status does not emit '${phantom}' (the field the old chart read)`);
  }
  for (const real of ["systemStatus", "aiModelsActive", "recentAlerts", "threatScore"]) {
    ok(new RegExp(`\\b${real}\\b`).test(handler),
      `/api/system-status still emits '${real}' (consumed by AppShell/home)`);
  }

  console.log("\n=== 2. billing-dashboard no longer reads the phantom fields ===");
  ok(!/systemStatus\.(totalLogs|diskUsed|aiInsights)/.test(client),
    "no read of systemStatus.totalLogs / .diskUsed / .aiInsights remains");
  ok(!/["'`]\/api\/system-status["'`]/.test(client),
    "the page no longer queries /api/system-status at all (it was only used for the dead chart)");

  console.log("\n=== 3. usageHistory now derives from /api/billing/usage data ===");
  ok(/const usageHistory = usageMetrics \?/.test(client),
    "usageHistory is built from the usageMetrics (/api/billing/usage) query");
  ok(/logs:\s*usageMetrics\.logsProcessed/.test(client),
    "chart 'logs' series reads usageMetrics.logsProcessed");
  ok(/ai:\s*usageMetrics\.aiQueriesUsed/.test(client),
    "chart 'ai' series reads usageMetrics.aiQueriesUsed");
  ok(/storage:\s*usageMetrics\.storageUsedGb/.test(client),
    "chart 'storage' series reads usageMetrics.storageUsedGb");

  console.log("\n=== 4. the usageMetrics mapping matches the /billing/usage response ===");
  // Client select() maps server field -> tile/chart field. Pin both literals.
  const clientToServer: Array<[string, string]> = [
    ["logsProcessed", "logsIngested"],
    ["storageUsedGb", "storageUsedMB"],
    ["aiQueriesUsed", "aiAnalyses"],
    ["activeUsers", "activeUsers"],
    ["alertsGenerated", "alertsGenerated"],
    ["reportsGenerated", "reportsGenerated"],
  ];
  // Slice the /billing/usage handler block from missingRoutes.
  const usageIdx = missing.indexOf('router.get("/billing/usage"');
  ok(usageIdx > -1, "GET /api/billing/usage handler exists in missingRoutes.ts");
  const usageHandler = missing.slice(usageIdx, missing.indexOf("router.get(", usageIdx + 10));
  for (const [clientField, serverField] of clientToServer) {
    ok(new RegExp(`\\b${serverField}\\b`).test(usageHandler),
      `server /billing/usage emits '${serverField}'`);
    ok(new RegExp(`${clientField}:\\s*.*\\b${serverField}\\b`).test(client)
       || clientField === serverField && new RegExp(`\\b${clientField}\\b`).test(client),
      `client maps server '${serverField}' -> '${clientField}'`);
  }

  console.log("\n=== 5. the charts consume the derived row shape ===");
  ok(/dataKey="logs"/.test(client), "Log Volume chart binds dataKey 'logs'");
  ok(/dataKey="ai"/.test(client), "AI Query chart binds dataKey 'ai'");

  console.log(`\n=== billing-usage-chart-contract: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Billing usage charts now read fields the server actually returns.");
  process.exit(0);
}

main();
