/**
 * B47 UI audit — the confirmed defects stay closed.
 *
 * Two of the three systemic classes the Build 47 page-by-page audit found are
 * pinned here. Both are invisible to a route crash-scan, which is how they
 * survived: every affected page loaded, rendered and returned 200.
 *
 * B47-UI-P1-02  Evidence integrity. A manually raised offense with 0 logs,
 *               0 IOCs, 0 artifacts and risk score 0 rendered a coloured
 *               critical/high/medium attack timeline and marked Delivery and
 *               Exploit as ACTIVE kill-chain stages, with the two earlier
 *               stages styled as completed. Nothing said the chart was
 *               generated, so the only signal available to the analyst was that
 *               it contradicted the zero counters printed beside it.
 *
 * B47-UI-P1-04  Selected-tenant context loss. Pages calling the API with a raw
 *   /P1-07     `fetch()` send no X-Selected-Tenant, so enforceTenantIsolation
 *   /P2-05     resolves the superadmin's DEFAULT tenant and the server
 *   /P2-06     faithfully reads or writes the wrong tenant while the shell
 *               displays the selected one. A dashboard created under "Audit
 *               Tenant B" came back with tenantId "default".
 *
 * These are source assertions on purpose: the defects are about which code path
 * a component takes, and a rendered-DOM test cannot see a missing header.
 *
 * Run: npx tsx tests/b47-ui-defects.test.ts
 */
import { readFileSync } from "fs";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

console.log("=== B47-UI-P1-02: an offense with no evidence shows no evidence ===");
{
  const src = read("client/src/pages/offense-detail.tsx");
  // Strip line comments first: the fix DOCUMENTS the old expression, and a naive
  // scan would flag its own explanation as the defect.
  const code = src.replace(/(^|[^:])\/\/[^\n]*/g, "$1");
  ok(!/offense\.logCount \|\| 50/.test(code),
    "the timeline no longer substitutes 50 synthetic events for a zero log count");
  ok(/const total = offense\.logCount \?\? 0;\s*\n\s*if \(!Number\.isFinite\(total\) \|\| total <= 0\) return null;/.test(src),
    "generateTimelineData returns null when there is no linked event evidence");
  ok(/No linked event evidence is available for this offense\./.test(src),
    "…and the chart area renders an explicit evidence-empty state instead");
  // The kill chain must not invent progression for an unrecognised category.
  const infer = src.slice(src.indexOf("function inferActiveStages"), src.indexOf("function KillChainStrip"));
  ok(!/return \["delivery", "exploit"\];/.test(infer),
    "no default Delivery+Exploit progression for an offense whose category maps to nothing");
  ok(/return \[\];/.test(infer),
    "…an unmapped category yields no active stages at all");
  ok(!/stat === "investigating"/.test(infer),
    "an analyst opening the case is a workflow state, not evidence of exploitation");
  ok(/inferred from the offense category/.test(src) && /not from observed events/.test(src),
    "the strip states that its highlighting is a category inference, not telemetry");
}

console.log("\n=== B47-UI-P1-04/07, P2-05/06: selected-tenant fidelity ===");
{
  // Every file the audit named, plus the helper contract itself.
  const helper = read("client/src/lib/queryClient.ts");
  ok(/headers\["X-Selected-Tenant"\] = sel;/.test(helper),
    "the shared helper is what injects X-Selected-Tenant");

  const files: Array<[string, string[]]> = [
    ["client/src/components/DashboardCreationModal.tsx",
      ["/api/custom-dashboards", "/api/custom-dashboards/ai-generate"]],
    ["client/src/pages/custom-dashboards.tsx", ["/api/custom-dashboards/"]],
    ["client/src/pages/roi-dashboard.tsx", ["/api/calculated-roi-metrics"]],
    ["client/src/pages/siem-alerts.tsx", ["/api/siem/alerts"]],
    ["client/src/pages/ai-analyst.tsx", ["/api/ai-analyst/investigate"]],
  ];
  for (const [file, endpoints] of files) {
    const src = read(file);
    ok(/from "@\/lib\/queryClient"/.test(src), `${file.split("/").pop()}: imports the tenant-aware helper`);
    for (const ep of endpoints) {
      // A raw fetch() to one of these endpoints is the defect. Match the call
      // form the audit found: fetch('<endpoint>' …) or fetch(`…<endpoint>…`).
      const raw = new RegExp(`fetch\\(\\s*[\`'"][^\`'"]*${ep.replace(/[/.?*+^$[\]\\(){}|-]/g, "\\$&")}`);
      ok(!raw.test(src), `${file.split("/").pop()}: no raw fetch() to ${ep}`);
    }
  }
}

console.log("\n=== B47-UI-P1-08: the Register Agent form validates only operator fields ===");
{
  const src = read("client/src/pages/agents.tsx");
  ok(/insertAgentSchema\.omit\(\{ tenantId: true \}\)/.test(src),
    "the form resolver omits tenantId, which the server derives from the session");
  ok(!/resolver: zodResolver\(insertAgentSchema\)/.test(src),
    "…and no longer resolves against the raw database insert schema");
  ok(/form\.handleSubmit\(onSubmit, onInvalid\)/.test(src),
    "a validation failure with no rendered control is surfaced instead of swallowed");
  // The server contract must not have been weakened to make the form pass.
  const schema = read("shared/schema.ts");
  const agents = schema.slice(schema.indexOf("export const agents = pgTable"), schema.indexOf("export const agents = pgTable") + 900);
  ok(/tenantId: varchar\("tenant_id"\)[^\n]*\.notNull\(\)/.test(agents),
    "tenantId is still NOT NULL on the agents table — the fix is client-side only");
}

console.log("\n=== B47-UI-P1-10: the live stream carries the selected tenant ===");
{
  // This originally pinned the open-coded form — `params.set("tenantId",
  // selectedTenant)` right here in the page. That fix was correct and stayed
  // correct, but it was also the ONLY stream that had it: the Threat World Map
  // opened a bare EventSource and served Default's events under whichever
  // tenant was selected (B54-UX-003). The pattern is now the shared
  // tenantStreamUrl() and this page is one of its callers, so the assertion
  // follows the behaviour to where it lives rather than holding this page to a
  // copy it no longer owns.
  const src = read("client/src/pages/live-logs.tsx");
  ok(/tenantStreamUrl\(/.test(src) && /from "@\/lib\/queryClient"/.test(src),
    "the EventSource URL carries tenantId (EventSource cannot send X-Selected-Tenant)");
  const qc = read("client/src/lib/queryClient.ts");
  ok(/export function tenantStreamUrl/.test(qc) && /getSelectedTenant\(\)/.test(qc.slice(qc.indexOf("export function tenantStreamUrl"), qc.indexOf("export function tenantStreamUrl") + 600)),
    "…read from the same tenant-context utility apiRequest uses");
}

console.log("\n=== B47-UI-P2-03: the correlation window that is shown is the one that runs ===");
{
  const src = read("client/src/pages/correlation-rules.tsx");
  const hits = src.match(/timeWindow: data\.ruleLogic\?\.timeWindow/g) ?? [];
  ok(hits.length === 2,
    `both create and edit send the top-level timeWindow the server reads (found ${hits.length})`);
}

console.log("\n=== B47-UI-P3-12: navigation does not advertise a page that does not exist ===");
{
  const nav = read("client/src/lib/navigation.ts");
  ok(!/label: "Autonomous Investigator"/.test(nav),
    "the Autonomous Investigator entry, which routed to /offenses, is gone");
  ok(/"autonomous", "auto investigation", "ai investigation", "investigator", "robot"/.test(nav),
    "…and its search terms now find AI Analyst, which is a page that exists");
  const app = read("client/src/App.tsx");
  ok(/path="\/ai-analyst"/.test(app), "…and /ai-analyst is a registered route");
}

console.log("\n=== B47-UI-P2-01: a created offense appears without a page reload ===");
{
  const src = readRouteSource();
  // The two routes the offenses page refetches after a create.
  const list = src.slice(src.indexOf('app.get("/api/offenses"'), src.indexOf('app.get("/api/offenses/counts"'));
  const counts = src.slice(src.indexOf('app.get("/api/offenses/counts"'), src.indexOf('app.get("/api/offenses/counts"') + 3000);

  ok(!/max-age=\d+/.test(list.match(/Cache-Control[^\n]*/g)?.join("\n") ?? ""),
    "the offense LIST sends no browser max-age — a refetch after a create must reach the server");
  ok(!/max-age=\d+/.test(counts.match(/Cache-Control[^\n]*/g)?.join("\n") ?? ""),
    "…and neither does the COUNTS route that drives the active-offense tile");
  // Assert the PROPERTY, not one spelling. A concurrent session fixed the same
  // defect as B48-UI-P2-02 using `no-store`; with no ETag on these routes
  // `no-cache` and `no-store` are equivalent on the wire, and `no-store` is the
  // stricter of the two for tenant-scoped incident data. Either satisfies the
  // contract that matters: the browser must not answer this from its own copy.
  ok((list.match(/private, no-(cache|store)/g) ?? []).length >= 2,
    "both the cached-hit and freshly-computed list responses go back to the server");

  // The server-side cache must still exist (that is where the DB cost is
  // absorbed) AND still be invalidated on write, or this trade is a regression.
  ok(/cache\.set\('query', cacheKey, \{ _items: items, _total: total \}/.test(list),
    "the server-side list cache is retained");
  const create = src.slice(src.indexOf('app.post("/api/offenses"'), src.indexOf('app.post("/api/offenses"') + 5000);
  ok(/CacheService\.getInstance\(\)\.delete\('query', `offenses:\$\{\(req as any\)\.tenantId\}`\)/.test(create),
    "…and creating an offense invalidates the list cache for that tenant");
  ok(/CacheService\.getInstance\(\)\.delete\('query', `offenses:counts:\$\{\(req as any\)\.tenantId\}`\)/.test(create),
    "…and the counts cache too");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log("  - " + f); process.exit(1); }
