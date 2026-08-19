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

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log("  - " + f); process.exit(1); }
