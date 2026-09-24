/**
 * The console spells its own acronyms correctly in its header.
 *
 * WHAT THIS REPRODUCES. The app shell built the header label from the URL:
 *
 *     location.slice(1).replace(/-/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())
 *
 * which capitalises the first letter of every word and nothing else. So the
 * bar above every page read "Ai Task Assignments", "Exql", "Ueba", "Soar
 * Playbooks", "Siem Alerts", "Mitre Coverage", "Ioc Management", "Sso Config"
 * — 21 routes — while each page's own header, one line below, spelled the same
 * name properly. Reported as "Ai Task Assignments should be labeled AI Task
 * Assignments"; it was never one page's typo.
 *
 * WHAT IS EASY TO GET WRONG is the other direction. The fix learns its
 * vocabulary from the nav's own ITEM labels, and the nav's SECTION labels are
 * shouted ("DATA ENGINEERING", "AGENT HUB", "VULNERABILITIES"). Learn from
 * those too and "dashboard" becomes an acronym: "Security DASHBOARD", "Log
 * SEARCH", "Threat INTEL". Both directions are pinned below.
 *
 * DB-free. Run: npx tsx tests/route-label-casing.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { titleCaseRoute, NAV_SECTIONS, CATALOG } = await import("../client/src/lib/navigation");

  /** Every distinct first path segment the router actually serves. */
  const routes = (() => {
    const app = read("client/src/App.tsx");
    const seen = new Set<string>();
    for (const m of app.matchAll(/<Route path="([^"]+)"/g)) {
      const head = "/" + m[1].replace(/^\//, "").split("/")[0];
      if (head !== "/") seen.add(head);
    }
    return [...seen];
  })();

  console.log("\n=== 1. the reported defect, and the rest of its family ===");
  {
    ok(routes.length > 80, `the router's own route table was read  [${routes.length} routes]`);
    ok(titleCaseRoute("/ai-task-assignments") === "AI Task Assignments",
      `/ai-task-assignments reads "AI Task Assignments"  [${titleCaseRoute("/ai-task-assignments")}]`);

    const expected: Array<[string, string]> = [
      ["/ai-models", "AI Models"],
      ["/ai-analyst", "AI Analyst"],
      ["/exql", "ExQL"],
      ["/ueba", "UEBA"],
      ["/soar-playbooks", "SOAR Playbooks"],
      ["/siem-alerts", "SIEM Alerts"],
      ["/mitre-coverage", "MITRE Coverage"],
      ["/ioc-management", "IOC Management"],
      ["/sso-config", "SSO Config"],
      ["/sla-config", "SLA Config"],
      ["/api-keys", "API Keys"],
      ["/ip-access-rules", "IP Access Rules"],
      ["/edr-integrations", "EDR Integrations"],
      ["/soc-metrics", "SOC Metrics"],
      ["/roi-dashboard", "ROI Dashboard"],
      ["/mfa-setup", "MFA Setup"],
    ];
    for (const [path, want] of expected) {
      ok(titleCaseRoute(path) === want, `${path} → ${want}  [${titleCaseRoute(path)}]`);
    }
  }

  console.log("\n=== 2. no route label leaves an acronym looking like a word ===");
  {
    // The general rule, rather than sixteen spot checks: for every acronym the
    // console knows, no rendered label may contain its Title-case spelling.
    const acronyms = new Set<string>();
    for (const section of NAV_SECTIONS) {
      for (const item of section.items) {
        for (const w of item.label.split(/[^A-Za-z0-9&]+/)) {
          if (w.length > 1 && /[A-Z]/.test(w.slice(1))) acronyms.add(w);
        }
      }
    }
    ok(acronyms.has("AI") && acronyms.has("ExQL") && acronyms.has("UEBA") && acronyms.has("SIEM"),
      `the acronyms are learned from the nav's item labels  [${acronyms.size} learned]`);
    ok(!acronyms.has("DASHBOARD") && !acronyms.has("SEARCH") && !acronyms.has("INTEL"),
      "…and NOT from its shouted section headers, which are not acronyms");

    const wrong: string[] = [];
    for (const path of routes) {
      const label = titleCaseRoute(path);
      for (const a of acronyms) {
        const title = a.charAt(0) + a.slice(1).toLowerCase();
        if (title !== a && new RegExp(`\\b${title}\\b`).test(label)) wrong.push(`${path} → ${label} (wants ${a})`);
      }
    }
    ok(wrong.length === 0,
      `no route renders a known acronym as a word${wrong.length ? ":\n    " + wrong.join("\n    ") : ""}`);

    // The other direction: an ordinary word must NOT be shouted.
    ok(titleCaseRoute("/security-dashboard") === "Security Dashboard",
      `an ordinary word stays an ordinary word  [${titleCaseRoute("/security-dashboard")}]`);
    ok(titleCaseRoute("/log-search") === "Log Search" && titleCaseRoute("/threat-intel") === "Threat Intel",
      `…even when a section header shouts it  [${titleCaseRoute("/log-search")} / ${titleCaseRoute("/threat-intel")}]`);
  }

  console.log("\n=== 3. the shape of the derivation ===");
  {
    ok(titleCaseRoute("/") === "Operations Center" && titleCaseRoute("") === "Operations Center",
      "the root is the Operations Center, not an empty bar");
    ok(titleCaseRoute("/cases/9f3c1a7e-0000-4000-8000-000000000000") === "Cases",
      `a record page reads as its section, not "Cases/9f3c…"  [${titleCaseRoute("/cases/9f3c1a7e-0000-4000-8000-000000000000")}]`);

    const nav = stripComments(read("client/src/lib/navigation.ts"));
    ok(/for \(const section of NAV_SECTIONS\) for \(const item of section\.items\) learn\(item\.label\);/.test(nav),
      "the vocabulary is derived from the catalog rather than hand-listed");
    // A short explicit list is allowed for acronyms no page is named after —
    // but it must stay short, or it is the hand-kept list it replaced.
    const extras = nav.match(/for \(const extra of \[([^\]]*)\]/)?.[1] ?? "";
    const extraCount = (extras.match(/"/g) ?? []).length / 2;
    ok(extraCount > 0 && extraCount <= 20, `the explicit fallback list is small  [${extraCount} entries]`);
    ok(!/"AI"|"SIEM"|"ExQL"|"UEBA"|"SOAR"/.test(extras),
      "…and holds nothing the nav already teaches — no acronym is maintained twice");
  }

  console.log("\n=== 4. the app shell uses it ===");
  {
    const shell = stripComments(read("client/src/components/AppShell.tsx"));
    ok(/const pageLabel = titleCaseRoute\(location\);/.test(shell),
      "the header label comes from the shared helper");
    ok(!/replace\(\/\\b\\w\/g/.test(shell),
      "…and the per-word capitaliser that produced “Ai Task Assignments” is gone");
    ok(/titleCaseRoute/.test(shell.slice(0, shell.indexOf("\n\n", shell.indexOf("import")))) || /import \{[^}]*titleCaseRoute[^}]*\} from "@\/lib\/navigation";/.test(shell),
      "…imported from the navigation module, not redefined locally");
  }

  const total = CATALOG.length;
  console.log(`\n${failed === 0 ? "✅" : "❌"} route-label-casing: ${passed} passed, ${failed} failed (${routes.length} routes, ${total} catalog entries)`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
