/**
 * Global search (⌘K palette) — catalog coverage and ranking.
 *
 * The palette is only as good as the catalog behind it: a page that is routed
 * but missing from client/src/lib/navigation.ts is a page nobody can find by
 * searching, and that failure is silent. This test pins three things:
 *
 *  1. Coverage — every <Route path="..."> in client/src/App.tsx that isn't a
 *     parameterised detail route has a catalog entry, and every catalog href is
 *     a real route. Adding a page without cataloguing it fails here.
 *  2. Ranking — a set of "what an analyst would actually type" queries resolve
 *     to the page they mean ("cve" → /vulnerabilities, "saml" → /sso-config).
 *  3. Role safety — search never offers a destination the user's role can't
 *     open, so nobody is routed into an Access Restricted screen.
 *
 * Usage: npx tsx tests/global-search.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { CATALOG, NAV_SECTIONS, effectiveMinRole } from "../client/src/lib/navigation";
import { searchCatalog } from "../client/src/lib/searchIndex";
import type { Role } from "../client/src/hooks/useRole";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const ROLE_ORDER: Role[] = ["viewer", "analyst", "content_developer", "admin", "superadmin"];
const canAccessAs = (role: Role) => (min: Role) =>
  ROLE_ORDER.indexOf(role) >= ROLE_ORDER.indexOf(min);

/** Top result href for a query, as a given role. */
function top(query: string, role: Role = "superadmin"): string | undefined {
  return searchCatalog(query, canAccessAs(role))[0]?.entry.href;
}

/** All result hrefs for a query, as a given role. */
function all(query: string, role: Role = "superadmin"): string[] {
  return searchCatalog(query, canAccessAs(role), [], 50).map((h) => h.entry.href);
}

console.log("\n1. Catalog covers every routed page");
{
  const app = readFileSync(join(root, "client", "src", "App.tsx"), "utf8");
  const routed = new Set<string>();
  for (const m of app.matchAll(/<Route\s+path="([^"]+)"/g)) {
    const path = m[1];
    if (path.includes(":")) continue; // detail routes are reached from their list page
    routed.add(path);
  }
  ok(routed.size > 50, `App.tsx exposes ${routed.size} non-parameterised routes`);

  const catalogued = new Set(CATALOG.map((e) => e.href));
  const missing = [...routed].filter((p) => !catalogued.has(p));
  ok(missing.length === 0, `every routed page is searchable${missing.length ? ` — missing: ${missing.join(", ")}` : ""}`);

  const orphaned = [...catalogued].filter((p) => !routed.has(p));
  ok(orphaned.length === 0, `no catalog entry points at a dead route${orphaned.length ? ` — dead: ${orphaned.join(", ")}` : ""}`);

  const hrefs = CATALOG.map((e) => e.href);
  ok(new Set(hrefs).size === hrefs.length, "catalog has no duplicate hrefs (aliases fold into one result)");

  const noKeywords = CATALOG.filter((e) => !(e.keywords ?? []).length).map((e) => e.href);
  ok(noKeywords.length === 0, `every entry carries search keywords${noKeywords.length ? ` — bare: ${noKeywords.join(", ")}` : ""}`);
}

console.log("\n2. Queries land on the page they mean");
{
  const EXPECT: Array<[string, string]> = [
    // exact-ish titles
    ["offenses", "/queue"], // the queue screen, which opens on its Offenses tab
    ["log search", "/log-search"],
    ["suppression", "/suppression-rules"],
    ["exql", "/exql"],
    ["sigma", "/sigma-rules"],
    // content, not titles — the whole point of the keyword index
    ["cve", "/vulnerabilities"],
    ["patch", "/vulnerabilities"],
    ["saml", "/sso-config"],
    ["ldap", "/sso-config"],
    ["mitre", "/mitre-coverage"],
    ["att&ck", "/mitre-coverage"],
    ["honeypot", "/deception"],
    ["syslog", "/log-sources"],
    ["virustotal", "/ioc-enrichment"],
    ["pci", "/compliance"],
    ["mttr", "/soc-metrics"],
    ["2fa", "/mfa-setup"],
    ["crowdstrike", "/edr-integrations"],
    ["netflow", "/network-flow"],
    ["rbac", "/roles"],
    ["invoice", "/billing"],
    ["logo", "/branding"],
    ["retention", "/retention-settings"],
    ["webhook", "/notifications"],
    ["playbook", "/soar-playbooks"],
    ["yara", "/threat-rules"],
    // multi-word AND behaviour
    ["agent detection", "/agent-detection-rules"],
    ["fleet health", "/fleet-health"],
    ["api key", "/api-keys"],
    // partial typing
    ["vuln", "/vulnerabilities"],
    ["dashb", "/dashboard"],
    ["ip access", "/ip-access-rules"],
    // B48 EXSIEM-B48-UI-004: the "Autonomous Investigator" sidebar entry used to
    // route to /offenses — a label advertising a capability that had no
    // destination. It was removed and its discovery terms folded into AI Analyst
    // (a page that exists), so searching for it must land on /ai-analyst, never
    // drop the operator on manual offense management.
    ["autonomous investigator", "/ai-analyst"],
    ["ai investigation", "/ai-analyst"],
  ];
  for (const [query, expected] of EXPECT) {
    const got = top(query);
    ok(got === expected, `"${query}" → ${expected}${got === expected ? "" : ` (got ${got ?? "nothing"})`}`);
  }

  // B48 EXSIEM-B48-UI-004: no nav label may point at /offenses except the real
  // Security Offenses page — a divergent label sharing that route is exactly the
  // misdirection the audit flagged. (Duplicate-hrefs are already asserted in §1;
  // this pins that the surviving /offenses entry is the honest one.)
  {
    const offensesEntries = NAV_SECTIONS.flatMap((s) => s.items).filter((i) => i.href === "/offenses");
    ok(offensesEntries.length === 1, `exactly one nav entry targets /offenses (found ${offensesEntries.length})`);
    ok(offensesEntries[0]?.label === "Security Offenses",
      `the /offenses entry is labelled "Security Offenses", not a misdirecting alias (got "${offensesEntries[0]?.label}")`);
    ok(!NAV_SECTIONS.flatMap((s) => s.items).some((i) => /autonomous investigator/i.test(i.label)),
      "no sidebar item is labelled 'Autonomous Investigator' (the phantom feature entry is gone)");
  }

  ok(all("agent").length > 3, '"agent" returns the whole agent family, not one page');
  ok(all("zzzznotathing").length === 0, "gibberish returns nothing rather than everything");
  ok(searchCatalog("", canAccessAs("superadmin")).length > 0, "empty query still offers destinations");
}

console.log("\n3. Search never offers a page the role can't open");
{
  const viewer = all("users", "viewer");
  ok(!viewer.includes("/users"), "viewer is not offered /users (admin-only)");

  const analyst = all("tenants", "analyst");
  ok(!analyst.includes("/tenants"), "analyst is not offered /tenants (admin-only)");

  const analystRules = all("correlation", "analyst");
  ok(!analystRules.includes("/correlation-rules"), "analyst is not offered /correlation-rules (content developer)");

  const dev = all("correlation", "content_developer");
  ok(dev.includes("/correlation-rules"), "content developer IS offered /correlation-rules");

  const adminFleet = all("fleet", "admin");
  ok(!adminFleet.includes("/fleet-dashboard"), "admin is not offered /fleet-dashboard (superadmin-only)");
  ok(adminFleet.includes("/fleet-health"), "admin IS offered /fleet-health");

  // A viewer can still reach the pages that have no guard at all.
  const viewerAny = searchCatalog("", canAccessAs("viewer"), [], 100);
  ok(viewerAny.length > 0, `viewer still has ${viewerAny.length} reachable destinations`);
  ok(
    viewerAny.every((h) => !h.entry.effectiveRole || canAccessAs("viewer")(h.entry.effectiveRole)),
    "no result in the viewer's list requires a higher role",
  );
}

console.log("\n4. Recents influence order without overriding relevance");
{
  const withRecent = searchCatalog("", canAccessAs("admin"), ["/branding"]);
  ok(withRecent[0]?.entry.href === "/branding", "a recent destination leads the empty-query list");

  // Recency is a tie-breaker, not a takeover: searching for something specific
  // still wins over an unrelated recent page.
  const stillRelevant = top("cve");
  ok(
    searchCatalog("cve", canAccessAs("admin"), ["/branding"])[0]?.entry.href === stillRelevant,
    "a recent unrelated page does not hijack a specific query",
  );
}

console.log("\n5. The sidebar advertises only pages the role can open");
{
  // Mirrors the filter in AppShell's Sidebar. Viewer is exempt there (see the
  // comment on gateOnPageGuard) and is asserted separately below.
  const sidebarFor = (role: Role, gateOnPageGuard = true) =>
    NAV_SECTIONS
      .filter((s) => !s.minRole || canAccessAs(role)(s.minRole))
      .flatMap((s) =>
        s.items.filter((item) => {
          if (item.hidden) return false;
          const gate = gateOnPageGuard ? effectiveMinRole(item, s) : item.minRole;
          return !gate || canAccessAs(role)(gate);
        }).map((item) => ({ item, section: s })),
      );

  for (const role of ["analyst", "content_developer", "admin", "superadmin"] as Role[]) {
    const dead = sidebarFor(role)
      .filter(({ item, section }) => {
        const gate = effectiveMinRole(item, section);
        return gate && !canAccessAs(role)(gate);
      })
      .map(({ item }) => item.href);
    ok(dead.length === 0, `${role}: no sidebar item leads to Access Restricted${dead.length ? ` — ${dead.join(", ")}` : ""}`);
    ok(sidebarFor(role).length > 10, `${role}: still has a usable sidebar (${sidebarFor(role).length} items)`);
  }

  // The items this change removes are exactly the ones that could only 403.
  const analystNow = sidebarFor("analyst").map((e) => e.item.href);
  for (const href of ["/observability", "/agents", "/data-fields", "/notifications", "/correlation-rules", "/detection-rules"]) {
    ok(!analystNow.includes(href), `analyst no longer sees ${href} (its page requires a higher role)`);
  }
  ok(analystNow.includes("/queue") && analystNow.includes("/cases"),
    "…while the analyst's actual working pages stay put");

  // Viewer keeps the full map: nearly every page requires analyst, so gating
  // their sidebar by page guard would leave a freshly provisioned SSO user with
  // an empty app and no explanation.
  const viewerUngated = sidebarFor("viewer", false).length;
  const viewerGated = sidebarFor("viewer", true).length;
  // The floor was 50 while fifteen screens that are now tabs of four combined
  // screens (User Management, IOC Management, Log Search, Detections) were each
  // a sidebar entry. Fewer entries is the point; the property held is that a
  // viewer still sees the whole map rather than an empty app.
  // (35 then; 25 since twenty-six more screens became tabs of ten — dashboards,
  // vulnerabilities, attack analysis, network activity, entities, assets, risk.)
  // (…and 20 since Cases, Investigate, Detections and Help took in six more.)
  ok(viewerUngated > 20 && viewerUngated > viewerGated, `viewer's sidebar is the whole map, not gated down to nothing (${viewerUngated} items, ${viewerGated} if gated)`);
  ok(viewerGated < 5, `…and gating it on page guards would have left only ${viewerGated} — which is why viewer is exempt`);
}

console.log(`\n${failed === 0 ? "PASS" : "FAIL"} — ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);
