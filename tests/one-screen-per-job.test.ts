/** ExSIEM — release regression test. */
/**
 * One screen per job: no page carries its own copy of another page's work.
 *
 * WHERE THIS CAME FROM. Three jobs each had two places to do them:
 *
 *   - users          the Users page, and a second user list on the Roles page
 *   - the audit log  Security Audit Logs, and a second list on the Roles page
 *                    (50 rows of an older feed, /api/security-logs)
 *   - reference sets the Reference Sets page, and a second editor on IOC Management
 *
 * The copies drifted. The second user list missed the tenant grants, password
 * reset and paging the page had; the second reference-set editor had a
 * public/private switch the server ignores and no way to see a set's values.
 * An analyst could not tell which one was the real one.
 *
 * Now Users + Roles + Security Audit Logs are ONE screen, User Management, and
 * reference sets are managed inside IOC Management. In both cases the tab IS
 * the real screen (rendered `embedded`), not a re-implementation.
 *
 * WHAT IT HOLDS.
 *   1. User Management embeds the Users screen and the audit log, and has no
 *      user create/edit/delete or audit query of its own.
 *   2. IOC Management embeds the Reference Sets screen and has no reference-set
 *      create/update of its own.
 *   3. The old addresses still open the right tab; the sidebar shows one entry
 *      per job (the others are search-only).
 *   4. An embedded screen draws no page header of its own.
 *   5. Log Search (search, saved, live, other instances) and Detections (live
 *      rules, suppression, drafts, Sigma, endpoint scan, rule feeds) are each
 *      one sidebar entry whose tabs are the existing screens at their old
 *      addresses; the hub files hold no data access of their own.
 *
 * Shown to fail: put a `apiJson("/api/users", "POST", …)` mutation back in
 * roles.tsx, or un-hide the Roles entry in the navigation.
 *
 * Run: npx tsx tests/one-screen-per-job.test.ts
 */
import fs from "node:fs";
import path from "node:path";

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};
const ROOT = path.resolve(import.meta.dirname, "..");
const read = (p: string) => fs.readFileSync(path.join(ROOT, p), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "");

const roles = read("client/src/pages/roles.tsx");
const ioc = read("client/src/pages/ioc-management.tsx");
const app = read("client/src/App.tsx");
const nav = fs.readFileSync(path.join(ROOT, "client/src/lib/navigation.ts"), "utf8");

console.log("\n── 1. User Management: the tabs are the real screens ──");
ok(/title="User Management"/.test(roles), "the screen is called User Management");
ok(/<UsersPanel embedded \/>/.test(roles) && /import UsersPanel from "@\/pages\/users"/.test(roles), "its Users tab is the Users screen");
ok(/<SecurityAuditLogs embedded \/>/.test(roles) && /import SecurityAuditLogs from "@\/pages\/security-audit-logs"/.test(roles), "its Audit tab is the security audit log");
ok(!/apiJson\(\s*["'`]\/api\/users["'`],\s*["']POST["']/.test(roles) && !/apiJson\(`\/api\/users\/\$\{[^}]+\}`,\s*["'](?:PATCH|DELETE)["']/.test(roles),
  "it creates, edits and deletes no user itself");
ok(!/\/api\/security-logs/.test(roles) && !/input-search-users/.test(roles), "it has no audit query and no user search of its own");
for (const t of ["users", "roles", "mfa", "sessions", "audit"]) {
  ok(new RegExp(`<TabsTrigger value="${t}"`).test(roles) && new RegExp(`<TabsContent value="${t}"`).test(roles), `the ${t} tab is there`);
}
ok(roles.indexOf('<TabsTrigger value="users"') < roles.indexOf('<TabsTrigger value="roles"'), "Users comes first — it is what the screen is named for");

console.log("\n── 2. IOC Management: reference sets are managed here, by the one editor ──");
ok(/<ReferenceSetsPage embedded \/>/.test(ioc) && /import ReferenceSetsPage from "@\/pages\/reference-sets"/.test(ioc), "its Reference Sets tab is the Reference Sets screen");
ok(!/apiJson\(\s*["'`]\/api\/reference-sets["'`],\s*["']POST["']/.test(ioc) && !/apiJson\(`\/api\/reference-sets\/\$\{[^}]+\}`,\s*["']PATCH["']/.test(ioc),
  "it creates and updates no reference set itself");
ok(!/showAddRefSet|editingRefSet|viewingRefSet/.test(ioc), "the second editor's dialogs are gone");

console.log("\n── 3. addresses and the sidebar ──");
ok(/<Route path="\/users" component=\{Roles\} \/>/.test(app) && /<Route path="\/roles" component=\{Roles\} \/>/.test(app) && /<Route path="\/security-audit-logs" component=\{Roles\} \/>/.test(app),
  "/users, /roles and /security-audit-logs all open User Management");
ok(/pathname\.startsWith\("\/roles"\)\) return "roles"/.test(roles) && /pathname\.startsWith\("\/security-audit-logs"\)\) return "audit"/.test(roles), "…each on its own tab");
ok(/<Route path="\/reference-sets" component=\{IOCManagement\} \/>/.test(app) && /const onRefSets = location\.startsWith\("\/reference-sets"\);/.test(ioc) && /const activeTab = onRefSets \? "refsets" : innerTab;/.test(ioc), "/reference-sets opens IOC Management on its Reference Sets tab");
const entry = (href: string) => nav.match(new RegExp(`label: "([^"]+)", href: "${href}"[^\\n]*`))?.[0] ?? "";
ok(/label: "User Management"/.test(entry("/users")) && !/hidden: true/.test(entry("/users")), "the sidebar shows User Management");
for (const href of ["/roles", "/security-audit-logs", "/reference-sets"]) {
  ok(/hidden: true/.test(entry(href)), `${href} is search-only, not a second sidebar entry  [${entry(href).slice(0, 60)}]`);
}
ok(!/hidden: true/.test(entry("/ioc-management")), "the sidebar shows IOC Management");
ok(/"security-audit-logs": "User Management"/.test(nav) && /"reference-sets": "IOC Management"/.test(nav), "the header names the screen a tab belongs to, not the tab's old page");

ok(/const activeTab = tabForLocation\(location, useSearch\(\)\);/.test(roles) && !/useState<string>\(\(\) => tabForLocation/.test(roles),
  "the open tab is read from the address, so a link to another tab of the open screen switches it");

console.log("\n── 5. Log Search and Detections: several sidebar entries each became one screen ──");
{
  const tabbed = read("client/src/components/layout/TabbedScreen.tsx");
  ok(/\{Screen \? <Screen embedded \/>/.test(tabbed) && /navigate\(t\.path, \{ replace: true \}\)/.test(tabbed) && /tabForPath\(tabs, location\)/.test(tabbed),
    "a tabbed screen renders the real screen embedded, and its tab is the address");
  const hubs: Array<[string, string, string, Array<[string, string]>]> = [
    ["client/src/pages/search-hub.tsx", "SearchHub", "Log Search", [["/log-search", "log-search"], ["/saved-searches", "saved-searches"], ["/live-logs", "live-logs"], ["/federated-search", "federated-search"]]],
    ["client/src/pages/detections-hub.tsx", "DetectionsHub", "Detections", [["/correlation-rules", "correlation-rules"], ["/suppression-rules", "suppression-rules"], ["/detection-rules", "detection-rules"], ["/sigma-rules", "sigma-rules"], ["/threat-rules", "threat-rules"], ["/detection-content", "detection-content"]]],
  ];
  for (const [file, comp, title, tabs] of hubs) {
    const hub = read(file);
    ok(new RegExp(`<TabbedScreen title="${title}"`).test(hub), `${title} is a tabbed screen`);
    for (const [addr, page] of tabs) {
      ok(new RegExp(`path: "${addr}"[^\\n]*`).test(hub) && hub.includes(`import("@/pages/${page}")`) && new RegExp(`<Route path="${addr}" component=\\{${comp}\\} />`).test(app),
        `${addr} is a tab of ${title}: the real ${page} screen, at its old address`);
      const src = read(`client/src/pages/${page}.tsx`);
      ok(/\{ embedded = false \}: \{ embedded\?: boolean \}/.test(src) && (!/<SIEMNavigation/.test(src) || /\{!embedded && <SIEMNavigation/.test(src)),
        `${page}.tsx draws no page header when embedded`);
    }
    // No tab's page may be re-implemented inside the hub: the hub file holds no data access at all.
    ok(!/useQuery|useMutation|apiJson|apiRequest|fetch\(/.test(hub), `${file} has no data access of its own — it only arranges screens`);
  }
  for (const href of ["/saved-searches", "/live-logs", "/federated-search", "/correlation-rules", "/detection-rules", "/sigma-rules", "/suppression-rules", "/threat-rules", "/detection-content"]) {
    ok(/hidden: true/.test(entry(href)), `${href} is search-only, not its own sidebar entry`);
  }
  ok(!/hidden: true/.test(entry("/log-search")) && /label: "Detections"/.test(entry("/detections")) && !/hidden: true/.test(entry("/detections")) && /requires: "analyst"/.test(entry("/detections")),
    "the sidebar shows Log Search and Detections — Detections to analysts too, whose tab is Suppression");
  ok(/<Route path="\/detections" component=\{DetectionsHub\} \/>/.test(app) && /"detections"/.test(read("server/deceptionEngine.ts")), "/detections is routed, and reserved on the server");
  const det = read("client/src/pages/detections-hub.tsx");
  ok(/id: "suppression"[^\n]*minRole: "analyst"/.test(det) && /id: "live"[^\n]*minRole: "content_developer"/.test(det) && /id: "feeds"[^\n]*minRole: "admin"/.test(det),
    "each Detections tab is shown only to the role its screen is for");
  ok(/"sigma-rules": "\/detections"/.test(nav) && /roles: "\/users"/.test(nav) && /navHomeFor\(location\) === item\.href/.test(read("client/src/components/AppShell.tsx")),
    "the sidebar highlights the screen a tab address belongs to");
  ok(/"saved-searches": "Log Search"/.test(nav) && /"sigma-rules": "Detections"/.test(nav), "the header names the screen each of those addresses belongs to");
}

console.log("\n── 4. an embedded screen has no header of its own ──");
for (const f of ["users", "security-audit-logs", "reference-sets"]) {
  const src = read(`client/src/pages/${f}.tsx`);
  ok(/\{ embedded = false \}: \{ embedded\?: boolean \}/.test(src) && /<EmbeddableHeader embedded=\{embedded\}/.test(src) && /<EmbeddableBody embedded=\{embedded\}>/.test(src) && !/<SIEMNavigation/.test(src),
    `${f}.tsx renders through the embeddable shell`);
}
const shell = read("client/src/components/layout/Embeddable.tsx");
ok(/if \(!embedded\) return <SIEMNavigation/.test(shell) && /embedded \? <div className="space-y-6">/.test(shell), "…which draws the page header and page body only when it is a page");

console.log(`\n${failed === 0 ? "✅" : "❌"} one-screen-per-job: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
