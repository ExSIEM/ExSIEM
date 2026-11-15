/** ExSIEM — release regression test. */
/**
 * Every quick action goes somewhere that exists, to a page that admits the
 * person who was shown it, and says what happened when it acts.
 *
 * WHAT WAS BROKEN ("Quick actions need to be fixed, they are broken" — beta
 * testers, relayed by the owner). Walked in a real browser against a
 * production build, as admin, analyst and viewer:
 *
 *   • SOAR Quick Actions (alert, offense and case pages): every one of the five
 *     buttons answered "Action failed. Please try again." for every user. The
 *     route answers a dispatch nothing could carry out with 502 and its own
 *     account of why; its body had no `message`, the only field the client's
 *     error path reads, and the panel threw the error away regardless. Two of
 *     the five — Create Ticket and Quarantine File — are verbs the route fails
 *     closed on in EVERY deployment, so they could never succeed. On a case the
 *     panel did not send the case, so the attempt never reached its timeline.
 *   • Dashboard: Export Data and Configure Models lead to admin pages; an
 *     analyst (the dashboard admits analysts) landed on "Access Restricted".
 *   • Phone dashboard: Run Playbook (and the SOAR tab) lead to a
 *     content-developer page; an analyst landed on "Access Restricted".
 *   • Home: "/" admits viewers; five of its six quick actions did not.
 *   • Create Offense, Acknowledge Alert and Generate Report only navigated.
 *
 * WHAT THIS READS AS GROUND TRUTH, not a pinned copy:
 *   - the routes App.tsx registers and the page component behind each;
 *   - each page's page-level RoleGuard (from its default export's body);
 *   - the routes the server registers (app.* and mounted router.* calls);
 *   - the verbs POST /api/soar/execute actually dispatches.
 *
 * Run: npx tsx tests/quick-actions-work.test.ts   (no database)
 */
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import { QUICK_ACTIONS, QUICK_ACTION_PARAMS, visibleQuickActions, quickActionParam, type QuickActionSurface } from "../client/src/lib/quickActions";
import { SOAR_QUICK_ACTIONS, soarFailureText } from "../client/src/components/SoarActionsPanel";
import { apiJson } from "../client/src/lib/queryClient";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const raw = (p: string) => readFileSync(join(ROOT, p), "utf8");
const code = (p: string) => stripComments(raw(p));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ── Ground truth: roles ──────────────────────────────────────────────────────
type Role = "viewer" | "analyst" | "content_developer" | "admin" | "superadmin";
const ROLE_ORDER = (/const ROLE_ORDER: Role\[\] = \[([^\]]+)\]/.exec(code("client/src/hooks/useRole.ts"))?.[1] ?? "")
  .split(",").map((s) => s.trim().replace(/^"|"$/g, "")).filter(Boolean) as Role[];
const rank = (r: string) => ROLE_ORDER.indexOf(r as Role);
const canAccessAs = (role: Role) => (minimum: Role) => rank(role) >= rank(minimum);
const maxRole = (a: Role, b: Role): Role => (rank(a) >= rank(b) ? a : b);

// ── Ground truth: client routes → page files ────────────────────────────────
const appSrc = code("client/src/App.tsx");
const componentFile = new Map<string, string>();
for (const m of appSrc.matchAll(/import (\w+) from "(?:@\/|\.\/)pages\/([\w-]+)";/g)) componentFile.set(m[1], `client/src/pages/${m[2]}.tsx`);
for (const m of appSrc.matchAll(/const (\w+)\s*=\s*lazyWithReload\(\(\) => import\("(?:@\/|\.\/)pages\/([\w-]+)"\)\)/g)) componentFile.set(m[1], `client/src/pages/${m[2]}.tsx`);
const routeFile = new Map<string, string>();
for (const m of appSrc.matchAll(/<Route path="([^"]+)" component=\{(\w+)\}/g)) routeFile.set(m[1], componentFile.get(m[2]) ?? "");
for (const m of appSrc.matchAll(/<Route path="([^"]+)">\{\(params\) => <(\w+)/g)) routeFile.set(m[1], componentFile.get(m[2]) ?? "");

/** The page-level RoleGuard of a page: the first guard in its default export that renders the access-denied page. */
function pageMinimum(file: string): Role | "unparsed" {
  if (!file || !existsSync(join(ROOT, file))) return "unparsed";
  const src = code(file);
  const name = /export default function (\w+)/.exec(src)?.[1] ?? /export default (\w+);/.exec(src)?.[1];
  if (!name) return "unparsed";
  const start = src.search(new RegExp(`function ${name}\\s*\\(`));
  const end = src.indexOf("\n}", start);
  if (start < 0 || end < 0) return "unparsed";
  const body = src.slice(start, end);
  for (const g of body.matchAll(/<(RoleGuard|AdminOnly|ContentDevOnly)\b([^>]*)>/g)) {
    const attrs = g[2];
    const fallback = /fallback=(?:"(\w+)"|\{([^}]*)\})/.exec(attrs);
    const isPage = fallback ? fallback[1] === "page" : g[1] === "RoleGuard"; // RoleGuard defaults to "page"; the shorthands to null
    if (!isPage) continue;
    if (g[1] === "AdminOnly") return "admin";
    if (g[1] === "ContentDevOnly") return "content_developer";
    const min = /minimum="(\w+)"/.exec(attrs)?.[1];
    return min && rank(min) >= 0 ? (min as Role) : "unparsed";
  }
  return "viewer";
}
/** A route served by a combined screen (pages/*-hub.tsx) is guarded by the page of the tab at that address. */
function pageFileFor(path: string): string {
  const file = routeFile.get(path) ?? "";
  if (!/-hub\.tsx$/.test(file) || file.endsWith("/agent-hub.tsx") || !existsSync(join(ROOT, file))) return file;
  const hub = code(file);
  const at = hub.indexOf(`path: "${path}"`);
  const page = at < 0 ? null : /import\("@\/pages\/([\w-]+)"\)/.exec(hub.slice(at))?.[1];
  return page ? `client/src/pages/${page}.tsx` : file;
}
const routeMinimum = (path: string) => pageMinimum(pageFileFor(path));

// ── Ground truth: server routes ─────────────────────────────────────────────
function* walk(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { if (name !== "node_modules") yield* walk(p); }
    else if (name.endsWith(".ts") && !/\.(test|spec)\.ts$/.test(name)) yield p;
  }
}
const routesTs = code("server/routes.ts");
const routerVarFile = new Map<string, string>();
for (const m of routesTs.matchAll(/import (\w+)(?:\s*,\s*\{[^}]*\})?\s+from\s+['"]\.\/([\w/-]+)['"]/g)) routerVarFile.set(m[1], `server/${m[2]}.ts`);
const mountOf = new Map<string, string>();
for (const m of routesTs.matchAll(/app\.use\(\s*(['"])(\/[^'"]+)\1\s*,([^;]*?)\)\s*;/g)) {
  const last = m[3].split(",").map((s) => s.trim()).filter(Boolean).pop() ?? "";
  const file = routerVarFile.get(last);
  if (file) mountOf.set(file, m[2]);
}
// A module whose routes are registered ON a mounted router (`registerXRoutes(router)`
// inside it — the alert list since the aggregated tenant view, the rule list, …)
// serves under that router's prefix too.
for (const [file, prefix] of [...mountOf]) {
  if (!existsSync(join(ROOT, file))) continue;
  const src = code(file);
  for (const m of src.matchAll(/import \{[^}]*\b(register\w+Routes)\b[^}]*\}\s+from\s+['"]\.\/([\w/-]+)['"]/g)) {
    if (new RegExp(`\\b${m[1]}\\(router\\b`).test(src)) mountOf.set(`${dirname(file)}/${m[2]}.ts`, prefix);
  }
}
// Template holes first: `${caseData?.id}` holds a "?" that is not a query string.
const norm = (p: string) => p.replace(/\$\{[^}]*\}/g, ":param").replace(/\?.*$/, "").replace(/:\w+/g, ":param").replace(/\/+$/, "");
const serverRoutes = new Set<string>();
for (const abs of walk(join(ROOT, "server"))) {
  const rel = relative(ROOT, abs).split("\\").join("/");
  const src = stripComments(readFileSync(abs, "utf8"));
  for (const m of src.matchAll(/\bapp\.(get|post|put|patch|delete)\(\s*(['"`])(\/api\/[^'"`]+)\2/g)) serverRoutes.add(`${m[1].toUpperCase()} ${norm(m[3])}`);
  const prefix = mountOf.get(rel);
  if (prefix) for (const m of src.matchAll(/\brouter\.(get|post|put|patch|delete)\(\s*(['"`])(\/[^'"`]*)\2/g)) serverRoutes.add(`${m[1].toUpperCase()} ${norm(prefix + m[3])}`);
}
const served = (method: string, url: string) => serverRoutes.has(`${method.toUpperCase()} ${norm(url)}`);

/** Every apiJson(url, method?) call in a slice of client source, as "METHOD /path". */
function apiCalls(src: string): string[] {
  const out: string[] = [];
  for (const m of src.matchAll(/apiJson(?:<[^>]*>)?\(\s*(["`])([^"`]+)\1(?:\s*,\s*"(\w+)")?/g)) out.push(`${(m[3] ?? "GET").toUpperCase()} ${m[2]}`);
  return out;
}
/** "METHOD /path" → [method, path]; a template path may itself hold spaces (`${a ?? ""}`). */
const splitCall = (c: string): [string, string] => { const i = c.indexOf(" "); return [c.slice(0, i), c.slice(i + 1)]; };
const slice = (src: string, from: string, to: string) => { const a = src.indexOf(from); const b = a < 0 ? -1 : src.indexOf(to, a + from.length); return a >= 0 && b > a ? src.slice(a, b) : ""; };

console.log("\n=== 0. the ground truth was read ===");
{
  ok(ROLE_ORDER.join(",") === "viewer,analyst,content_developer,admin,superadmin", `role order read from useRole.ts  [${ROLE_ORDER.join(",")}]`);
  ok(routeFile.size > 80, `App.tsx routes read  [${routeFile.size}]`);
  ok(serverRoutes.size > 500, `server routes read  [${serverRoutes.size}]`);
  ok(mountOf.get("server/routes/productionSiem.ts") === "/api/siem" && mountOf.get("server/mobileRoutes.ts") === "/api/mobile", "…including the routers' mount prefixes");
  // The parser is only as good as the pages it has been shown to read right.
  ok(routeMinimum("/data-export") === "admin" && routeMinimum("/soar-playbooks") === "content_developer"
    && routeMinimum("/offenses") === "analyst" && routeMinimum("/ueba") === "viewer" && routeMinimum("/") === "viewer",
    `page guards read  [/data-export ${routeMinimum("/data-export")}, /soar-playbooks ${routeMinimum("/soar-playbooks")}, /offenses ${routeMinimum("/offenses")}, /ueba ${routeMinimum("/ueba")} (guard inside a sub-component), / ${routeMinimum("/")}]`);
}

const SURFACE_FILE: Record<QuickActionSurface, string> = {
  home: "client/src/pages/home.tsx",
  dashboard: "client/src/pages/dashboard.tsx",
  mobile: "client/src/pages/mobile-dashboard.tsx",
};
const SURFACE_ROUTE: Record<QuickActionSurface, string> = { home: "/", dashboard: "/dashboard", mobile: "/mobile" };

console.log("\n=== 1. every navigation quick action: a registered route, a page that admits whoever sees it ===");
for (const surface of Object.keys(QUICK_ACTIONS) as QuickActionSurface[]) {
  const surfaceMin = routeMinimum(SURFACE_ROUTE[surface]);
  ok(surfaceMin !== "unparsed" && routeFile.get(SURFACE_ROUTE[surface]) === SURFACE_FILE[surface], `${surface}: the surface is ${SURFACE_ROUTE[surface]} (${SURFACE_FILE[surface]}), guard ${surfaceMin}`);
  for (const a of QUICK_ACTIONS[surface]) {
    const [path, query = ""] = a.href.split("?");
    ok(routeFile.has(path), `${surface} · ${a.label}: ${path} is a route App.tsx registers`);
    const pageMin = routeMinimum(path);
    ok(pageMin !== "unparsed", `${surface} · ${a.label}: ${routeFile.get(path)}'s page guard was read  [${pageMin}]`);
    if (pageMin === "unparsed" || surfaceMin === "unparsed") continue;
    const want = maxRole(pageMin, surfaceMin);
    ok(a.minimum === want, `${surface} · ${a.label}: shown from ${a.minimum} up — exactly the roles ${path} admits on this surface  [page ${pageMin}, surface ${surfaceMin}]`);
    for (const [key, value] of new URLSearchParams(query)) {
      const owner = (QUICK_ACTION_PARAMS as Record<string, string>)[key];
      ok(owner === path, `${surface} · ${a.label}: ?${key}= is a declared quick-action parameter of ${path}  [${owner ?? "undeclared"}]`);
      const target = code(pageFileFor(path));
      ok(new RegExp(`quickActionParam\\([^)]*,\\s*"${key}"\\)`).test(target), `${surface} · ${a.label}: ${pageFileFor(path)} reads ?${key}=`);
      ok(value.length > 0, `${surface} · ${a.label}: ?${key}= carries a value  [${value}]`);
    }
  }
  const ids = QUICK_ACTIONS[surface].map((a) => a.id);
  ok(new Set(ids).size === ids.length, `${surface}: action ids are unique`);
}

console.log("\n=== 2. each surface renders the list, filtered by role — no hard-coded shortcut beside it ===");
for (const surface of Object.keys(QUICK_ACTIONS) as QuickActionSurface[]) {
  const src = code(SURFACE_FILE[surface]);
  ok(new RegExp(`visibleQuickActions\\("${surface}", canAccess\\)`).test(src) && /const \{ canAccess \} = useRole\(\);/.test(src),
    `${surface}: renders visibleQuickActions("${surface}", canAccess) with the viewer's own role`);
  const at = src.indexOf("Quick Actions");
  const card = at >= 0 ? src.slice(at, at + 1600) : "";
  ok(card.length > 0 && /quickActions\.map\(/.test(card), `${surface}: the Quick Actions card maps that list`);
  ok(card.length > 0 && !/navigate\("\//.test(card) && !/href="\//.test(card), `${surface}: …and holds no hard-coded route of its own`);
}
ok(!/<Link[^>]*>\s*<a\b/.test(code("client/src/pages/home.tsx").slice(code("client/src/pages/home.tsx").indexOf("Quick Actions"))),
  "home: a quick action is one anchor (wouter's Link renders the <a>; an <a> inside it nested two)");

console.log("\n=== 3. what each role is shown, and what it lands on ===");
{
  const shown = (surface: QuickActionSurface, role: Role) => visibleQuickActions(surface, canAccessAs(role)).map((a) => a.id);
  for (const role of ROLE_ORDER) {
    for (const surface of Object.keys(QUICK_ACTIONS) as QuickActionSurface[]) {
      const surfaceMin = routeMinimum(SURFACE_ROUTE[surface]);
      if (surfaceMin === "unparsed" || rank(role) < rank(surfaceMin)) continue; // cannot open the surface at all
      const dead = visibleQuickActions(surface, canAccessAs(role)).filter((a) => { const m = routeMinimum(a.href.split("?")[0]); return m === "unparsed" || rank(role) < rank(m); });
      ok(dead.length === 0, `${role} on ${surface}: no shortcut lands on "Access Restricted"  ${dead.map((a) => a.label).join(", ")}`);
      const hidden = QUICK_ACTIONS[surface].filter((a) => !shown(surface, role).includes(a.id) && rank(role) >= rank(routeMinimum(a.href.split("?")[0]) as Role));
      ok(hidden.length === 0, `${role} on ${surface}: no shortcut its page would admit is hidden  ${hidden.map((a) => a.label).join(", ")}`);
    }
  }
  ok(shown("dashboard", "analyst").join() === "report", `analyst on the dashboard: Generate Report only  [${shown("dashboard", "analyst")}]`);
  ok(shown("dashboard", "admin").join() === "report,export,models", `admin on the dashboard: all three  [${shown("dashboard", "admin")}]`);
  ok(!shown("mobile", "analyst").includes("playbook") && shown("mobile", "content_developer").includes("playbook"), "phone: Run Playbook from content developer up");
  ok(shown("home", "viewer").join() === "ueba" && shown("home", "analyst").length === 6, `home: a viewer gets the one page a viewer can open  [${shown("home", "viewer")}]`);
}

console.log("\n=== 4. the three labels that only navigated now do what they say ===");
{
  ok(quickActionParam("?new=1", "new") === "1" && quickActionParam("new=1", "new") === "1", "quickActionParam reads with and without the leading ?");
  ok(quickActionParam("", "new") === null && quickActionParam("?new=", "new") === null && quickActionParam("?x=1", "new") === null, "…and answers null for absent or empty");
  ok(quickActionParam("?status=new&q=x", "status") === "new", "…among other parameters");
  const off = code("client/src/pages/offenses.tsx");
  ok(/useState\(\(\) => quickActionParam\(searchString, "new"\) === "1"\)/.test(off) && /const \[isCreateModalOpen, setIsCreateModalOpen\] = useState\(\(\) => quickActionParam/.test(off),
    "offenses: ?new=1 opens the Create Offense dialog on arrival");
  ok(off.indexOf("const searchString = useSearch();") < off.indexOf("quickActionParam(searchString"), "…reading the query before the URL sync rewrites it (so a reload does not reopen it)");
  const al = code("client/src/pages/siem-alerts.tsx");
  ok(/const s = quickActionParam\(window\.location\.search, "status"\);\s*return s && Object\.prototype\.hasOwnProperty\.call\(statusColors, s\) \? s : "all";/.test(al),
    "siem-alerts: ?status= sets the opening filter, only to a status this page knows");
  const statusKeys = [...(slice(al, "const statusColors", "};").matchAll(/^\s*(\w+):/gm))].map((m) => m[1]);
  const selectValues = [...slice(al, 'data-testid="select-status"', "</Select>").matchAll(/SelectItem value="(\w+)"/g)].map((m) => m[1]).filter((v) => v !== "all");
  ok(statusKeys.includes("new") && selectValues.includes("new"), `…and "new" is one of them, offered by its status filter  [${statusKeys}]`);
  ok(selectValues.every((v) => statusKeys.includes(v)), `…every status the filter offers is one ?status= accepts  [${selectValues}]`);
  const ex = code("client/src/pages/executive-dashboard.tsx");
  ok(/const \[showReport, setShowReport\] = useState\(\(\) => quickActionParam\(window\.location\.search, "report"\) === "1"\);/.test(ex), "executive-dashboard: ?report=1 opens the board report");
}

console.log("\n=== 5. the phone's SOAR tab is the same page as Run Playbook, held to the same guard ===");
{
  const mob = code("client/src/pages/mobile-dashboard.tsx");
  const gate = /\.filter\(\(t\) => t\.id !== "soar" \|\| canAccess\("(\w+)"\)\)/.exec(mob)?.[1];
  ok(/tab === "soar"\) navigate\("\/soar-playbooks"\)/.test(mob), "the SOAR tab opens /soar-playbooks");
  ok(gate === routeMinimum("/soar-playbooks"), `…and is shown from the role that page admits  [tab ${gate}, page ${routeMinimum("/soar-playbooks")}]`);
  const navs = [...mob.matchAll(/navigate\("(\/[^"?]*)/g)].map((m) => m[1]);
  ok(navs.length >= 4 && navs.every((p) => routeFile.has(p)), `every other route the phone dashboard opens is registered  [${navs.join(" ")}]`);
}

console.log("\n=== 6. SOAR Quick Actions: only verbs the route carries out, the route's own answer shown ===");
{
  const exec = slice(routesTs, 'app.post("/api/soar/execute"', 'app.get("/api/soar/actions"');
  ok(exec.length > 0, "the execute handler was located");
  const branch = /if \(((?:actionType === "\w+"(?:\s*\|\|\s*)?)+)\) \{\s*const \{ dispatchContainment \}/.exec(exec)?.[1] ?? "";
  const dispatched = [...branch.matchAll(/"(\w+)"/g)].map((m) => m[1]).sort();
  const offered = SOAR_QUICK_ACTIONS.map((a) => a.id as string).sort();
  ok(dispatched.length === 3, `the verbs the route dispatches were read  [${dispatched}]`);
  ok(offered.every((v) => dispatched.includes(v)), `every button is a verb the route can carry out  [offered ${offered}]`);
  ok(dispatched.every((v) => offered.includes(v)), "…and every verb it can carry out has a button");
  ok(/has no configured integration in this deployment/.test(exec), "the route still fails closed on verbs it cannot carry out (for API callers)");

  const panel = code("client/src/components/SoarActionsPanel.tsx");
  const calls = apiCalls(panel);
  ok(calls.some((c) => c === "POST /api/soar/execute") && calls.some((c) => c.startsWith("GET /api/soar/actions")), `the panel calls execute and the recent-actions list  [${calls.join(" | ")}]`);
  for (const c of calls) { const [m, u] = splitCall(c); ok(served(m, u), `server registers ${m} ${norm(u)}`); }
  ok(/caseId\?: string;/.test(slice(panel, "interface SoarActionsPanelProps", "}")), "the panel takes the case it is on");
  ok(/executeMutation\.mutate\(\{[^}]*\bcaseId,[^}]*\}\)/.test(panel), "…and sends it with the action");
  const onError = slice(panel, "onError: (err, vars) => {", "},");
  ok(/result: soarFailureText\(err\)/.test(onError) && !/try again/i.test(panel), "a failure shows the route's own words, never \"try again\"");
  ok(/refreshAfterExecute\(\);/.test(onError) && /refreshAfterExecute\(\);/.test(slice(panel, "onSuccess: (data, vars) => {", "},")),
    "…and either outcome refreshes the recent actions (the row was written either way)");
  ok(/invalidateQueries\(\{ queryKey: actionsQueryKey \}\)/.test(slice(panel, "const refreshAfterExecute", "};")) && /if \(caseId\) void queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/cases\/\$\{caseId\}`\] \}\)/.test(panel),
    "…and, on a case, the case — its timeline has the row");
  const detail = code("client/src/pages/case-detail.tsx");
  ok(/<SoarActionsPanel offenseId=\{caseData\.offenseId\} caseId=\{caseData\.id\}/.test(detail), "the case page hands the panel its case");
}

console.log("\n=== 7. the route's reason reaches the panel — through production's error sanitizer and the real client transport ===");
await (async () => {
  // The first version of this fix copied the reason into `message`. Measured in
  // a production build, that made it WORSE: errorSanitizer replaces any 5xx whose
  // message is over 120 characters with { error: "Internal server error" }, so
  // the panel showed exactly that. The body the route sends is read from source
  // and pushed through the real sanitizer, then through the real apiJson.
  const exec = slice(routesTs, 'app.post("/api/soar/execute"', 'app.get("/api/soar/actions"');
  const keys = [...(/res\.status\(status === "success" \? 201 : 502\)\.json\(\{([^}]*)\}\)/.exec(exec)?.[1] ?? "").matchAll(/(\w+):/g)].map((m) => m[1]);
  ok(keys.includes("status") && keys.includes("result"), `the route answers its outcome as status + result  [${keys}]`);
  ok(!keys.includes("message") && !keys.includes("error"), "…with no message/error key, which production would sanitize the whole body over");
  const reason = "NOT CONTAINED — no live agent covers '203.0.113.7'; firewall: no network-firewall connector configured for this tenant. No endpoint agent or response connector could carry out block_ip on 203.0.113.7.";
  const body = Object.fromEntries(keys.map((k) => [k, k === "status" ? "failed" : k === "result" ? reason : `${k}-value`]));
  // securityHardening's import graph reaches server/db.ts, which refuses to load
  // without a URL; nothing here connects (the same idiom as the other no-DB gates).
  process.env.DATABASE_URL ??= "postgresql://unused:unused@127.0.0.1:1/unused";
  const { errorSanitizer } = await import("../server/securityHardening");
  const inProduction = (b: unknown): any => {
    let sent: unknown;
    const res: any = { statusCode: 502, json: (x: unknown) => { sent = x; return res; } };
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try { errorSanitizer({ path: "/api/soar/execute", method: "POST", ip: "127.0.0.1" } as any, res, () => {}); res.json(b); }
    finally { process.env.NODE_ENV = prev; }
    return sent;
  };
  const delivered = inProduction(body);
  ok(delivered?.result === reason, "in production the 502 body reaches the browser intact");
  ok(inProduction({ ...body, message: reason })?.error === "Internal server error", "(…a `message` carrying the reason would have had the body replaced — the sanitizer is live in this check)");

  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = (async () => new Response(JSON.stringify(delivered), { status: 502, headers: { "content-type": "application/json" } })) as any;
    const err = await apiJson("/api/soar/execute", "POST", { actionType: "block_ip", target: "203.0.113.7" }).then(() => null, (e) => e);
    ok(err instanceof Error && soarFailureText(err) === reason, `apiJson and the panel read it as the route's reason  [${String(err?.message).slice(0, 70)}…]`);
    globalThis.fetch = (async () => new Response(JSON.stringify({ status: "failed" }), { status: 502, headers: { "content-type": "application/json" } })) as any;
    const bare = await apiJson("/api/soar/execute", "POST", {}).then(() => null, (e) => e);
    ok(bare instanceof Error && bare.message.length > 0, `a failure with no reason still reads as a failure  ["${String(bare?.message)}"]`);
  } finally {
    globalThis.fetch = realFetch;
  }
  ok(soarFailureText(new Error("")).length > 0 && !/try again/i.test(soarFailureText(new Error(""))), "an empty error still says something, and not \"try again\"");
  ok(soarFailureText(new Error("You don't have permission to perform this action.")) === "You don't have permission to perform this action.", "a refusal is shown as refused");
})();

console.log("\n=== 8. the case's own quick actions call routes the server serves ===");
{
  const detail = code("client/src/pages/case-detail.tsx");
  const wired = [
    ...apiCalls(slice(detail, "const updateMutation = useMutation({", "});")),
    ...apiCalls(slice(detail, "const takeNext = useMutation({", "});")),
  ];
  ok(wired.includes("PATCH /api/cases/${caseId}") && wired.includes("POST /api/cases/take-next"), `status, assign, escalate and resolve PATCH the case; Take next posts take-next  [${wired.join(" | ")}]`);
  const tuneUrl = /proposalsUrl=\{`([^`]+)`\}/.exec(detail)?.[1] ?? "";
  const tune = code("client/src/components/TuneDialog.tsx");
  ok(/apiJson<TuningProposalSet>\(proposalsUrl, "POST", \{\}\)/.test(tune) && tuneUrl.length > 0, `Tune this out posts the case's tuning proposals  [${tuneUrl}]`);
  for (const c of [...wired, `POST ${tuneUrl}`, ...apiCalls(tune)]) { const [m, u] = splitCall(c); ok(served(m, u), `server registers ${m} ${norm(u)}`); }
  const mob = code("client/src/pages/mobile-dashboard.tsx");
  for (const c of apiCalls(mob)) { const [m, u] = splitCall(c); ok(served(m, u), `phone dashboard: server registers ${m} ${norm(u)}`); }
}

console.log("\n=== 9. the front door says so ===");
{
  const readme = raw("README.md") + "\n" + raw("docs/API_QUICK_REFERENCE.md");
  ok(/\*\*SOAR Quick\s+Actions\*\*[\s\S]{0,200}Block IP, Isolate Host, Disable User[\s\S]{0,200}which effector\s+is missing/.test(readme),
    "README: the SOAR Quick Actions are the three verbs the route dispatches, and they show its answer");
  ok(/\*\*Quick actions\*\* on the home page, the dashboard and the phone dashboard follow the same rule/.test(readme),
    "README: quick actions are shown only to a role their page admits");
}

console.log(`\n=== quick-actions-work: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
