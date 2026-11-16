/** ExSIEM — release regression test. */
/**
 * The buttons along the top of Log Management do what they say.
 *
 * Beta report (relayed by the project owner): "Moving from Engineering data to
 * log management buttons on the top do not work/function." Reproduced on
 * 8f383feb in a real browser: arriving from Log Sources through the
 * ENGINEERING · DATA sidebar, the six tabs along the top — All Logs,
 * Application, Audit, Security, Performance, Errors — each sent `logType=` and
 * got back the same 50 rows and the same four numbers. "Errors" listed INFO,
 * WARN and DEBUG rows under "Viewing error logs". The server never applied the
 * parameter: GET /api/logs/management did not read it, GET /api/logs/analytics
 * and GET /api/logs/export accepted it and dropped it. On a phone the last
 * three tabs also sat off the right edge of the screen.
 *
 * And on the pages around it: "Back to Dashboard" (Assets) and "Back to Home"
 * (Network Hierarchy) were window.history.back() — arriving from Log
 * Management, "Back to Dashboard" took you back to Log Management.
 *
 * Sections:
 *   1. DB-free — the page renders one tab per shared/logTypes.ts entry (react-
 *      dom/server), each type turns into a real narrowing condition and an
 *      unknown one narrows to nothing, the tab strip wraps, a tab change goes
 *      back to page one; every ENGINEERING · DATA page's "Back to X" goes to X.
 *   2. The real routes over HTTP (express + registerRoutes + a stand-in
 *      session) against rows of known category and level: for every tab the
 *      list, the analytics cards and the export return exactly the rows that
 *      tab names — and an unknown type returns none rather than all.
 *
 * NOT exercised here: a browser. The click-through that reproduced the report
 * is recorded in the commit's report, not repeated by CI.
 *
 * Run: npx tsx tests/log-management-top-buttons-work.test.ts
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PgDialect } from "drizzle-orm/pg-core";
import { requireLiveDb } from "./_require-live-db";

// Real-strength throwaway secrets: server/auth.ts refuses a placeholder.
process.env.SESSION_SECRET ??= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ??= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ??= "true";
if (!process.env.DATABASE_URL) process.env.__LMTB_NO_DB = "1";
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";

(globalThis as any).React = React;
(globalThis as any).__APP_VERSION__ = "test";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { LOG_TYPES, categoryHasWord } = await import("../shared/logTypes");
const { logTypeWhere, logWindowStart } = await import("../server/logManagementFilters");

console.log("\n── 1a. the page renders one tab per log type the server knows ──");
{
  const { QueryClient, QueryClientProvider } = await import("@tanstack/react-query");
  const { Router } = await import("wouter");
  const { TooltipProvider } = await import("../client/src/components/ui/tooltip");
  const Page = (await import("../client/src/pages/log-management")).default;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false, queryFn: async () => null } } });
  qc.setQueryData(["/api/auth/user"], { id: "u", email: "a@example.test", role: "admin" });
  const html = renderToStaticMarkup(React.createElement(QueryClientProvider, { client: qc },
    React.createElement(TooltipProvider, null, React.createElement(Router, { ssrPath: "/log-management" }, React.createElement(Page)))));
  const tabs = [...html.matchAll(/<button[^>]*role="tab"[^>]*>/g)].map((m) => m[0]);
  const values = tabs.map((t) => /data-testid="tab-log-type-([\w-]+)"/.exec(t)?.[1]);
  ok(values.join() === LOG_TYPES.map((t) => t.value).join(),
    `the tabs are shared/logTypes.ts, in order  [${values.join(", ")}]`);
  ok(tabs.every((t, i) => t.includes(`title="${LOG_TYPES[i].selects}"`)), "…each says what it selects");
  const list = /<div[^>]*role="tablist"[^>]*>/.exec(html)?.[0] ?? "";
  ok(/flex-wrap/.test(list), "the tab strip wraps, so no tab sits off a phone's screen");
  const page = read("client/src/pages/log-management.tsx");
  ok(/onValueChange=\{\(value\) => setQuery\(prev => \(\{ \.\.\.prev, logType: value as LogTypeValue, offset: 0 \}\)\)\}/.test(page),
    "a tab change goes back to the first page of the new answer");
  ok(!/const LOG_TYPES = \[/.test(page), "the page keeps no tab list of its own");
}

console.log("\n── 1b. every type narrows, and an unknown one narrows to nothing ──");
{
  const dialect = new PgDialect();
  const q = (v: unknown) => { const c = logTypeWhere(v); return c ? dialect.sqlToQuery(c) : undefined; };
  ok(q("all") === undefined && q("") === undefined && q(undefined) === undefined, "All Logs (and no type) narrows nothing");
  for (const t of LOG_TYPES) {
    if (t.value === "all") continue;
    const r = q(t.value);
    const want = "level" in t && t.level ? /"level" = \$1/ : /"category" ~\* \$1/;
    ok(!!r && want.test(r.sql) && r.params.length === 1, `${t.label} → ${r?.sql} ${JSON.stringify(r?.params)}`);
  }
  for (const bad of ["bogus", ["error", "audit"], 7]) {
    ok(q(bad)?.sql === "false", `an unknown type (${JSON.stringify(bad)}) matches no row — never every row`);
  }
  ok(categoryHasWord("cloud_audit", "audit") && categoryHasWord("Cloud-Audit", "audit") && !categoryHasWord("auditd", "audit")
    && categoryHasWord("application_security", "security") && categoryHasWord("application_security", "application"),
    "the category rule is a whole word, spelling folded");
  const now = new Date("2026-10-26T12:00:00Z");
  ok(logWindowStart("7d", now).toISOString() === "2026-10-19T12:00:00.000Z" && logWindowStart("constructor", now).toISOString() === "2026-10-25T12:00:00.000Z",
    "one window table for list, export and cards; anything unknown is 24h");
  const routes = read("server/routes.ts");
  const between = (a: string, b: string) => routes.slice(routes.indexOf(a), routes.indexOf(b, routes.indexOf(a) + 1));
  const mgmt = between('app.get("/api/logs/management"', 'app.get("/api/logs/analytics"');
  const exp = between('app.get("/api/logs/export"', "app.");
  ok(/logType: logType as string \| undefined,/.test(mgmt), "the list route hands the tab to storage");
  ok(/logType: logType as string \| undefined,/.test(exp), "…and so does the export");
  ok(/logTypeWhere\(logType\)/.test(read("server/logAnalytics.ts")), "…and the cards apply the same condition");
}

console.log("\n── 1c. ENGINEERING · DATA pages: a \"Back to X\" button goes to X ──");
{
  const { NAV_SECTIONS } = await import("../client/src/lib/navigation");
  const app = read("client/src/App.tsx");
  const section = NAV_SECTIONS.find((s) => s.label === "ENGINEERING · DATA")!;
  const PLACES: Record<string, string> = { Home: "/", Dashboard: "/dashboard", Dashboards: "/custom-dashboards" };
  let seen = 0;
  for (const item of section.items) {
    const comp = new RegExp(`<Route path="${item.href}" component=\\{(\\w+)\\}`).exec(app)?.[1];
    const mod = comp && new RegExp(`const ${comp}\\s*=\\s*lazyWithReload\\(\\(\\) => import\\("(?:@/pages/|\\./pages/)([\\w-]+)"\\)\\)`).exec(app)?.[1];
    ok(!!mod, `${item.href} resolves to a page module through App.tsx`);
    if (!mod) continue;
    // A combined screen (pages/*-hub.tsx) holds no buttons of its own: its
    // tabs are the pages, so read those.
    const own = read(`client/src/pages/${mod}.tsx`);
    const src = /-hub$/.test(mod)
      ? [...own.matchAll(/import\("@\/pages\/([\w-]+)"\)/g)].map((t) => read(`client/src/pages/${t[1]}.tsx`)).join("\n")
      : own;
    // Each "Back to <Place>" label, and the <Button …> it is the text of: the
    // stretch from that Button's opening tag to the label (an onClick holds
    // `=>`, so the tag cannot be cut at its first ">").
    for (const m of src.matchAll(/>\s*(?:<[^<>]+\/>\s*)?Back to (\w+)\s*</g)) {
      const open = src.lastIndexOf("<Button", m.index!);
      const tag = open >= 0 ? src.slice(open, m.index! + 1) : "";
      if (!tag || tag.includes("</Button>")) continue;
      seen++;
      const place = m[1];
      ok(!/history\.back/.test(tag), `${item.href}: "Back to ${place}" does not just go back in history`);
      ok(PLACES[place] !== undefined && tag.includes(`navigate("${PLACES[place]}")`), `${item.href}: "Back to ${place}" goes to ${PLACES[place]}`);
    }
  }
  ok(seen >= 2, `the section's "Back to …" buttons were found and checked (${seen})`);
}

if (process.env.__LMTB_NO_DB === "1") {
  delete process.env.DATABASE_URL;
  if (!requireLiveDb("the Log Management routes against real rows")) {
    console.log(`\n  log-management-top-buttons-work: ${passed} passed, ${failed} failed (database half skipped)`);
    process.exit(failed > 0 ? 1 : 0);
  }
}

console.log("\n── 2. the real routes, real rows: each tab returns exactly what it names ──");
const express = (await import("express")).default;
const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenant = randomUUID(), adminId = randomUUID();
const ROWS: Record<string, { level: string; category: string }> = {
  r1: { level: "error", category: "application" },
  r2: { level: "info", category: "application_security" },
  r3: { level: "warn", category: "audit" },
  r4: { level: "info", category: "Cloud-Audit" },
  r5: { level: "info", category: "auditd" },
  r6: { level: "error", category: "security" },
  r7: { level: "info", category: "cloud_security" },
  r8: { level: "info", category: "performance" },
  r9: { level: "debug", category: "network" },
  r10: { level: "error", category: "network" },
};
const EXPECT: Record<string, string[]> = {
  all: Object.keys(ROWS),
  application: ["r1", "r2"],
  audit: ["r3", "r4"],
  security: ["r2", "r6", "r7"],
  performance: ["r8"],
  error: ["r1", "r6", "r10"],
  bogus: [],
};
const idOf = new Map<string, string>();

const app = express();
app.use(express.json());
app.use((req: any, _res: any, next: any) => {
  req.session = { nativeUserId: adminId, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;
const get = async (path: string) => {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, { headers: { "X-Requested-With": "XMLHttpRequest" } });
  const text = await res.text();
  let body: any; try { body = JSON.parse(text); } catch { body = text; }
  return { status: res.status, body, headers: res.headers };
};
const names = (ids: string[]) => ids.map((id) => [...idOf].find(([, v]) => v === id)?.[0] ?? `?${id.slice(0, 6)}`).sort().join(",");

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `lmtb-${S}`, `lmtb-${S}@example.test`]);
  await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'Log','Admin',$3,'admin',true)`,
    [adminId, `lmtb-${S}@example.test`, tenant]);
  for (const [name, r] of Object.entries(ROWS)) {
    const id = randomUUID(); idOf.set(name, id);
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1,$2,NOW() - interval '5 minutes',$3,$4,$5,$6)`,
      [id, tenant, `lmtb-src-${name}`, r.level, r.category, `lmtb ${S} ${name}`]);
  }
  for (const [type, want] of Object.entries(EXPECT)) {
    const wantNames = [...want].sort().join(",");
    const list = await get(`/api/logs/management?logType=${type}&timeRange=24h&limit=200&page=1`);
    ok(list.status === 200 && names((list.body.logs ?? []).map((l: any) => l.id)) === wantNames,
      `list, ${type}: ${list.status} [${names((list.body.logs ?? []).map((l: any) => l.id))}] — expected [${wantNames}]`);
    const cards = await get(`/api/logs/analytics?logType=${type}&timeRange=24h`);
    ok(cards.status === 200 && cards.body.totalLogs === want.length,
      `cards, ${type}: Total Logs ${cards.body.totalLogs} — expected ${want.length}`);
    const ex = await get(`/api/logs/export?logType=${type}&timeRange=24h&format=json`);
    const exRows = Array.isArray(ex.body) ? ex.body : (ex.body?.logs ?? ex.body?.data ?? []);
    ok(ex.status === 200 && names(exRows.map((l: any) => l.id)) === wantNames && ex.headers.get("x-export-total") === String(want.length),
      `export, ${type}: ${ex.status} [${names(exRows.map((l: any) => l.id))}] total ${ex.headers.get("x-export-total")} — expected [${wantNames}]`);
  }
  const errCards = await get(`/api/logs/analytics?logType=error&timeRange=24h`);
  ok(errCards.body.errorRate === 1 && Object.keys(errCards.body.logsByLevel ?? {}).join() === "error",
    "the Errors cards describe the errors (every row on that tab is an error)");
} finally {
  console.log("\n── cleanup ──");
  await purgeTenant(pool as any, tenant).catch(() => undefined);
  await pool.query(`DELETE FROM users WHERE id = $1`, [adminId]).catch(() => undefined);
  const residue = await tenantResidue(pool as any, tenant);
  ok(residue.total === 0, `no residue for the test tenant  [${JSON.stringify(residue.byTable)}]`);
  server.close();
  await pool.end();
}

console.log(`\n=== log-management-top-buttons-work: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0);
