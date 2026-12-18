/** ExSIEM — release regression test. */
/**
 * Log Management reads the cold tier.
 *
 * A log older than the warm window (37 days by default; seven until 2026-12-16) is exported to a
 * compressed object and deleted from PostgreSQL. Log Management asked
 * PostgreSQL and nothing else: on the owner's instance, with senders stopped
 * for a week, "the last 30 days" came back empty while every one of those logs
 * sat in the archive.
 *
 * Sections 1–3 are the paging arithmetic, the filters and the splice, with the
 * cold reader replaced by a list. Section 4 is real: rows are written to
 * PostgreSQL, the REAL tiering cycle moves them to a cold object and deletes
 * them, and the page must still return every one — in order, across pages,
 * filtered, and marked as coming from the archive.
 *
 *   npx tsx tests/log-management-reads-the-cold-tier.test.ts     (section 4 needs DATABASE_URL)
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const COLD_DIR = mkdtempSync(join(tmpdir(), "exsiem-cold-gate-"));
process.env.COLD_STORAGE_PATH = COLD_DIR;

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const DAY = 86_400_000;

async function main(): Promise<void> {
  const C = await import("../server/logManagementCold");

  console.log("\n── 1. which cold rows a page needs ──");
  const plan = (o: any) => C.coldPlan({ page: 1, limit: 50, pgTotal: 0, pgRowsOnPage: 0, ...o });
  ok(plan({ pgTotal: 500, pgRowsOnPage: 50 }) === null, "PostgreSQL filled the page: the archive is not read");
  ok(JSON.stringify(plan({})) === JSON.stringify({ skip: 0, need: 50 }), "PostgreSQL has nothing in the window (the owner's case): the whole page comes from the archive");
  ok(JSON.stringify(plan({ pgTotal: 120, pgRowsOnPage: 20, page: 3 })) === JSON.stringify({ skip: 0, need: 30 }), "the page where PostgreSQL runs out: its last 20 rows, then the first 30 from the archive");
  ok(JSON.stringify(plan({ pgTotal: 120, pgRowsOnPage: 0, page: 4 })) === JSON.stringify({ skip: 30, need: 50 }), "the page after: the archive's next 50, skipping the 30 already shown");
  ok(plan({ storageTier: "hot", pgRowsOnPage: 3 }) === null && plan({ storageTier: "warm" }) === null, "asked for the hot or warm tier only: the archive is not read");
  ok(JSON.stringify(plan({ storageTier: "cold" })) === JSON.stringify({ skip: 0, need: 50 }), "asked for the cold tier: it is");
  ok("tooDeep" in (plan({ page: 300, pgTotal: 0 }) as any), `a page ${C.COLD_PAGE_MAX_ROWS.toLocaleString()} rows into the archive is refused with a reason, not read into memory`);

  console.log("\n── 2. the page's filters, on an archive row ──");
  const NOW = Date.parse("2026-12-15T12:00:00Z");
  const f0 = { tenantId: "t", startDate: new Date(NOW - 30 * DAY), endDate: new Date(NOW) };
  const row = (o: any = {}) => ({ id: "r1", timestamp: new Date(NOW - 10 * DAY), level: "info", source: "sshd", category: "cloud_audit", user: "alice", source_ip: "203.0.113.5", destination_ip: "10.0.0.9", message: "Accepted password for alice", ...o });
  ok(C.coldRowMatches(row(), f0), "a row inside the window with no other filter matches");
  ok(!C.coldRowMatches(row({ timestamp: new Date(NOW - 40 * DAY) }), f0) && !C.coldRowMatches(row({ timestamp: new Date(NOW + DAY) }), f0), "…outside the window it does not (an archive file holds more than the window)");
  ok(C.coldRowMatches(row(), { ...f0, level: "info" }) && !C.coldRowMatches(row(), { ...f0, level: "error" }), "level");
  ok(C.coldRowMatches(row(), { ...f0, component: "SSH" }) && !C.coldRowMatches(row(), { ...f0, component: "nginx" }), "component: part of the source, any case — as ILIKE");
  ok(C.coldRowMatches(row(), { ...f0, userFilter: "ALI" }) && !C.coldRowMatches(row(), { ...f0, userFilter: "bob" }) && !C.coldRowMatches(row({ user: null }), { ...f0, userFilter: "a" }), "user: part of the user name; a row with no user never matches");
  ok(C.coldRowMatches(row(), { ...f0, sourceIp: "203.0.113.5" }) && !C.coldRowMatches(row(), { ...f0, sourceIp: "203.0.113.6" }), "source address: exact");
  ok(C.coldRowMatches(row(), { ...f0, logType: "audit" }) && !C.coldRowMatches(row(), { ...f0, logType: "security" }) && C.coldRowMatches(row(), { ...f0, logType: "all" }), "the Audit tab takes cloud_audit; Security does not; All takes everything");
  ok(C.coldRowMatches(row({ level: "error" }), { ...f0, logType: "error" }) && !C.coldRowMatches(row(), { ...f0, logType: "error" }), "the Errors tab is by level");
  ok(!C.coldRowMatches(row(), { ...f0, logType: "made-up" }), "an unknown tab selects nothing — never read as All");
  ok(C.coldRowMatches(row(), { ...f0, search: "accepted PASSWORD" }) && C.coldRowMatches(row(), { ...f0, search: "sshd" }) && C.coldRowMatches(row(), { ...f0, search: "alice" }) && !C.coldRowMatches(row(), { ...f0, search: "ssh-rsa" }), "search: in the message (any case), or exactly the source, category or user");
  ok(C.coldRowMatches(row(), { ...f0, search: "10.0.0.9" }) && C.coldRowMatches(row(), { ...f0, search: "203.0.113.5" }) && !C.coldRowMatches(row(), { ...f0, search: "10.0.0.8" }), "an address searched for matches as source or destination");
  {
    const plain = C.coldSearches(f0, 51);
    ok(plain.length === 1 && plain[0].limit === 51 && plain[0].order === "newest" && plain[0].tenantId === "t" && !plain[0].textContains, "no search text: one archive read, newest first, for this tenant and window");
    const text = C.coldSearches({ ...f0, search: "sshd", level: "error" }, 51);
    ok(text.length === 5 && text[0].textContains === "sshd" && text.every((q) => q.filters?.level === "error") && ["source", "category", "user", "source_ip"].every((k) => text.some((q) => (q.filters as any)?.[k] === "sshd")), "a text search is read once per branch of the SQL's OR, each keeping the fixed filters");
    const ip = C.coldSearches({ ...f0, search: "10.0.0.9" }, 51);
    ok(ip.length === 3 && ip.some((q) => q.filters?.source_ip === "10.0.0.9") && ip.some((q) => q.filters?.destination_ip === "10.0.0.9"), "an address is read as source and as destination");
    ok(C.coldSearches({ ...f0, logType: "error" }, 9)[0].filters?.level === "error", "the Errors tab's level is pushed down to the archive read");
  }

  console.log("\n── 3. the splice, with the archive replaced by a list ──");
  const emptyResult = { rows: [], filesScanned: 2, filesEligible: 2, parquetFiles: 0, ndjsonFiles: 2, bytesRead: 100, truncated: false, ms: 3 };
  const archive = Array.from({ length: 130 }, (_, i) => row({ id: `c${String(i).padStart(3, "0")}`, timestamp: new Date(NOW - 8 * DAY - i * 60_000), message: `archived line ${i}` }));
  const fake = (rows: any[], extra: any = {}) => async (q: any) => ({ ...emptyResult, ...extra, rows: rows.slice(0, q.limit) });
  {
    const r = await C.withColdTier(f0, { logs: [], total: 0, page: 1, limit: 50 }, fake(archive));
    ok(r.logs.length === 50 && r.logs[0].id === "c000" && r.logs[49].id === "c049" && r.logs.every((l: any) => l.storageTier === "cold"), "nothing in PostgreSQL: page 1 is the 50 newest archive rows, each marked as from the archive");
    ok(r.cold?.searched && r.cold.rows === 50 && r.cold.more && r.totalPages >= 2 && r.cold.partial === null, "…and it says 50 came from the archive and that there are more");
    const p3 = await C.withColdTier(f0, { logs: [], total: 0, page: 3, limit: 50 }, fake(archive));
    ok(p3.logs.length === 30 && p3.logs[0].id === "c100" && p3.logs[29].id === "c129" && p3.cold?.more === false && p3.total === 130, "page 3 is the last 30, and the total is exact once the archive is read to its end");
  }
  {
    const pgRows = Array.from({ length: 20 }, (_, i) => ({ id: `p${i}`, timestamp: new Date(NOW - i * 3600_000) }));
    const r = await C.withColdTier(f0, { logs: pgRows, total: 120, page: 3, limit: 50 }, fake(archive));
    ok(r.logs.length === 50 && r.logs[19].id === "p19" && r.logs[20].id === "c000", "where PostgreSQL runs out mid-page, its rows come first and the archive continues the page");
    const dup = await C.withColdTier(f0, { logs: [{ id: "c000", timestamp: archive[0].timestamp }], total: 1, page: 1, limit: 50 }, fake(archive));
    ok(dup.logs.filter((l: any) => l.id === "c000").length === 1, "a row present in both (kept in PostgreSQL as offense evidence) is shown once");
  }
  {
    let calls = 0;
    const r = await C.withColdTier(f0, { logs: Array.from({ length: 50 }, (_, i) => ({ id: `p${i}` })), total: 900, page: 1, limit: 50 }, async () => { calls++; return emptyResult as any; });
    ok(calls === 0 && r.cold === null && r.total === 900, "a page PostgreSQL filled costs no archive read");
  }
  {
    const r = await C.withColdTier({ ...f0, search: "line 7" }, { logs: [], total: 0, page: 1, limit: 50 }, async (q: any) => ({ ...emptyResult, rows: q.textContains ? archive : [] }) as any);
    ok(r.logs.length === 11 && r.logs.every((l: any) => /line 7/.test(l.message)), "rows the archive read returns are still checked against the page's filters  [line 7, 70–79]");
  }
  {
    const r = await C.withColdTier(f0, { logs: [], total: 0, page: 1, limit: 50 }, fake(archive.slice(0, 5), { filesFailed: 2 }));
    ok(r.logs.length === 5 && /2 archive files could not be read/.test(r.cold?.partial ?? ""), "an archive file that cannot be read makes the page say it is incomplete — never a short page presented as the whole answer");
    ok(C.coldShortfall([{ ...emptyResult, filesTruncated: true } as any])?.includes("more archive files matched") && C.coldShortfall([emptyResult as any]) === null, "…as does a cap on files; a complete read says nothing");
    const deep = await C.withColdTier(f0, { logs: [], total: 0, page: 400, limit: 50 }, async () => { throw new Error("must not be called"); });
    ok(deep.cold?.searched === false && /narrow the time range/.test(deep.cold.partial ?? ""), "too deep a page says to narrow the search and reads nothing");
  }
  ok(JSON.stringify(Object.keys(C.managementRow({ id: 1, source_ip: "a", destination_ip: "b", tenant_id: "t", threat_score: 5, storageTier: "cold" })).sort()) ===
     JSON.stringify(["category", "component", "destinationIp", "id", "level", "message", "metadata", "service", "sourceIp", "storageTier", "tenantId", "threatScore", "timestamp"]) &&
     C.managementRow({ source_ip: "a", threat_score: 5 }).sourceIp === "a" && C.managementRow({ threat_score: 5 }).threatScore === 5, "an archive row reaches the page in the same shape as a PostgreSQL row");

  console.log("\n── 4. for real: the tiering cycle moves rows out of PostgreSQL, and the page still has them ──");
  if (!process.env.DATABASE_URL) {
    ok(false, "DATABASE_URL is set (this section runs the real tiering cycle; without a database nothing here was checked)");
  } else {
    const { db, pool } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    const { storage } = await import("../server/storage");
    const { runTieringCycle } = await import("../server/storageTieringEngine");
    const { purgeTenantVia } = await import("./_tenant-cleanup");
    const TENANT = `cold-mgmt-gate-${process.pid}`;
    const N = 120;
    try {
      await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'Cold Mgmt Gate', 'cold-mgmt@local') ON CONFLICT (id) DO NOTHING`);
      // Its own policy: cold at 7 days of age, so the ten-day-old rows below are due
      // whatever the out-of-the-box windows are (shared/tierDefaults.ts).
      await db.execute(sql`INSERT INTO retention_policies (tenant_id, name, log_retention_days, hot_retention_hours, warm_retention_days, cold_retention_days, frozen_retention_days) VALUES (${TENANT}, 'cold mgmt gate', 365, 24, 7, 3650, 0)`);
      await db.execute(sql`
        INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, "user", storage_tier)
        SELECT gen_random_uuid(), ${TENANT}, now() - interval '10 days' - (g || ' minutes')::interval,
               CASE WHEN g % 3 = 0 THEN 'sshd' ELSE 'nginx' END, CASE WHEN g % 10 = 0 THEN 'error' ELSE 'info' END, 'cloud_audit',
               'cold gate line ' || g, '203.0.113.' || (g % 5), 'user' || (g % 4), 'warm'
        FROM generate_series(1, ${N}) g`);
      const inPg = async () => Number(((await db.execute(sql`SELECT count(*)::int AS n FROM security_logs WHERE tenant_id = ${TENANT}`)) as any).rows[0].n);
      ok((await inPg()) === N, `${N} logs ten days old are in PostgreSQL, in the warm tier`);
      await runTieringCycle();
      const left = await inPg();
      const refs = Number(((await db.execute(sql`SELECT count(*)::int AS n FROM log_object_references WHERE tenant_id = ${TENANT}`)) as any).rows[0].n);
      ok(left === 0 && refs > 0, `the real tiering cycle exported them and deleted them from PostgreSQL  [${left} left, ${refs} archive object(s)]`);

      const filters = { tenantId: TENANT, startDate: new Date(Date.now() - 30 * DAY), endDate: new Date() };
      const page = async (extra: any, p = 1, limit = 50) => {
        const f = { ...filters, ...extra };
        const pg = await storage.getSecurityLogsPaginated({ ...f, page: p, limit });
        return { pg, out: await C.withColdTier(f, { logs: pg.logs, total: pg.total, page: pg.page, limit }) };
      };
      const p1 = await page({});
      ok(p1.pg.logs.length === 0, "PostgreSQL alone now answers the 30-day search with nothing — what the page used to show");
      ok(p1.out.logs.length === 50 && p1.out.cold?.rows === 50 && p1.out.cold.partial === null, `with the archive read, page 1 has 50 logs  [${p1.out.logs.length}, ${p1.out.cold?.filesScanned} file(s), ${p1.out.cold?.ms} ms]`);
      const all = [...p1.out.logs, ...(await page({}, 2)).out.logs, ...(await page({}, 3)).out.logs];
      const ids = new Set(all.map((l: any) => l.id));
      ok(all.length === N && ids.size === N, `three pages return all ${N}, each once  [${all.length} rows, ${ids.size} distinct]`);
      const times = all.map((l: any) => new Date(l.timestamp).getTime());
      ok(times.every((t, i) => i === 0 || t <= times[i - 1]), "…newest first, in one order across the pages");
      ok((await page({}, 3)).out.total === N && (await page({}, 4)).out.logs.length === 0, "the last page gives the exact total, and there is no page after it");
      const errs = await page({ level: "error" }, 1, 200);
      ok(errs.out.logs.length === 12 && errs.out.logs.every((l: any) => l.level === "error"), `level=error finds the 12 errors  [${errs.out.logs.length}]`);
      const ssh = await page({ search: "sshd" }, 1, 200);
      ok(ssh.out.logs.length === 40 && ssh.out.logs.every((l: any) => l.source === "sshd"), `search=sshd finds the 40 logs whose source is sshd (their messages do not contain it)  [${ssh.out.logs.length}]`);
      const txt = await page({ search: "GATE LINE 11" }, 1, 200);
      ok(txt.out.logs.length === 11, `search="GATE LINE 11" finds 11, 110–119 by message, any case  [${txt.out.logs.length}]`);
      const ip = await page({ search: "203.0.113.2" }, 1, 200);
      ok(ip.out.logs.length === 24, `an address search finds its 24 logs  [${ip.out.logs.length}]`);
      const usr = await page({ userFilter: "user3", component: "ngin" }, 1, 200);
      ok(usr.out.logs.length > 0 && usr.out.logs.every((l: any) => l.user === "user3" && l.source === "nginx"), `user and component filters hold together  [${usr.out.logs.length}]`);
      ok((await page({ storageTier: "hot" })).out.logs.length === 0 && (await page({ storageTier: "hot" })).out.cold === null, "asked for the hot tier only, the archive is left alone");
      // ── the export and the analytics panel ──
      const exp = async (extra: any, limit: number) => {
        const f = { ...filters, ...extra };
        const pg = await storage.getSecurityLogsPaginated({ ...f, page: 1, limit, maxLimit: 10000 });
        return C.exportWithColdTier(f, pg, limit);
      };
      const e1 = await exp({}, 1000);
      ok(e1.rows.length === N && e1.total === N && e1.cold?.rows === N, `the export returns all ${N} archived logs (it returned none)  [${e1.rows.length}]`);
      ok(e1.rows.every((r: any) => /^203\.0\.113\./.test(r.sourceIp ?? "") && r.message && r.timestamp && !("source_ip" in r)), "…in the export's own column names, source address included");
      const e2 = await exp({}, 50);
      ok(e2.rows.length === 50 && e2.total > 50, `an export limit below what the archive holds reports more than it returned, so it is marked truncated  [${e2.rows.length} of at least ${e2.total}]`);
      const e3 = await exp({ level: "error" }, 1000);
      ok(e3.rows.length === 12 && e3.total === 12, "the export honours the filters in the archive too");
      const broken = await C.exportWithColdTier(filters, { logs: [], total: 0 }, 1000, async () => ({ rows: [], filesScanned: 1, filesEligible: 2, parquetFiles: 0, ndjsonFiles: 1, bytesRead: 0, truncated: false, ms: 1, filesFailed: 1 }) as any);
      ok(broken.total > broken.rows.length && !!broken.cold?.partial, "an archive that could not be read completely makes the export report itself truncated, with the reason");
      const arch = await C.archiveInWindow(TENANT, filters.startDate, filters.endDate);
      ok(arch.objects >= 1 && arch.logsAtMost >= N && !!arch.from && !!arch.to, `the object index alone says about how many logs the archive holds in the window  [${arch.logsAtMost} in ${arch.objects} object(s)]`);
      const none = await C.archiveInWindow(TENANT, new Date(Date.now() - 3 * DAY), new Date());
      ok(none.objects === 0 && none.logsAtMost === 0, "…and none for a window that ends before they begin");
      const { generateLogAnalytics } = await import("../server/logAnalytics");
      const an: any = await generateLogAnalytics("all", "30d", TENANT);
      ok(an.totalLogs === 0 && an.archive?.logsAtMost >= N, `the analytics panel counts 0 in the database and says up to ${an.archive?.logsAtMost} are in the archive — not a bare zero`);
      ok((await generateLogAnalytics("all", "24h", TENANT) as any).archive === null, "…and says nothing about the archive for a window it holds nothing in");

      const day = await page({ startDate: new Date(Date.now() - 3 * DAY) });
      ok(day.out.logs.length === 0, "a window that ends before these logs begin returns none of them");
    } finally {
      await purgeTenantVia((q: string, p?: any[]) => pool.query(q, p), TENANT).catch((e: any) => console.log(`  - cleanup: ${e?.message}`));
      await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id = ${TENANT}`).catch(() => {});
      await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`).catch(() => {});
    }
  }

  console.log("\n── 5. the page is wired to it, and says what it did ──");
  const routes = read("server/routes.ts");
  ok(/const result = \{ \.\.\.pgPage, \.\.\.\(await withColdTier\(mgmtFilters, \{ logs: pgPage\.logs, total: pgPage\.total, page: pgPage\.page, limit: effectiveLimit \}\)\) \};/.test(routes) && /cold: result\.cold,/.test(routes), "GET /api/logs/management continues into the archive and reports what it read");
  const ui = read("client/src/pages/log-management.tsx");
  ok(/data-testid="logs-cold-note"/.test(ui) && /data-testid="logs-cold-partial"/.test(ui) && /setColdNote\(/.test(ui), "the page says how many rows came from the archive, and when a read was incomplete");
  ok(/storageTier === "cold"/.test(ui) && />Archive</.test(ui), "an archive row is marked as one");
  ok(/const fromBoth = await exportWithColdTier\(exportFilters, pgExport, exportLimit\);/.test(routes) && /X-Export-Archive-Rows/.test(routes) && /X-Export-Archive-Incomplete/.test(routes), "GET /api/logs/export continues into the archive and says how many rows came from it, and when the read was incomplete");
  ok(/data-testid="analytics-archive-note"/.test(ui) && /X-Export-Archive-Incomplete/.test(ui), "the page shows the archive count beside the analytics and reads the export's archive headers");
  ok(/Log Management[^\n]*(archive|cold)/i.test(read("README.md")), "README says Log Management reads the archive");

  rmSync(COLD_DIR, { recursive: true, force: true });
  console.log(`\n${failed === 0 ? "✅" : "❌"} Log Management reads the cold tier: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
