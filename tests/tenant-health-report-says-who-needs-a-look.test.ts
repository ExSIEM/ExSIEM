/** ExSIEM — release regression test. */
/**
 * The tenant health report says which tenants need a look, and why — for this
 * tenant and every tenant below it, and no one else's.
 *
 * An MSSP learned that a customer's firewall stopped sending logs from an alert
 * inside that customer's tenant, or from the customer. The facts were all kept
 * (when each source last sent, what the ingest ledger counted, which offenses
 * are open); nothing put them on one page. "Tenant Health" is a scheduled
 * report type that does.
 *
 *   1. why a tenant is on the list (pure): dropped logs, no logs, dead sources,
 *      a volume collapse, critical offenses — and what is NOT a reason.
 *   2. against a real database: the tenant and its descendants, never an
 *      unrelated tenant; the right reason on the right tenant; worst first.
 *   3. a read that fails withholds the report — it is never "all healthy".
 *   4. the document, and the scheduler, the download and the form use it.
 *
 *   DATABASE_URL=… npx tsx tests/tenant-health-report-says-who-needs-a-look.test.ts
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const read = (p: string) => readFileSync(join(import.meta.dirname, "..", p), "utf8");

const P = "thr-gate";
const T = { parent: `${P}-parent`, healthy: `${P}-healthy`, dark: `${P}-dark`, shrunk: `${P}-shrunk`, grand: `${P}-grand`, stranger: `${P}-stranger` };

async function main(): Promise<void> {
  // CI fails here without a database. Locally the pure sections still run, on
  // a placeholder address that lets the modules load and is never connected to.
  const live = requireLiveDb("the tenant health report");
  if (!live) process.env.DATABASE_URL = "postgres://unused:unused@127.0.0.1:1/unused";
  const H = await import("../server/tenantHealthReport");
  const base = { sourcesEnabled: 3, sourcesHealthy: 3, sourcesSilent: 0, sourcesDead: 0, sourcesNever: 0, deadSourceNames: [], lastEventAt: null, received24h: 5000, stored24h: 5000, dropped24h: 0, receivedPrev24h: 5200, openCritical: 0, openHigh: 2, openOther: 9 };

  console.log("\n── 1. why a tenant is on the list ──");
  ok(H.attentionReasons(base).length === 0, "sources sending, steady volume, no critical offense: not on the list (open high offenses alone are not a reason)");
  ok(/^7 logs dropped/.test(H.attentionReasons({ ...base, dropped24h: 7 })[0]) && /^1 log dropped/.test(H.attentionReasons({ ...base, dropped24h: 1 })[0]), "a dropped log is the first reason, however few");
  ok(H.attentionReasons({ ...base, received24h: 0 }).includes("no logs received in the last 24 hours"), "enabled sources and no logs in a day is a reason");
  ok(H.attentionReasons({ ...base, sourcesEnabled: 0, sourcesHealthy: 0, received24h: 0, receivedPrev24h: 0 }).length === 0, "a tenant with no log sources at all is not reported as broken");
  const dead = H.attentionReasons({ ...base, sourcesDead: 5, deadSourceNames: ["fw-01", "dc-01", "proxy"] });
  ok(dead.some((r) => r === "5 log sources sent nothing for over an hour (fw-01, dc-01, proxy, and 2 more)"), `dead sources are named  [${dead.join(" | ")}]`);
  ok(H.attentionReasons({ ...base, received24h: 900, receivedPrev24h: 5000 }).some((r) => /down 82% on the day before \(900 against 5,000\)/.test(r)), "a collapse in volume is a reason, with both figures");
  ok(H.attentionReasons({ ...base, received24h: 1100, receivedPrev24h: 5000 }).length === 0 && H.attentionReasons({ ...base, received24h: 10, receivedPrev24h: 400 }).length === 0, "a smaller fall, or a fall on a day too quiet to compare, is not");
  ok(H.attentionReasons({ ...base, openCritical: 1 }).includes("1 critical offense open"), "an open critical offense is a reason");
  ok(H.attentionReasons({ ...base, sourcesSilent: 2 }).some((r) => /2 log sources quiet for over 15 minutes/.test(r)) && H.attentionReasons({ ...base, sourcesNever: 1 }).some((r) => /never sent a log/.test(r)), "quiet sources, and enabled ones that never sent, are reasons");
  const mk = (tenantName: string, depth: number, attention: string[]) => ({ ...base, tenantId: tenantName, tenantName, depth, attention });
  const order = H.orderRows([mk("Zed", 1, []), mk("Parent", 0, []), mk("Beta", 1, ["a"]), mk("Alpha", 1, ["a", "b"]), mk("Gamma", 2, ["a"])]).map((r) => r.tenantName).join(",");
  ok(order === "Alpha,Beta,Gamma,Parent,Zed", `needs-attention first, most reasons first; then the rest, the report's own tenant leading  [${order}]`);

  if (!live) { finish(); return; }
  const { db, pool } = await import("../server/db");
  const { invalidateHierarchyCache } = await import("../server/tenantHierarchy");
  const { ensureIngestLedgerTable } = await import("../server/ingestLedger");
  await ensureIngestLedgerTable();
  const ids = Object.values(T);
  const wipe = async () => {
    await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [ids]);
    await pool.query(`DELETE FROM ingest_ledger WHERE tenant_id = ANY($1)`, [ids]);
    await pool.query(`DELETE FROM tenants WHERE id = ANY($1)`, [ids]);
    invalidateHierarchyCache();
  };
  try {
    await wipe();
    const names: Record<string, string> = { [T.parent]: "Gate MSSP", [T.healthy]: "Healthy Co", [T.dark]: "Dark Co", [T.shrunk]: "Shrunk Co", [T.grand]: "Grandchild Co", [T.stranger]: "Stranger Co" };
    for (const id of ids) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [id, names[id], `${id}@local.test`]);
    for (const [child, parent] of [[T.healthy, T.parent], [T.dark, T.parent], [T.shrunk, T.parent], [T.grand, T.dark]]) await pool.query(`INSERT INTO tenant_parent_links (tenant_id, parent_tenant_id) VALUES ($1, $2)`, [child, parent]);
    invalidateHierarchyCache();
    const now = new Date();
    const ago = (min: number) => new Date(now.getTime() - min * 60_000);
    const source = (tenant: string, name: string, last: Date | null, enabled = true) => pool.query(`INSERT INTO log_ingestion_sources (tenant_id, name, source_type, is_enabled, status, last_event_at) VALUES ($1, $2, 'syslog_udp', $3, 'active', $4)`, [tenant, name, enabled, last]);
    const ledger = (tenant: string, hoursAgo: number, received: number, dropped = 0) => pool.query(`INSERT INTO ingest_ledger (tenant_id, source, hour, received, accepted, stored, dropped) VALUES ($1, 'gate', date_trunc('hour', $2::timestamptz), $3, $3, $4, $5)`, [tenant, new Date(now.getTime() - hoursAgo * 3_600_000), received, received - dropped, dropped]);
    const offense = (tenant: string, severity: string, status: string) => pool.query(`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score) VALUES (gen_random_uuid(), $1, 'gate', 'gate', $2, $3, 'test', 'test', 50)`, [tenant, severity, status]);

    await source(T.parent, "parent-fw", ago(2)); await ledger(T.parent, 2, 4000); await ledger(T.parent, 30, 4100);
    await source(T.healthy, "h-fw", ago(1)); await source(T.healthy, "h-dc", ago(5)); await source(T.healthy, "h-off", ago(600), false);
    await ledger(T.healthy, 3, 9000); await ledger(T.healthy, 28, 9500); await offense(T.healthy, "high", "open"); await offense(T.healthy, "critical", "resolved");
    await source(T.dark, "d-fw", ago(300)); await source(T.dark, "d-dc", ago(30)); await source(T.dark, "d-new", null);
    await ledger(T.dark, 5, 2000, 3); await ledger(T.dark, 40, 2100); await offense(T.dark, "critical", "investigating");
    await source(T.shrunk, "s-fw", ago(3)); await ledger(T.shrunk, 4, 500); await ledger(T.shrunk, 30, 50_000);
    await source(T.grand, "g-fw", ago(4)); await ledger(T.grand, 30, 700);
    await source(T.stranger, "x-fw", ago(900)); await ledger(T.stranger, 2, 123_456, 99); await offense(T.stranger, "critical", "open");

    console.log("\n── 2. against a real database ──");
    const m = await H.buildTenantHealthReport(T.parent, { generatedBy: "gate", now });
    const row = (id: string) => m.rows.find((r) => r.tenantId === id);
    ok(m.rows.length === 5 && !row(T.stranger) && m.tenantName === "Gate MSSP", `the tenant and the four below it — and not the unrelated tenant  [${m.rows.map((r) => r.tenantName).join(", ")}]`);
    ok(row(T.grand)?.depth === 2 && row(T.dark)?.depth === 1 && row(T.parent)?.depth === 0, "a grandchild is included, at its depth");
    const h = row(T.healthy)!;
    ok(h.attention.length === 0 && h.sourcesEnabled === 2 && h.sourcesHealthy === 2 && h.openCritical === 0 && h.openHigh === 1 && h.received24h === 9000 && h.receivedPrev24h === 9500, `a healthy tenant is not on the list: a disabled source and a resolved offense do not count  [${h.attention.join(" | ") || "none"}]`);
    const d = row(T.dark)!;
    ok(d.sourcesDead === 1 && d.sourcesSilent === 1 && d.sourcesNever === 1 && d.dropped24h === 3 && d.openCritical === 1 && d.deadSourceNames.join() === "d-fw", "the troubled tenant's sources are counted dead, quiet and never-sent as the source monitor would");
    ok(d.attention.length === 5 && /^3 logs dropped/.test(d.attention[0]) && d.attention.some((r) => /1 log source sent nothing for over an hour \(d-fw\)/.test(r)) && d.attention.includes("1 critical offense open"), `…and every reason is given, dropped logs first  [${d.attention.join(" | ")}]`);
    ok(row(T.shrunk)!.attention.length === 1 && /down 99% on the day before \(500 against 50,000\)/.test(row(T.shrunk)!.attention[0]), "a volume collapse is caught on a tenant whose sources still look alive");
    ok(row(T.grand)!.attention.includes("no logs received in the last 24 hours"), "a tenant that received nothing today is caught");
    ok(m.rows.map((r) => r.tenantId).join() === [T.dark, T.grand, T.shrunk, T.parent, T.healthy].join(), `worst first  [${m.rows.map((r) => r.tenantName).join(" > ")}]`);
    ok(m.totals.tenants === 5 && m.totals.needAttention === 3 && m.totals.dropped24h === 3 && m.totals.openCritical === 1 && m.totals.received24h === 4000 + 9000 + 2000 + 500 && m.totals.sourcesDead === 1, "the totals are the rows' — the stranger's 99 dropped logs and critical offense are nowhere");
    const child = await H.buildTenantHealthReport(T.dark, { now });
    ok(child.rows.map((r) => r.tenantId).sort().join() === [T.dark, T.grand].sort().join(), "run for a child, it covers that child and what is below it — never its parent or its siblings");
    const leaf = await H.buildTenantHealthReport(T.stranger, { now });
    ok(leaf.rows.length === 1 && leaf.rows[0].dropped24h === 99, "run for a tenant with none below it, it is that tenant alone");

    console.log("\n── 3. a failed read withholds the report ──");
    const { ReportDataUnavailable } = await import("../server/reportGenerator");
    await db.execute(sql.raw(`ALTER TABLE ingest_ledger RENAME TO ingest_ledger_gate_hidden`));
    let err: unknown = null;
    try { await H.buildTenantHealthReport(T.parent, { now }); } catch (e) { err = e; } finally { await db.execute(sql.raw(`ALTER TABLE ingest_ledger_gate_hidden RENAME TO ingest_ledger`)); }
    ok(err instanceof ReportDataUnavailable && (err as any).input === "ingest ledger", `the ledger unreadable: no report, and the error names the input — never "all healthy"  [${(err as any)?.input ?? "no error"}]`);

    console.log("\n── 4. the document ──");
    const pdf = await H.renderTenantHealthPdf(m, { compress: false });
    const text = [...pdf.toString("latin1").matchAll(/<([0-9A-Fa-f]+)>/g)].map((x) => (x[1].length % 2 ? "" : Buffer.from(x[1], "hex").toString("latin1"))).join("");
    ok(pdf.subarray(0, 5).toString() === "%PDF-", `a PDF came back (${pdf.length} bytes)`);
    for (const probe of ["TENANT HEALTH", "Gate MSSP", "3 tenants of 5 need attention", "Needs attention", "Dark Co", "3 logs dropped in the last 24 hours", "d-fw", "Shrunk Co", "down 99% on the day before", "Every tenant", "Healthy Co", "Grandchild Co", "generated by gate"]) ok(text.includes(probe), `the document says "${probe}"`);
    ok(!text.includes("Stranger Co"), "the document does not name the unrelated tenant");
    const pages = (pdf.toString("latin1").match(/\/Type \/Page(?![s])/g) || []).length;
    ok(pages === 1, `five tenants fit one page — the footer does not spill empty pages  [${pages}]`);
    const allGood = await H.renderTenantHealthPdf({ ...m, rows: m.rows.filter((r) => !r.attention.length), totals: { ...m.totals, tenants: 2, needAttention: 0 } }, { compress: false });
    const goodText = [...allGood.toString("latin1").matchAll(/<([0-9A-Fa-f]+)>/g)].map((x) => (x[1].length % 2 ? "" : Buffer.from(x[1], "hex").toString("latin1"))).join("");
    ok(goodText.includes("All 2 tenants healthy") && !goodText.includes("Needs attention"), "with nothing wrong it says so, and has no attention section");
    const many = { ...m, rows: Array.from({ length: 120 }, (_, i) => ({ ...m.rows[4], tenantId: `t${i}`, tenantName: `Tenant ${i}` })) };
    const manyPdf = await H.renderTenantHealthPdf(many, { compress: false });
    const manyPages = (manyPdf.toString("latin1").match(/\/Type \/Page(?![s])/g) || []).length;
    ok(manyPages >= 4 && manyPages <= 6, `120 tenants run onto more pages, each with the table's heading  [${manyPages}]`);

    console.log("\n── 4b. the e-mail says it too ──");
    const sum = H.tenantHealthSummary(m);
    ok(sum.headline === "3 tenants of 5 need attention" && sum.lines.length === 3 && sum.lines[0].startsWith("Dark Co: 3 logs dropped in the last 24 hours") && sum.more === null, `the summary is the headline and the tenants that need a look, worst first, with their reasons  [${sum.headline}; ${sum.lines[0].slice(0, 60)}…]`);
    ok(H.tenantHealthSummaryOf(pdf) !== undefined && JSON.stringify(H.tenantHealthSummaryOf(pdf)) === JSON.stringify(sum) && H.tenantHealthSummaryOf(Buffer.from("other")) === undefined, "a rendered PDF carries the summary of the very model it shows — the mail and its attachment cannot disagree");
    const crowd = H.tenantHealthSummary({ ...m, rows: Array.from({ length: 14 }, (_, i) => ({ ...m.rows[0], tenantName: `T${i}` })), totals: { ...m.totals, tenants: 14, needAttention: 14 } });
    ok(crowd.lines.length === H.SUMMARY_MAX_TENANTS && crowd.more === "4 more tenants in the attached report", "past ten tenants the mail counts the rest and leaves them to the attachment");
    const calm = H.tenantHealthSummary({ ...m, rows: m.rows.filter((r) => !r.attention.length), totals: { ...m.totals, tenants: 2, needAttention: 0 } });
    ok(calm.headline === "all 2 tenants healthy" && calm.lines.length === 0, "with nothing wrong the headline says so");
    const { scheduledReportWords } = await import("../server/emailService");
    const w = scheduledReportWords({ reportName: "Morning tenant health", downloadUrl: "https://siem.example/x.pdf", summary: sum });
    ok(w.subject === "ExSIEM Morning tenant health: 3 tenants of 5 need attention" && w.text.includes("- Dark Co: 3 logs dropped") && w.text.includes("Download: https://siem.example/x.pdf") && /<li[^>]*>Dark Co: 3 logs dropped/.test(w.summaryHtml), `the subject carries the headline; the body lists who and why  [${w.subject}]`);
    const hostile = scheduledReportWords({ reportName: "Health\r\nBcc: evil@example.com", summary: { headline: "1 tenant of 1 needs attention", lines: ["<img src=x onerror=alert(1)>\r\nX-Injected: 1: no logs"], more: null } });
    ok(!/[\r\n]/.test(hostile.subject) && !hostile.summaryHtml.includes("<img") && hostile.summaryHtml.includes("&lt;img") && !/\nX-Injected/.test(hostile.text), "a tenant or report name cannot add a header to the mail or markup to its body");
    const plainWords = scheduledReportWords({ reportName: "Weekly exec" });
    ok(plainWords.subject === "ExSIEM Scheduled Report: Weekly exec" && plainWords.summaryHtml === "" && plainWords.text === 'Your scheduled report "Weekly exec" is ready.', "a report with no summary is worded as before");
    // The scheduled run hands the summary to the mailer.
    const { executeSchedule, renderScheduledPdf } = await import("../server/reportScheduler");
    const schedId = "7a1e0000-0000-4000-8000-00000000c10c";
    await pool.query(`DELETE FROM scheduled_reports WHERE id = $1`, [schedId]);
    await pool.query(`INSERT INTO scheduled_reports (id, tenant_id, name, report_type, framework, schedule, recipients, format) VALUES ($1,$2,'Gate tenant health','tenant_health',NULL,'0 7 * * *',ARRAY['ops@local.test'],'pdf')`, [schedId, T.parent]);
    const [schedRow] = (await pool.query(`SELECT * FROM scheduled_reports WHERE id = $1`, [schedId])).rows;
    let mailed: any = null;
    const run = await executeSchedule(schedRow, "on-demand", { render: renderScheduledPdf, persist: async () => null, mail: async (_to: string[], opts: any) => { mailed = opts; return { sent: true, reason: null }; } });
    await pool.query(`DELETE FROM scheduled_reports WHERE id = $1`, [schedId]);
    ok(run.success && mailed?.summary?.headline === "3 tenants of 5 need attention" && mailed.summary.lines.some((l: string) => l.startsWith("Dark Co:")) && mailed.pdfBuffer?.subarray(0, 5).toString() === "%PDF-", `a scheduled run mails the PDF with its summary  [${mailed?.summary?.headline ?? run.message}]`);
  } finally {
    await wipe().catch(() => {});
  }

  console.log("\n── 5. where it is used ──");
  const sched = read("server/reportScheduler.ts"), routes = read("server/routes.ts"), page = read("client/src/pages/scheduled-reports.tsx");
  ok(/if \(isTenantHealthType\(sched\?\.report_type\)\) \{[\s\S]{0,200}?renderTenantHealthPdf\(await buildTenantHealthReport\(tenantId, \{ generatedBy \}\)\)/.test(sched), "a scheduled run of this type renders it");
  ok(/isTenantHealthType\(sched\.report_type\) \? "pdf"/.test(sched), "its stored link is the PDF, whatever format the schedule names");
  ok(/if \(isTenantHealthType\(\(report as any\)\.type\)\) return sendTenantHealthPdf\(res, tenantId,/.test(routes), "the download of a stored one renders it for the caller's tenant");
  ok(/<SelectItem value="tenant_health">Tenant Health<\/SelectItem>/.test(page), "the form offers it");
  ok(H.isTenantHealthType("tenant_health") && H.isTenantHealthType("Tenant Health") && !H.isTenantHealthType("executive") && !H.isTenantHealthType(null), "the type is recognised as the form writes it");
  const mon = await import("../server/sourceHealthMonitor");
  ok(mon.SILENT_THRESHOLD_MS === 15 * 60_000 && mon.DEAD_THRESHOLD_MS === 60 * 60_000 && /from "\.\/sourceHealthMonitor"/.test(read("server/tenantHealthReport.ts")), "quiet and dead mean what the source monitor means by them (its own thresholds)");
  ok(/Tenant Health/.test(read("README.md")), "README describes it");
  finish();
}
function finish(): void {
  console.log(`\n${failed === 0 ? "✅" : "❌"} tenant-health-report-says-who-needs-a-look: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
