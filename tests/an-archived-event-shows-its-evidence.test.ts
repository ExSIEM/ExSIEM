/** ExSIEM — release regression test. */
/**
 * Three ways a search told an analyst something that was not so — from the
 * analyst search and cold-data assessment of 2.1406.0 (2026-12-27):
 *
 *   ExSIEM-ANALYST-001  POST /api/exql/execute with `logs last 24h …` and a body
 *       timeRange of 24h ran `logs last 24h last 24h`: the route's own regex did
 *       not see the compact `24h`, appended a second range, and the leftover was
 *       searched for as text. Six comparisons returned a false zero.
 *   ExSIEM-ANALYST-005  A partial aggregate over February 2019 was told "This is
 *       a true no-match: the tenant has 72 searchable event(s) in this window" —
 *       the count of the last 24 hours, about a window four events sat in.
 *   ExSIEM-ANALYST-004  Archived events were shown "No raw payload retained"
 *       while the Parquet file held their raw line: an archive search does not
 *       read payload columns unless asked, and "not read" was shown as "none".
 *
 * Real rows in PostgreSQL, a real Parquet object under a temporary cold root,
 * the real engine.
 *
 *   DATABASE_URL=… npx tsx tests/an-archived-event-shows-its-evidence.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.NODE_ENV ??= "test";
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_COLD_MASTER_KEY ??= "y".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
delete process.env.CLICKHOUSE_URL;
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-evidence-gate-"));
process.env.COLD_STORAGE_PATH = COLD;

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const src = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");

const { queryStatesItsOwnWindow } = await import("../server/exqlTimeWindow");
const { fetchLogEvidence, documentValue } = await import("../server/lib/logEvidence");

console.log("\n1. ExSIEM-ANALYST-001 — the query's own window is recognised by the parser, in every form");
{
  for (const q of ["logs last 24h | where a = \"b\"", "logs last 24 hours", "ip:192.0.2.11 last 7d", "today", "logs last week",
    "logs after 2026-12-08T00:00:00Z before 2026-12-08T23:59:59.999Z", "logs from 2026-01-01 to 2026-01-02", "user:bob since:2026-01-01", "logs last 0h"])
    ok(queryStatesItsOwnWindow(q) === true, `states a window: ${q}`);
  for (const q of ["logs", "logs | where message contains \"last 24h\"", "\"Failed password\"", "user:last", "logs | head 24"])
    ok(queryStatesItsOwnWindow(q) === false, `states none: ${q}`);
  const route = src("server/routes/featureRoutes.ts");
  ok(/const hasTimeExpr = queryStatesItsOwnWindow\(q\);/.test(route), "the direct ExQL route asks the parser");
  ok(!/const hasTimeExpr = \/\\b\(last/.test(route), "and keeps no private time regex");
}

const answer = (o: { resident?: any; rows?: any[]; complete?: boolean; reason?: string; tier?: string }) => ({
  resident: async () => o.resident ?? null,
  archive: async () => ({ rows: o.rows ?? [], complete: o.complete ?? true, reason: o.reason, tier: o.tier }),
});
console.log("\n2. ExSIEM-ANALYST-004 — four answers about an event's evidence, never merged");
{
  const at = new Date("2019-02-01T00:00:01Z");
  const kept = await fetchLogEvidence({ tenantId: "t", id: "a", at }, answer({ tier: "frozen", rows: [{ id: "a", storage_tier: "warm", raw_payload: '{"raw":"<34>line"}', normalized_payload: '{"event":{"outcome":"failure"}}' }] }));
  ok(kept.state === "retained" && kept.tier === "frozen" && (kept as any).rawPayload.raw === "<34>line" && (kept as any).normalizedPayload.event.outcome === "failure", "retained: both documents, parsed, with the archive object's tier — not the row's stale \"warm\"");
  ok(((await fetchLogEvidence({ tenantId: "t", id: "a", at }, answer({ rows: [{ id: "a", storage_tier: "warm", raw_payload: "x" }] }))) as any).tier === "archive", "when the objects covering that instant do not agree on a tier, it is just \"archive\"");
  ok((await fetchLogEvidence({ tenantId: "t", id: "a", at }, answer({ rows: [{ id: "a", raw_payload: "", normalized_payload: null }] }))).state === "not_retained", "not retained: the event is there and nothing was kept");
  ok((await fetchLogEvidence({ tenantId: "t", id: "a", at }, answer({ rows: [{ id: "b", raw_payload: "x" }] }))).state === "not_found", "not found: a complete read without it");
  const un = await fetchLogEvidence({ tenantId: "t", id: "a", at }, answer({ rows: [], complete: false, reason: "1 archive object(s) for that time could not be read" }));
  ok(un.state === "unavailable" && /could not be read/.test((un as any).reason), "unavailable: an incomplete read is not an absence");
  ok((await fetchLogEvidence({ tenantId: "t", id: "a" }, answer({ rows: [{ id: "a", raw_payload: "x" }] }))).state === "not_found", "with no timestamp the archive is not searched at all");
  ok((await fetchLogEvidence({ tenantId: "t", id: "a" }, answer({ resident: { tier: "warm", raw: { raw: "l" }, normalized: {} } }))).state === "retained", "a resident row answers from the database");
  ok(documentValue("  ") === null && documentValue({}) === null && documentValue("plain line") === "plain line" && (documentValue('{"a":1}') as any).a === 1, "a stored document: empty is nothing, JSON text is parsed, a line stays a line");

  const page = src("client/src/pages/log-search.tsx"), comp = src("client/src/components/ArchivedEvidence.tsx");
  ok(/if \(log\.payloadFetched === false\) return <ArchivedEvidence id=\{log\.id\} timestamp=\{log\.timestamp\} tier=\{log\.storageTier\} tenantId=\{log\.tenantId\} onLoaded=\{onEvidenceLoaded\} \/>;/.test(page), "Log Search shows \"not loaded\" for an archive row, not \"none retained\"");
  // EXSIEM-121-05: loaded evidence lived in the card alone — missing from the detail, blank in the export.
  ok(/const applyEvidence = useCallback\(\(logId: string, evidence: Evidence\) => \{/.test(page) && /setSelectedLog\(\(prev\) => \(prev && prev\.id === logId \? \{ \.\.\.prev, \.\.\.patch \} : prev\)\);\s*setSearchResults\(\(prev\) => \(prev \? \{ \.\.\.prev, logs: prev\.logs\.map\(\(l\) => \(l\.id === logId \? \{ \.\.\.l, \.\.\.patch \} : l\)\) \} : prev\)\);\s*\}, \[\]\);\s*\/\*\*\s*\* The live query text/.test(page),
    "loaded documents are put on the row — in the result list and in the open detail");
  ok(/onEvidenceLoaded=\{applyEvidence\}/.test(page) && /<ArchivedEvidence id=\{selectedLog\.id\} timestamp=\{selectedLog\.timestamp\} tenantId=\{selectedLog\.tenantId\} onLoaded=\{applyEvidence\} \/>/.test(page), "the detail dialog offers the same load, into the same row");
  ok(/l\.payloadFetched === false \? "\(archived — retained documents not loaded\)" : \(l\.rawPayload\?\.raw \?\? ""\)/.test(page), "the export's Raw cell is the loaded line, or says it was not loaded — never a bare blank");
  ok(/onClick=\{\(e\) => \{ e\.stopPropagation\(\); void load\(\); \}\}/.test(comp) && /onClick=\{\(e\) => e\.stopPropagation\(\)\} data-testid=\{`text-evidence-not-loaded-/.test(comp), "loading evidence does not open the detail dialog behind it");
  ok(/apiJson<Evidence>\(evidenceUrl\(id, timestamp\), "GET", undefined, tenantId \? \{ tenant: tenantId \} : undefined\)/.test(comp) && /if \(got && \(got\.state === "retained" \|\| got\.state === "not_retained"\)\) onLoaded\?\.\(id, got\);/.test(comp),
    "the request names the ROW's tenant, and a definite answer is handed to the page");
  const qc = src("client/src/lib/queryClient.ts");
  ok(/opts\?\.tenant\s*\? \{ "X-Requested-With": "XMLHttpRequest", "X-Selected-Tenant": opts\.tenant \}/.test(qc), "…as the selected-tenant header the server already authorises — no new way in");
  ok(page.indexOf("log.payloadFetched === false") < page.indexOf("text-no-raw-${log.id}"), "…and decides that before it can say nothing was retained");
  ok(/Retained documents not loaded/.test(comp) && /Load retained evidence/.test(comp) && /`\/api\/logs\/evidence\/\$\{encodeURIComponent\(id\)\}\?at=\$\{encodeURIComponent\(at\)\}`/.test(comp), "one click fetches this event's documents by id and timestamp");
  for (const s of ["text-evidence-not-found-", "text-evidence-unavailable-", "text-no-raw-", "text-raw-", "text-normalized-"]) ok(comp.includes(s), `the component renders ${s.replace(/^text-|-$/g, "")} as its own state`);
  ok(/storageTier: r\.storage_tier \?\? r\.storageTier \?\? "cold", \.\.\.\(tierNeedsRaw \? \{\} : \{ payloadFetched: false \}\)/.test(src("server/exqlEngine.ts")), "the engine marks an archive row whose payload it did not read");
  const route = src("server/routes/featureRoutes.ts");
  ok(/router\.get\("\/logs\/evidence\/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation,/.test(route) && /fetchLogEvidence\(\{ tenantId, id, at \}\)/.test(route), "GET /api/logs/evidence/:id is authenticated, analyst-gated and tenant-scoped");
}

if (!requireLiveDb("the archive and diagnostic exercise")) {
  console.log(`\nan-archived-event-shows-its-evidence: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `evidence-${randomUUID().slice(0, 8)}`, OTHER = `${TENANT}-other`;
const MARK = `EVGATE_${TENANT.replace(/-/g, "_")}`;
try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6) ON CONFLICT (id) DO NOTHING`, [TENANT, "evidence gate", `${TENANT}@example.test`, OTHER, "evidence gate other", `${OTHER}@example.test`]);
  const now = Date.now();
  for (let i = 0; i < 6; i++) await pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, action, source_ip, raw_payload) VALUES ($1,$2,$3,$4,'info','authentication',$5,'allow','192.0.2.11',$6)`,
    [`${TENANT}-hot-${i}`, TENANT, new Date(now - (i + 1) * 60_000).toISOString(), "evgate", `${MARK} hot ${i}`, i === 5 ? null : JSON.stringify({ raw: `<34>hot line ${i} ${MARK}` })]);

  const { writeParquet } = await import("../server/parquetColdWriter");
  const t0 = Date.parse("2019-02-01T00:00:00Z");
  const coldRows = [0, 1, 2, 3].map((i) => ({
    id: `${TENANT}-frozen-${i}`, tenantId: TENANT, timestamp: new Date(t0 + i * 1000), source: "evgate", level: "info", category: i === 3 ? "network" : "authentication",
    message: `${MARK} frozen ${i}`, sourceIp: "192.0.2.11", action: i < 2 ? "login_failed" : "login_success",
    rawPayload: { raw: `<34>Feb  1 00:00:0${i} host sshd[1]: archived line ${i} ${MARK}`, parserUsed: "syslog" },
    normalizedPayload: { event: { outcome: i < 2 ? "failure" : "success" }, host: { name: `frozen-${i}` } },
  }));
  const key = `evidence-gate/${TENANT}.parquet`;
  fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
  await writeParquet(coldRows as any, { outputPath: path.join(COLD, key), compression: "BROTLI" });
  await pool.query(
    `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
     VALUES ($1,$2,'frozen','local','local',$3,$4,$5,$4,'parquet','brotli',$6,false)`,
    [TENANT, key, coldRows.length, coldRows[0].timestamp.toISOString(), coldRows[3].timestamp.toISOString(), fs.statSync(path.join(COLD, key)).size]);

  const { executeExQL } = await import("../server/exqlEngine");
  const { enrichExQLQuery } = await import("../server/routes/featureRoutes");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;
  const WINDOW = "after 2019-02-01T00:00:00Z before 2019-02-01T00:00:05Z";

  console.log("\n3. ExSIEM-ANALYST-001 — one effective range, and the answer the query alone gives");
  {
    const q = `logs last 24h | where message contains "${MARK}"`;
    const same = enrichExQLQuery(q, "24h");
    ok((same.match(/last 24h/g) ?? []).length === 1, `an explicit \`last 24h\` plus body 24h is one range  [${same.slice(0, 40)}]`);
    ok(enrichExQLQuery(q, "7d") === q, "a different body preset does not override or join the query's own");
    ok(enrichExQLQuery(`logs ${WINDOW}`, "24h") === `logs ${WINDOW}`, "absolute dates in the query are left alone");
    ok(enrichExQLQuery(`logs | where message contains "${MARK}"`, "24h").startsWith("logs last 24h |"), "a query with no window still gets the body's");
    ok(/last 24h/.test(enrichExQLQuery(`logs | where message contains "last 24h"`, "24h").split("|")[0]), "`last 24h` inside a quoted value is not the query's window");
    const alone = await run(q), enriched = await run(same);
    ok(alone.totalCount === 6 && enriched.totalCount === 6, `the enriched query finds what the query finds  [${alone.totalCount} / ${enriched.totalCount}, database: 6]`);
    for (const tail of [`| where action = "allow" | sort timestamp asc | head 3`, `| stats count by category`, `| table id,timestamp`]) {
      const a = await run(`${q} ${tail}`), b = await run(enrichExQLQuery(`${q} ${tail}`, "24h"));
      ok(a.success && b.success && a.rows.length === b.rows.length && a.rows.length > 0, `…with \`${tail}\`  [${a.rows.length} / ${b.rows.length}]`);
    }
  }

  console.log("\n4. ExSIEM-ANALYST-004 — an archived event's evidence is one fetch away, and exact");
  {
    const plain = await run(`logs ${WINDOW} | where message contains "${MARK}"`);
    ok(plain.success && plain.rows.length === 4, `the archive rows are found  [${plain.rows.length}]`);
    ok(plain.rows.every((r: any) => r.payloadFetched === false && r.rawPayload === undefined), "an ordinary archive result says its payload was not read");
    const asked = await run(`logs ${WINDOW} | where message contains "${MARK}" | sort timestamp asc | table id,timestamp,rp.raw,event.outcome`);
    ok(asked.rows.length === 4 && /archived line 0/.test(JSON.stringify(asked.rows[0])), "a query that names the raw line still gets it");
    for (const row of coldRows) {
      const e: any = await fetchLogEvidence({ tenantId: TENANT, id: row.id, at: row.timestamp });
      ok(e.state === "retained" && e.tier === "frozen" && JSON.stringify(e.rawPayload) === JSON.stringify(row.rawPayload) && JSON.stringify(e.normalizedPayload) === JSON.stringify(row.normalizedPayload),
        `${row.id.slice(-8)}: raw and normalized documents are the ones in the file  [${e.state}, ${e.tier}]`);
    }
    const rounded: any = await fetchLogEvidence({ tenantId: TENANT, id: coldRows[2].id, at: new Date(coldRows[2].timestamp.getTime() + 400) });
    ok(rounded.state === "retained", "a timestamp a few hundred ms off still finds it");
    ok((await fetchLogEvidence({ tenantId: OTHER, id: coldRows[0].id, at: coldRows[0].timestamp })).state === "not_found", "another tenant asking for the same id finds nothing");
    ok((await fetchLogEvidence({ tenantId: TENANT, id: `${TENANT}-frozen-9`, at: coldRows[0].timestamp })).state === "not_found", "an id that is not in the archive is not found");
    const hot: any = await fetchLogEvidence({ tenantId: TENANT, id: `${TENANT}-hot-0` });
    ok(hot.state === "retained" && /hot line 0/.test(hot.rawPayload.raw), "a resident event answers without a timestamp");
    ok((await fetchLogEvidence({ tenantId: TENANT, id: `${TENANT}-hot-5` })).state === "not_retained", "a resident event with no payload is \"not retained\" — the only case that is");
  }

  console.log("\n5. ExSIEM-ANALYST-005 — a zero is explained with the window that was searched, and a partial zero is not an absence");
  {
    const { executedWindow, zeroResultPolicy, partialZeroWarning } = await import("../server/searchConsistency");
    const w = executedWindow(`logs ${WINDOW} | stats count by category`, { start: new Date(now - 86_400_000) });
    ok(w.since.toISOString() === "2019-02-01T00:00:00.000Z" && w.until?.toISOString() === "2019-02-01T00:00:05.000Z", `the query's own dates outrank the body's  [${w.since.toISOString()}]`);
    const rel = executedWindow("logs last 7d");
    ok(Math.abs(Date.now() - rel.since.getTime() - 7 * 86_400_000) < 5_000, "a relative window is its own length back from now");
    const body = executedWindow("logs", { start: new Date("2026-01-01T00:00:00Z"), end: new Date("2026-01-02T00:00:00Z") });
    ok(body.since.toISOString() === "2026-01-01T00:00:00.000Z" && body.until?.toISOString() === "2026-01-02T00:00:00.000Z", "with no window in the query, the body's dates are used");

    const q = `logs ${WINDOW} | where category = "nosuchcategory" | stats count by category`;
    const zero = () => ({ success: true, totalCount: 0, rows: [], aggregation: {} });
    const partial = await zeroResultPolicy({ result: zero(), originalQuery: q, exqlQuery: q, tenantId: TENANT, typed: true, broaden: false, partial: true });
    const text = partial.consistencyWarnings.join(" ");
    ok(text.includes(partialZeroWarning()) && /historical absence is not verified/.test(text), `a partial zero says absence is not verified  [${text.slice(0, 70)}]`);
    ok(!/true no-match/.test(text) && !/searchable event\(s\) in this window/.test(text), "…and makes no claim about the window");
    const whole = await zeroResultPolicy({ result: zero(), originalQuery: q, exqlQuery: q, tenantId: TENANT, typed: true, broaden: false, partial: false, effectiveFilters: { start: new Date(now - 86_400_000) } });
    const wt = whole.consistencyWarnings.join(" ");
    ok(/no searchable events in this window at all/.test(wt) && !/has 6 searchable/.test(wt), `a complete zero over 2019 counts 2019 — not the 6 events of the last day  [${wt.slice(0, 90)}]`);
    const recent = `logs last 24h | where category = "nosuchcategory"`;
    const rz = await zeroResultPolicy({ result: { success: true, totalCount: 0, rows: [] }, originalQuery: recent, exqlQuery: recent, tenantId: TENANT, typed: true, broaden: false });
    ok(/true no-match: the tenant has 6 searchable event\(s\) in this window/.test(rz.consistencyWarnings.join(" ")), "a complete zero over the last day still says how much was searched");
    ok(/partial: !!searchCompleteness\(result\.plan\)\?\.partial,/.test(src("server/routes.ts")), "Log Search passes the engine's completeness to the diagnostic");
  }

  console.log("\n6. The form's exact templates and Show recent logs run as written");
  {
    const { EXACT_TEMPLATES, RECENT_LOGS_QUERY } = await import("../client/src/lib/searchFormState");
    for (const t of [...EXACT_TEMPLATES, { label: "Show recent logs", query: RECENT_LOGS_QUERY }]) {
      const r = await run(t.query);
      ok(r.success === true && Array.isArray(r.rows), `${t.label}: ${t.query.slice(0, 60)}  [${r.success ? r.rows.length + " row(s)" : r.error}]`);
    }
    const f = await run(`logs last 24h | where event.outcome = "failure"`), s2 = await run(`logs last 24h | where action = "allow"`);
    ok(f.success && s2.success && s2.totalCount === 6, "the outcome predicate the Outcome buttons compile to is one the engine evaluates");
  }
} finally {
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
  for (const t of [TENANT, OTHER]) { await purgeTenant(pool as any, t).catch(() => undefined); await pool.query(`DELETE FROM tenants WHERE id = $1`, [t]).catch(() => undefined); }
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} an-archived-event-shows-its-evidence: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
