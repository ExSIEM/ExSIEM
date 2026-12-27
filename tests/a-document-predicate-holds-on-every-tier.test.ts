/** ExSIEM — release regression test. */
/**
 * A document predicate holds on every tier.
 *
 * A predicate on a document-backed field — `where process.name = cmd.exe`,
 * `winlog.event_id = 4624`, `event.outcome != success`, every spelling that
 * resolves to a `normalized_payload` path — held on the hot tier only. The
 * 2026-10-14 storage audit (docs/EXNORM.md → "Audit, 2026-10-14", F1–F3/D6)
 * reproduced the rest: the normalized document never reached ClickHouse, the
 * Parquet reader listed the column as "normalized" (a name no file has) so it
 * could not be asked for, and filterTierRows skipped every `np.*` residual —
 * a 95-day `where process.name = cmd.exe` returned the historical window
 * UNFILTERED while the plan said the filters were re-applied.
 *
 * This gate pins the three parts of the fix:
 *   1. the writer puts the document on the ClickHouse row and the client
 *      declares, reconciles, inserts and (on demand) selects the column;
 *   2. the Parquet reader hands the document back under the writer's name;
 *   3. the residual pass evaluates `np.*` against the document with the hot
 *      tier's array and negation semantics, refuses a row that has none, and
 *      the plan says how many and against which fields.
 *
 * DB-free. Run:  npx tsx tests/a-document-predicate-holds-on-every-tier.test.ts
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";
process.env.SESSION_SECRET ??= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}
const read = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");
const ids = (rows: any[]) => rows.map((r) => r.id).sort().join(",");

async function main(): Promise<void> {
  // ── 1. The document rides the ClickHouse row, and the client knows the column ──
  console.log("\n── the writer puts the document on the ClickHouse row ──");
  const { toClickHouseRow, toNormalizedPayloadText } = await import("../server/batchLogWriter");
  const doc = { process: { name: "cmd.exe", executable: "C:\\Windows\\System32\\cmd.exe" }, winlog: { event_id: 4688 }, labels: { sensorId: "S1" } };
  const entry: any = { id: "e1", tenantId: "t", timestamp: new Date("2026-07-01T00:00:00Z"), source: "winlog", level: "info", category: "process", message: "m", normalizedPayload: doc, rawPayload: { parserUsed: "winlog" } };
  const chRow = toClickHouseRow(entry);
  ok(typeof chRow.normalized_payload === "string" && JSON.parse(chRow.normalized_payload).process.name === "cmd.exe", "toClickHouseRow carries the document as JSON text");
  ok(chRow.custom_fields?.sensorId === "S1", "the labels map is still carried beside it");
  ok(toClickHouseRow({ ...entry, normalizedPayload: undefined }).normalized_payload === "", "an entry with no document writes '' (no document), never 'undefined' or '{}'");
  ok(toNormalizedPayloadText({ normalizedPayload: "not-an-object" }) === "", "a non-object document is no document");
  const cyc: any = { a: 1 }; cyc.self = cyc;
  ok(toNormalizedPayloadText({ normalizedPayload: cyc }) === "", "an unserializable document is no document rather than a thrown insert");

  console.log("\n── the ClickHouse client declares, reconciles, inserts and selects the column ──");
  const ch = read("server/clickhouseClient.ts");
  ok(/CREATE TABLE IF NOT EXISTS security_logs \([\s\S]*?normalized_payload String DEFAULT '' CODEC\(ZSTD\(3\)\),[\s\S]*?\) ENGINE =/.test(ch), "the security_logs DDL declares normalized_payload String DEFAULT ''");
  ok(ch.includes("ALTER TABLE security_logs ADD COLUMN IF NOT EXISTS normalized_payload String DEFAULT ''"), "the column is reconciled onto an already-existing table (CREATE TABLE IF NOT EXISTS never adds one)");
  ok(/normalized_payload:\s*l\.normalized_payload \|\| ""/.test(ch), "insertLogs maps the row's normalized_payload ('' when absent)");
  ok(ch.includes('${opts.withNormalized ? ", normalized_payload" : ""}'), "queryLogs SELECTs the column only when asked (withNormalized), keeping the pivot projections covering otherwise");
  ok(/export interface CHSecurityLog \{[\s\S]*?normalized_payload\?: string;[\s\S]*?\n\}/.test(ch), "CHSecurityLog declares the field");
  ok(/export interface CHQueryOptions \{[\s\S]*?withNormalized\?: boolean;[\s\S]*?\n\}/.test(ch), "CHQueryOptions declares withNormalized");
  const projectionCols = ch.match(/const _PROJECTION_COLS =([\s\S]*?);/)?.[1] ?? "";
  ok(projectionCols.includes("ai_action") && !projectionCols.includes("normalized_payload"), "the column is NOT in _PROJECTION_COLS (it is selected on demand, like custom_fields)");

  // ── 2. The Parquet reader hands the document back under the writer's name ──
  console.log("\n── the cold tier: written by the writer, read back by the reader ──");
  const { writeParquet } = await import("../server/parquetColdWriter");
  const { readParquetFile, FAST_COLUMNS } = await import("../server/parquetColdReader");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-doc-tier-"));
  const file = path.join(dir, "rows.parquet");
  try {
    await writeParquet([
      { id: "p1", tenantId: "t", timestamp: new Date("2026-07-01T00:00:00Z"), source: "winlog", level: "info", category: "process", message: "cmd ran", normalizedPayload: doc },
      { id: "p2", tenantId: "t", timestamp: new Date("2026-07-01T00:01:00Z"), source: "winlog", level: "info", category: "process", message: "no document" },
    ], { outputPath: file, compression: "UNCOMPRESSED" });
    const withDoc = await readParquetFile(file, { tenantId: "t", columns: [...FAST_COLUMNS, "normalized_payload"] });
    const p1 = withDoc.find((r) => r.id === "p1"), p2 = withDoc.find((r) => r.id === "p2");
    ok(typeof p1?.normalized_payload === "string" && JSON.parse(p1!.normalized_payload!).process.name === "cmd.exe", "a row written with a document reads back with it under `normalized_payload` when asked for");
    ok(p2 != null && (p2.normalized_payload == null || p2.normalized_payload === ""), "a row written without one reads back without one");
    ok(p1?.message === "cmd ran" && p1?.source === "winlog", "the fast columns come with it");
    const fast = await readParquetFile(file, { tenantId: "t" });
    ok(fast.length === 2 && fast.every((r) => r.normalized_payload === undefined), "the default (fast) projection still does not decode the document — it is the widest column after raw_payload");
    const misspelt = await readParquetFile(file, { tenantId: "t", columns: [...FAST_COLUMNS, "normalized"] });
    ok(misspelt.length === 2 && misspelt.every((r) => r.normalized_payload === undefined && (r as any).normalized === undefined), "the old spelling `normalized` names no column and is ignored (the reader lists what the writer writes)");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const ctq = read("server/coldTierQuery.ts");
  ok(/withNormalized\?: boolean;/.test(ctq) && /columns: input\.columns \?\? \(input\.withNormalized \|\| input\.withRaw\s*\?\s*\[\.\.\.FAST_COLUMNS, \.\.\.\(input\.withNormalized \? \["normalized_payload"\] : \[\]\)/.test(ctq), "searchColdTier asks the reader for the document on withNormalized (fast projection + the column)");

  // ── 3. The residual pass evaluates np.* against the document ──
  console.log("\n── filterTierRows: np.* predicates hold against the document, with the hot tier's semantics ──");
  const eng: any = await import("../server/exqlEngine");
  const { filterTierRows, documentTierFilters, documentFilterMatches, tierDocument, noteDocumentRefusals } = eng;
  const rows = [
    { id: "a", level: "info", normalizedPayload: { process: { name: "cmd.exe" }, winlog: { event_id: 4624 }, http: { response: { status_code: 500 } }, tags: ["x", "y"] } },
    { id: "b", level: "info", normalizedPayload: { process: { name: "powershell.exe" }, winlog: { event_id: 4625 }, tags: ["y"] } },
    { id: "c", level: "info" }, // no document: written before the column, or by a writer that produces none
    { id: "d", level: "info", normalizedPayload: { winlog: { event_id: 4624 } } }, // a document without the section
  ];
  const F = (field: string, operator: string, value: any, extra: any = {}) => ({ field, operator, value, ...extra } as any);
  const run = (filters: any[]) => { const stats = { refusedNoDocument: 0 }; const out = filterTierRows(rows, filters, stats); return { ids: ids(out), refused: stats.refusedNoDocument }; };

  let r = run([F("np.process.name", "=", "cmd.exe", { rawField: "process.name" })]);
  ok(r.ids === "a" && r.refused === 1, `equality holds: only the cmd.exe row (got ${r.ids}); the row with no document is refused and counted (${r.refused})`);
  r = run([F("np.process.name", "=", "CMD.EXE")]);
  ok(r.ids === "a", "equality is case-insensitive, as the hot tier's ILIKE is");
  r = run([F("np.process.name", "!=", "cmd.exe")]);
  ok(r.ids === "b,d" && r.refused === 1, `a negation is NULL-inclusive: the row whose document lacks the path satisfies it (got ${r.ids}), the row with no document is still refused`);
  r = run([F("np.process.name", "in", "(cmd.exe, powershell.exe)")]);
  ok(r.ids === "a,b", `in: both named (got ${r.ids})`);
  r = run([F("np.process.name", "not_in", "(cmd.exe, powershell.exe)")]);
  ok(r.ids === "d", `not_in: neither named, missing path included (got ${r.ids})`);
  r = run([F("np.process.name", "contains", "power")]);
  ok(r.ids === "b", `contains (got ${r.ids})`);
  r = run([F("np.process.name", "regex", "^cmd")]);
  ok(r.ids === "a", `regex (got ${r.ids})`);
  r = run([F("np.process.name", "not_regex", "^cmd")]);
  ok(r.ids === "b,d", `not_regex: NULL-inclusive (got ${r.ids})`);
  r = run([F("np.winlog.event_id", "=", "4624")]);
  ok(r.ids === "a,d", `a numeric document value matches its text spelling (got ${r.ids})`);
  r = run([F("np.http.response.status_code", ">", "499")]);
  ok(r.ids === "a", `numeric comparison; a row without the value does not compare (got ${r.ids})`);
  r = run([F("np.process.name", "is_null", null)]);
  ok(r.ids === "d" && r.refused === 1, `is_null: the document without the path, never the row without a document (got ${r.ids}, refused ${r.refused})`);
  r = run([F("np.process.name", "is_not_null", null)]);
  ok(r.ids === "a,b", `is_not_null (got ${r.ids})`);

  console.log("\n── arrays: a positive operator holds for ANY member, a negation for NO member ──");
  r = run([F("np.tags", "=", "x")]);
  ok(r.ids === "a", `np.tags = x matches the row whose list contains x (got ${r.ids})`);
  r = run([F("np.tags", "!=", "x")]);
  ok(r.ids === "b,d", `np.tags != x excludes every row with an x member, keeps the row without tags (got ${r.ids})`);
  r = run([F("np.tags", "contains", "y")]);
  ok(r.ids === "a,b", `np.tags contains y: any member (got ${r.ids})`);
  r = run([F("np.tags", "not_contains", "y")]);
  ok(r.ids === "d", `np.tags not_contains y: no member (got ${r.ids})`);
  ok(documentFilterMatches({ k: ["a", "b"] }, F("np.k", "in", "b,z")) === true && documentFilterMatches({ k: ["a", "b"] }, F("np.k", "not_in", "b,z")) === false, "in / not_in over an array node agree with the SQL path");
  ok(documentFilterMatches({ k: [] }, F("np.k", "=", "a")) === false && documentFilterMatches({ k: [] }, F("np.k", "!=", "a")) === true, "an empty array is no value: a positive fails, a negation holds");

  console.log("\n── composition, refusal accounting, and what is untouched ──");
  r = run([F("level", "=", "info"), F("np.process.name", "=", "cmd.exe"), F("np.winlog.event_id", "=", "4624")]);
  ok(r.ids === "a" && r.refused === 1, `column, document and document filters AND together; the no-document row is counted once however many document filters there are (got ${r.ids}, refused ${r.refused})`);
  r = run([F("level", "=", "info")]);
  ok(r.ids === "a,b,c,d" && r.refused === 0, "with no document predicate nothing is refused and the no-document row passes as before");
  const noStats = filterTierRows(rows, [F("np.process.name", "=", "cmd.exe")]);
  ok(ids(noStats) === "a", "the stats argument is optional (existing callers)");
  const labelRows = [{ id: "l1", customFields: { k: "v" } }, { id: "l2" }];
  ok(ids(filterTierRows(labelRows, [F("np.labels.k", "=", "v")])) === "l1", "np.labels.* keeps its own rule (the custom_fields map, else the document's labels; a row with neither is refused — Q02) — tests/exql-custom-field-fanout pins it");
  ok(documentTierFilters([F("np.labels.k", "=", "v"), F("np.process.name", "=", "x"), F("user", "=", "u"), F("np.", "=", "z")]).map((f: any) => f.field).join() === "np.process.name", "documentTierFilters: np.<path> only — not labels, not columns, not a bare prefix");

  console.log("\n── the row's document, whatever shape the tier hands it back in ──");
  ok(tierDocument({ normalized_payload: JSON.stringify(doc) })?.process?.name === "cmd.exe", "ClickHouse / Parquet: JSON text is parsed");
  ok(tierDocument({ normalizedPayload: doc }) === doc, "legacy NDJSON: the object is used as is");
  ok(tierDocument({ normalized_payload: "" }) === undefined && tierDocument({}) === undefined, "'' and absence are no document");
  ok(tierDocument({ normalized_payload: "{not json" }) === undefined && tierDocument({ normalized_payload: "[1,2]" }) === undefined && tierDocument({ normalized_payload: 42 }) === undefined, "unreadable text, an array and a non-string are no document, never a throw");

  console.log("\n── the plan says what was refused ──");
  const plan: any = { tiers: ["hot_warm", "clickhouse"], reason: "long range", perTier: [] };
  noteDocumentRefusals(plan, { refusedNoDocument: 0 }, [F("np.process.name", "=", "x")]);
  ok(plan.reason === "long range" && plan.incomplete === undefined, "nothing refused → the plan is untouched");
  noteDocumentRefusals(plan, { refusedNoDocument: 3 }, [F("np.process.name", "=", "x"), F("np.winlog.event_id", "=", "1"), F("np.process.name", "!=", "y")]);
  ok(/3 historical rows carried no normalized document and could not be evaluated against process.name, winlog.event_id/.test(plan.reason) && plan.incomplete === true, `the reason names the count and the fields and the answer is marked incomplete (got: ${plan.reason})`);
  noteDocumentRefusals(undefined, { refusedNoDocument: 3 }, []);
  ok(true, "a missing plan is tolerated");

  // ── 4. The engine asks every tier for the document and accounts at every site ──
  console.log("\n── the fan-out: every tier is asked for the document, every residual pass accounts ──");
  const src = read("server/exqlEngine.ts");
  ok((src.match(/withNormalized: tierNeedsDocument,/g) ?? []).length === 3, "ClickHouse, the cold gap-fill and the cold-only read each ask for the document when the query reads it");
  ok(src.includes("const chFiltered = shapeTierRows(filterTierRows(chFresh, tierResidualFilters, tierDocumentStats));"), "the ClickHouse residual pass accounts refusals (and the batch is then shaped by the row pipes — tests/a-display-pipe-projects-every-tier)");
  ok(src.includes("const gapFiltered = shapeTierRows(filterTierRows(gapNorm, tierResidualFilters, tierDocumentStats));"), "the gap-fill residual pass accounts refusals (then shaped)");
  ok(src.includes("const coldFiltered = filterTierRows(normalized, tierResidualFilters, tierDocumentStats);"), "the cold-only residual pass accounts refusals");
  ok((src.match(/noteDocumentRefusals\(queryPlan, tierDocumentStats, tierDocumentFilters\);/g) ?? []).length === 2, "both plans carry the refusal note");
  ok((src.match(/\.\.\.\(tierNeedsDocument \? \{ normalizedPayload: tierDocument\(r\) \} : \{\}\),/g) ?? []).length === 3, "every tier's row shaping carries the document under the key the hot tier uses");
  // A bare keyword reads the document too (it matches payload values), so its
  // clause sits between the two (server/exqlKeywordSearch.ts, 2026-10-22).
  // …and on a custom-label residual, whose cold-tier value lives in the document's labels (Q02).
  ok(/const tierNeedsDocument = tierDocumentFilters\.length > 0 \|\| tierKeywordFilters\.length > 0 \|\| tierNeedsLabels \|\| !!execOpts\?\.window\?\.archiveOnly \|\| shortcutsReadDocument\(tierLegs\)\s*\|\| payloadFieldRefs\(parsed\.pipes, normalizeField\)\.some\(r => r\.column === "normalizedPayload"\);/.test(src), "the document is asked for on a document predicate OR a pipe that references a document field (the row then carries it)");
  ok(read(".github/workflows/ci.yml").includes("tests/a-document-predicate-holds-on-every-tier.test.ts"), "wired into ci.yml");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  A document predicate holds on every tier: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { for (const f of fails) console.log("  - " + f); process.exit(1); }
  process.exit(0); // the engine import holds timers open
}

main().catch((e) => { console.error(e); process.exit(1); });
