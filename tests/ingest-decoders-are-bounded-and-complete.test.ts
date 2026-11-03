/** ExSIEM — release regression test. */
/**
 * Ingest decoders keep every record they are given, refuse what they cannot
 * frame, stay inside a budget, and do not monopolise the event loop
 * (audit 110 ING-09, ING-10, ING-11, ING-12, ING-13, ING-16).
 *
 *   ING-09  HEC concatenated JSON with a malformed or incomplete suffix was a
 *           one-event "success" — the rest silently gone.
 *   ING-10  Fluent Bit json_stream split on `}{` inside string values; and the
 *           global JSON parser answered 400 to a json_stream body before the
 *           route's decoder ever saw it.
 *   ING-11  Fluent Bit materialised any number of records (siblings cap 10 000).
 *   ING-12  OTLP/JSON had no attribute/array budget (protobuf: 200 000).
 *   ING-13  The shared pipeline ran a whole batch in one microtask burst.
 *   ING-16  The durable queue (INGEST_QUEUE_MODE=pg) skipped the writer's NUL
 *           sanitation, so a NUL anywhere in a row failed the whole insert.
 *
 * Real modules throughout; the only stubs are the writer's enqueue (to observe
 * scheduling) and the queue's pool (to capture the INSERT parameters).
 * DB-free (closed-port database).
 *
 * RED-PROOF (each verified by reintroducing the defect):
 *   · hecFormats classifyBody — use the lenient parseHecEventBody again → ING-09 red.
 *   · fluentbitIngest — the old `split(/(?<=\})\s*(?=\{)/)` stream split → ING-10 red;
 *     index.ts — put "/api/fluentbit" back in the JSON prefix list and drop
 *     its express.raw mount → the source-order assertion goes red.
 *   · fluentbitIngest — remove the FluentbitRecordBudgetError throws → ING-11 red.
 *   · otlpIngest — make spendJson a no-op → ING-12 red.
 *   · routes.ts processIngestedLogs — one Promise.all over the whole batch → ING-13 red.
 *   · ingestQueue.ts — remove the stripNulFromRow loop → ING-16 red.
 *
 * Usage: npx tsx tests/ingest-decoders-are-bounded-and-complete.test.ts
 */
// Optional live leg for ING-16: point EXSIEM_ING_LIVE_DATABASE_URL at a scratch
// PostgreSQL database and the queue INSERT really runs (the gate creates
// security_logs from migrations/0000 if absent, and ingest_queue from it).
const LIVE = process.env.EXSIEM_ING_LIVE_DATABASE_URL;
process.env.DATABASE_URL = LIVE ?? "postgresql://gate:gate@127.0.0.1:1/ingest_decoder_gate_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.FIELD_ENCRYPTION_KEY ||= "0000000000000000000000000000000000000000000000000000000000000000";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error";

import express from "express";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Readable } from "node:stream";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

const hec = await import("../server/hecFormats");
const fb = await import("../server/fluentbitIngest");
const otlp = await import("../server/otlpIngest");

console.log("\n── ING-09: HEC framing — all or nothing in the JSON lane ──");
{
  const good = '{"event":"security blocked one"}{"event":"security blocked two"}';
  const g = hec.classifyBody(good);
  ok(g.kind === "json" && g.events.length === 2, "two well-framed concatenated events → JSON lane, two events");
  const nl = hec.classifyBody('{"event":"a"}\n{"event":"b"}\n');
  ok(nl.kind === "json" && nl.events.length === 2, "newline-separated (NDJSON-shaped) events → JSON lane");
  const braces = hec.classifyBody('{"event":"x }{ y"}{"event":"z"}');
  ok(braces.kind === "json" && braces.events.length === 2 && braces.events[0].event === "x }{ y", "braces inside a string value are not boundaries");
  for (const bad of ['{"event":"security blocked"}{"event":', '{"event":"security blocked"}{bad}', '{"event":"security blocked"} garbage {"event":"x"}', '{"event":"a"}}']) {
    const c = hec.classifyBody(bad);
    ok(c.kind === "lines" && c.lines.join("\n") === bad.trim(), `malformed framing ${JSON.stringify(bad.slice(28, 48))}… → the whole body is retained as text lines, nothing discarded`);
  }
}

console.log("\n── ING-10: Fluent Bit json_stream — a quote-aware tokenizer, reachable over HTTP ──");
const STREAM = '{"log":"security }{ blocked"}{"log":"security failed"}';
{
  const docs = fb.parseFluentbitBody(STREAM);
  ok(docs.length === 2 && docs[0].log === "security }{ blocked" && docs[1].log === "security failed", `two records, braces inside a string are not a boundary (${JSON.stringify(docs)})`);
  const esc = fb.parseFluentbitBody('{"log":"a \\"}{\\" b"}{"log":"c"}');
  ok(esc.length === 2 && esc[0].log === 'a "}{" b', "escaped quotes inside a value do not end the string");
  const broken = fb.parseFluentbitBody('{"log":"a"}{"log":');
  ok(broken.length === 1 && typeof broken[0].log === "string" && broken[0].log.includes('{"log":'), "an unterminated stream is kept whole as one raw record, not truncated");
  ok(fb.parseFluentbitBody('[{"log":"a"},{"log":"b"}]').length === 2 && fb.parseFluentbitBody('{"log":"a"}\n{"log":"b"}').length === 2,
    "json and json_lines formats unchanged");

  // The middleware order index.ts uses: the Fluent Bit prefix gets the raw body
  // BEFORE any JSON parser, so a json_stream body under application/json is
  // the decoder's to read.
  const src = readFileSync(join(ROOT, "server", "index.ts"), "utf8");
  const rawAt = src.indexOf('app.use("/api/fluentbit", express.raw(');
  const prefixAt = src.indexOf("for (const [prefixes, limit] of BODY_LIMIT_PREFIXES)");
  const listStart = src.indexOf("const BODY_LIMIT_PREFIXES");
  const jsonList = src.slice(listStart, src.indexOf("];", listStart));
  ok(rawAt > 0 && rawAt < prefixAt && rawAt < src.indexOf('app.use(express.json({ limit: "1mb" }))'),
    "index.ts mounts express.raw for /api/fluentbit before every JSON parser");
  ok(!/"\/api\/fluentbit"/.test(jsonList), "…and /api/fluentbit is no longer in the JSON prefix list");
  // Functional: the same two parsers over a real request stream.
  const run = (mw: any) => new Promise<{ err: any; body: any }>((resolve) => {
    const req: any = Readable.from([Buffer.from(STREAM)]);
    req.headers = { "content-type": "application/json", "content-length": String(Buffer.byteLength(STREAM)) };
    req.method = "POST";
    mw(req, {}, (err: any) => resolve({ err, body: req.body }));
  });
  const viaJson = await run(express.json({ limit: "10mb" }));
  ok(viaJson.err?.status === 400, "control: the JSON parser rejects a json_stream body (what used to happen)");
  const viaRaw = await run(express.raw({ type: () => true, limit: "10mb" }));
  ok(!viaRaw.err && Buffer.isBuffer(viaRaw.body) && fb.fluentbitRecordsToLogs(viaRaw.body).length === 2,
    "the raw mount hands the decoder the bytes, and it yields both records");
}

console.log("\n── ING-11: Fluent Bit record budget, counted before materialising ──");
{
  const cap = fb.MAX_FLUENTBIT_RECORDS_PER_REQUEST;
  ok(cap === 10_000, `the cap is the siblings' 10 000 (${cap})`);
  const rec = '{"log":"security blocked"}';
  const shapes: Array<[string, (n: number) => string]> = [
    ["json", (n) => "[" + Array(n).fill(rec).join(",") + "]"],
    ["json_lines", (n) => Array(n).fill(rec).join("\n")],
    ["json_stream", (n) => Array(n).fill(rec).join("")],
  ];
  for (const [name, make] of shapes) {
    let refused: any = null;
    try { fb.fluentbitRecordsToLogs(make(cap + 1)); } catch (e) { refused = e; }
    ok(refused instanceof fb.FluentbitRecordBudgetError, `${name}: ${cap + 1} records → FluentbitRecordBudgetError (route answers 413)`);
    let atCap = -1;
    try { atCap = fb.fluentbitRecordsToLogs(make(cap)).length; } catch { /* */ }
    ok(atCap === cap, `${name}: exactly ${cap} records are accepted (${atCap})`);
  }
  const routes = readFileSync(join(ROOT, "server", "routes.ts"), "utf8");
  ok(/if \(e instanceof FluentbitRecordBudgetError\) return res\.status\(413\)/.test(routes), "the Fluent Bit route maps the budget error to 413");
}

console.log("\n── ING-12: OTLP/JSON element budget = protobuf's ──");
{
  ok(otlp.MAX_OTLP_JSON_ELEMENTS === 200_000, "the JSON budget is the protobuf decoder's 200 000");
  const attrs = (n: number) => Array.from({ length: n }, (_, i) => ({ key: "k" + i, value: { stringValue: "v" } }));
  const body = (n: number) => ({ resourceLogs: [{ scopeLogs: [{ logRecords: [{ body: { stringValue: "security blocked" }, attributes: attrs(n) }] }] }] });
  let threw: any = null;
  try { otlp.otlpLogsToEntries(body(200_001)); } catch (e) { threw = e; }
  ok(threw instanceof RangeError && /200000/.test(String(threw?.message)), `200 001 attributes on one record → RangeError (${threw?.message})`);
  ok(otlp.otlpLogsToEntries(body(100_000)).length === 1, "100 000 attributes still convert");
  // Array elements and resource attributes spend the same budget.
  const arr = { resourceLogs: [{ resource: { attributes: attrs(100_000) }, scopeLogs: [{ logRecords: [{ body: { arrayValue: { values: Array.from({ length: 100_001 }, () => ({ stringValue: "x" })) } } }] }] }] };
  threw = null; try { otlp.otlpLogsToEntries(arr); } catch (e) { threw = e; }
  ok(threw instanceof RangeError, "resource attributes + array elements share one aggregate budget");
  ok(otlp.otlpLogsToEntries(body(10)).length === 1, "the budget resets per conversion (a later small payload converts)");
  const metricsWide = { resourceMetrics: [{ scopeMetrics: [{ metrics: [{ name: "m", gauge: { dataPoints: [{ asInt: "1", attributes: attrs(200_001) }] } }] }] }] };
  threw = null; try { otlp.otlpMetricsToEntries(metricsWide); } catch (e) { threw = e; }
  ok(threw instanceof RangeError, "the metrics converter is bounded the same way");
}

console.log("\n── ING-13: the shared pipeline yields between chunks ──");
{
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const { processIngestedLogs } = await import("../server/routes");
  let timerFired = false, enqueuedBeforeTimer = 0, enqueuedAfterTimer = 0;
  const realEnqueue = (batchLogWriter as any).enqueue;
  (batchLogWriter as any).enqueue = () => { if (timerFired) enqueuedAfterTimer++; else enqueuedBeforeTimer++; return true; };
  const N = 2_000;
  // Tenant "" keeps the gate fully in-process (no rule read): the cached-rule,
  // known-parser hot path the finding is about.
  const logs = Array.from({ length: N }, (_, i) => ({ timestamp: new Date(), source: `fair${i % 7}`, level: "error" as const, category: "security",
    message: `ransomware malware exploit backdoor blocked event=${i} host=srv${i}`, rawPayload: {} }));
  setImmediate(() => { timerFired = true; });
  const r = await processIngestedLogs(logs, "", "fair", "otlp");
  (batchLogWriter as any).enqueue = realEnqueue;
  ok(r.total === N && enqueuedBeforeTimer + enqueuedAfterTimer === r.accepted, `the batch completed (${r.accepted} accepted)`);
  ok(enqueuedBeforeTimer > 0 && enqueuedAfterTimer > 0 && enqueuedBeforeTimer < r.accepted,
    `a macrotask scheduled before the batch ran DURING it (${enqueuedBeforeTimer} rows before the timer, ${enqueuedAfterTimer} after)`);
}

console.log("\n── ING-16: the durable queue applies the writer's NUL sanitation ──");
{
  const { copyPool } = await import("../server/db");
  const { enqueueToIngestQueue } = await import("../server/ingestQueue");
  const { stripNulFromRow } = await import("../server/batchLogWriter");
  let args: any[] = [];
  (copyPool as any).query = async (sql: string, a: any[]) => { if (/INSERT INTO ingest_queue/.test(sql)) args = a; return { rowCount: a?.[0]?.length ?? 0, rows: [] }; };
  (copyPool as any).connect = async () => ({ query: async () => ({ rows: [] }), release() {} });
  let deep: any = { leaf: "deep\u0000value", ["k\u0000ey"]: 1 };
  for (let i = 0; i < 40; i++) deep = { nest: deep };
  const row = {
    id: "00000000-0000-4000-8000-00000000c0de", timestamp: new Date(), source: "s\u0000rc", level: "info", category: "security",
    message: "security\u0000blocked", user: "ad\u0000min", iocs: ["url:https://a.example/\u0000x"],
    rawPayload: { evidence: "a\u0000b", ["bad\u0000key"]: "v", list: ["x\u0000"], deep },
    normalizedPayload: { user: { name: "a\u0000b" } },
  };
  await enqueueToIngestQueue([row as any]);
  const all = JSON.stringify(args);
  ok(args.length > 0, "the INSERT was issued");
  ok(!args[4][0].includes("\u0000") && !args[2][0].includes("\u0000") && !args[10][0].includes("\u0000"), "message, source and user carry no NUL");
  ok(!String(args[13][0]).includes("\u0000"), "the IOC array literal carries no NUL");
  ok(!args[18][0].includes("\\u0000") && !args[19][0].includes("\\u0000"), "raw and normalized jsonb carry no NUL escape — keys, values, and a value nested 40 deep");
  ok(JSON.parse(args[18][0]).badkey === "v" && JSON.parse(args[18][0]).evidence === "ab", "the data is kept, only the NUL is removed");
  ok(!all.includes("\\u0000"), "no parameter of the INSERT carries a NUL");
  // Same function the writer's normalize() runs: one sanitation for both paths.
  const w = stripNulFromRow({ message: "x\u0000y", rawPayload: { a: ["\u0000"] } } as any);
  ok(w.message === "xy" && w.rawPayload.a[0] === "", "the writer path and the queue path share stripNulFromRow");
  const writerSrc = readFileSync(join(ROOT, "server", "batchLogWriter.ts"), "utf8");
  ok(/private normalize\(entry: BatchLogEntry\): void \{[\s\S]*?stripNulFromRow\(entry as any\);/.test(writerSrc), "batchLogWriter.normalize() calls the same stripNulFromRow");
}

if (LIVE) {
  console.log("\n── ING-16 live: the sanitised queue row is accepted by PostgreSQL ──");
  const pg = (await import("pg")).default;
  const c = new pg.Client({ connectionString: LIVE });
  await c.connect();
  try {
    const base = readFileSync(join(ROOT, "migrations", "0000_cheerful_black_tom.sql"), "utf8");
    const ddl = /CREATE TABLE "security_logs" \([\s\S]*?\n\);/.exec(base)![0].replace('CREATE TABLE "security_logs"', 'CREATE TABLE IF NOT EXISTS "security_logs"');
    await c.query(ddl);
    const realDb = await import("../server/db");
    // The stubs above replaced the shared pool's methods; the live leg uses a fresh pool.
    const livePool = new pg.Pool({ connectionString: LIVE, max: 2 });
    (realDb.copyPool as any).query = livePool.query.bind(livePool);
    (realDb.copyPool as any).connect = livePool.connect.bind(livePool);
    const { enqueueToIngestQueue, INGEST_QUEUE_DDL } = await import("../server/ingestQueue");
    for (const stmt of INGEST_QUEUE_DDL) await c.query(stmt);
    const id = "00000000-0000-4000-8000-0000000110a1";
    await c.query(`DELETE FROM ingest_queue WHERE id = $1`, [id]).catch(() => {});
    let deep: any = { leaf: "d\u0000eep", ["k\u0000"]: 1 };
    for (let i = 0; i < 40; i++) deep = { nest: deep };
    let err: any = null;
    try {
      await enqueueToIngestQueue([{ id, timestamp: new Date(), source: "s\u0000", level: "info", category: "security", message: "live\u0000nul",
        iocs: ["url:https://x.example/\u0000"], rawPayload: { a: "b\u0000", ["c\u0000"]: 1, deep }, normalizedPayload: { user: { name: "u\u0000" } } } as any]);
    } catch (e) { err = e; }
    ok(err === null, `PostgreSQL accepts the queued row (${err?.message ?? "ok"})`);
    const r = await c.query(`SELECT message, iocs, raw_payload FROM ingest_queue WHERE id = $1`, [id]);
    ok(r.rows[0]?.message === "livenul" && r.rows[0]?.raw_payload?.a === "b", `…stored with the NUL removed and the data kept (${JSON.stringify(r.rows[0]?.message)})`);
    await c.query(`DELETE FROM ingest_queue WHERE id = $1`, [id]);
    await livePool.end();
  } finally {
    await c.end();
  }
}

console.log(`\n${failed ? "❌" : "✅"} ingest-decoders-are-bounded-and-complete: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
