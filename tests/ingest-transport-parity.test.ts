/** ExSIEM — release regression test. */
/**
 * One event, every transport, one stored row (audit 110 ING-04, ING-05,
 * ING-06, ING-07, ING-08, ING-14).
 *
 * The same structured security event — an ECS-shaped record whose explicit
 * source/destination endpoints, ports, protocol, process and user DISAGREE with
 * what its free-text message mentions — is sent over Beats, Fluent Bit, Splunk
 * HEC, OTLP/HTTP and the generic JSON and NDJSON routes. Each goes through its
 * REAL converter, the REAL gate and the REAL merge (processIngestedLogs / the
 * generic route over a real socket), and the row each hands the writer is
 * captured. Every transport must store the same typed columns and the same
 * ExNorm document leaves — the record's, not the text's.
 *
 * A text line is also sent over the syslog listener's own path (the worker
 * parse + gateSyslogEntries, which every UDP/TCP/TLS frame converges on) and
 * over HTTP, and the two rows must agree.
 *
 * Plus the address grammar (one validator, net.isIP-based, for the parser
 * helper, the normalizer, the push row and the merge), HEC's envelope host as
 * emitter identity, and one level vocabulary for the agent and Fluent Bit.
 *
 * DB-free (closed-port database; tenant-rule reads fail closed to no rules).
 *
 * RED-PROOF (each verified by reintroducing the defect):
 *   · beatsReceiver / fluentbitIngest / hecFormats / otlpIngest — drop the
 *     structuredRecordFields() result from the converter → that transport's
 *     parity row goes red (port 22 from the text, no process.name).
 *   · hecFormats eventToLog — put `ev.host` back into _firstIpish → ING-06 red.
 *   · parsers/common safeIp — return `s` for any `::`-bearing hex string → ING-07 red.
 *   · logNormalizer — `str(pick(raw, I["source.ip"]))` → ING-08 red.
 *   · routes.ts generic route — drop the NDJSON line split → ING-04 red.
 *   · routes.ts normalizeAgentLogLevel / fluentbitIngest levelFrom — restore
 *     the private tables → ING-14 red.
 *
 * Usage: npx tsx tests/ingest-transport-parity.test.ts
 */
process.env.DATABASE_URL = "postgresql://gate:gate@127.0.0.1:1/ingest_parity_gate_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.FIELD_ENCRYPTION_KEY ||= "0000000000000000000000000000000000000000000000000000000000000000";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error";
process.env.INGEST_AUTH_CACHE_TTL_MS = "0";

import express from "express";
import { createHash } from "node:crypto";
import { isIP } from "node:net";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const { batchLogWriter } = await import("../server/batchLogWriter");
const { storage } = await import("../server/storage");
const { beatsDocToLog } = await import("../server/beatsReceiver");
const { fluentbitRecordsToLogs } = await import("../server/fluentbitIngest");
const hec = await import("../server/hecFormats");
const { otlpLogsToEntries } = await import("../server/otlpIngest");
const { safeIp, normalizeLevel } = await import("../server/parsers/common");
const { normalizeLog } = await import("../server/logNormalizer");
const push = await import("../server/lib/pushIngestRow");
const { parseLogLine } = await import("../server/logParsers");
const { _resetDedupForTest } = await import("../server/logGate");
const syslogWorker = (await import("../server/syslogWorker")).default;
const { gateSyslogEntries } = await import("../server/syslogServer");

// ── The writer seam: capture what each path would store ──────────────────────
const captured: any[] = [];
(batchLogWriter as any).enqueue = (e: any) => { captured.push(e); return true; };
(batchLogWriter as any).enqueueMany = (es: any[]) => { for (const e of es) captured.push(e); return { accepted: es.length, dropped: 0 }; };
const AGENT_KEY = "agent-key-parity-gate";
(storage as any).getAgentByApiKey = async (k: string) =>
  k === AGENT_KEY ? { id: "00000000-0000-4000-8000-0000000000b2", name: "parity-agent", tenantId: "parity-tenant", status: "active" } : undefined;
(storage as any).updateAgentLastSeen = async () => {};
const INGEST_TOKEN = "ingest-token-parity-gate";
(storage as any).getAgentByTokenHash = async (h: string) =>
  h === createHash("sha256").update(INGEST_TOKEN).digest("hex") ? { tenantId: "parity-tenant" } : undefined;
(storage as any).getApiKeyByHash = async () => undefined;

const app = express();
app.use(express.json({ limit: "10mb" }));
app.use(express.text({ type: ["text/plain", "application/x-ndjson", "application/nd-json", "application/ndjson"], limit: "10mb" }));
const { registerRoutes, processIngestedLogs } = await import("../server/routes");
await registerRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const base = `http://127.0.0.1:${(server.address() as any).port}`;
async function post(path: string, body: string, headers: Record<string, string>) {
  const r = await fetch(base + path, { method: "POST", headers, body });
  let j: any = null; try { j = await r.json(); } catch { /* not JSON */ }
  return { status: r.status, body: j };
}

let seq = 0;
// The text says SRC 203.0.113.9:4444 → 198.51.100.4:22; the record says otherwise.
const LINE = () => `kernel: [123.4] IN=eth0 OUT= MAC=00 SRC=203.0.113.9 DST=198.51.100.4 LEN=60 TTL=52 ID=${11000 + ++seq} DF PROTO=TCP SPT=4444 DPT=22 WINDOW=1 SYN URGP=0`;
const S = { srcIp: "10.1.1.1", srcPort: 5555, dstIp: "10.2.2.2", dstPort: 8443, proc: "structured-process", user: "structured-user", proto: "https" };

async function viaPipeline(log: any, surface: string) {
  const before = captured.length;
  await processIngestedLogs([log], "parity-tenant", `b-${surface}`, surface);
  return captured.length > before ? captured[captured.length - 1] : undefined;
}
const view = (e: any) => e && ({
  sourceIp: e.sourceIp, destinationIp: e.destinationIp, port: e.port, protocol: e.protocol, user: e.user,
  npSrc: e.normalizedPayload?.source?.ip, npSrcPort: e.normalizedPayload?.source?.port,
  npDst: e.normalizedPayload?.destination?.ip, npDstPort: e.normalizedPayload?.destination?.port,
  npProc: e.normalizedPayload?.process?.name, npUser: e.normalizedPayload?.user?.name,
});
const EXPECTED = { sourceIp: S.srcIp, destinationIp: S.dstIp, port: S.dstPort, protocol: S.proto, user: S.user,
  npSrc: S.srcIp, npSrcPort: S.srcPort, npDst: S.dstIp, npDstPort: S.dstPort, npProc: S.proc, npUser: S.user };
const same = (a: any, b: any) => JSON.stringify(a) === JSON.stringify(b);

try {
  console.log("\n── 1. ING-05: one structured event, every transport, one row ──");
  const ecs = (msgKey: string) => ({
    [msgKey]: LINE(), "@timestamp": "2025-06-15T10:00:00Z",
    source: { ip: S.srcIp, port: S.srcPort }, destination: { ip: S.dstIp, port: S.dstPort },
    process: { name: S.proc }, user: { name: S.user }, network: { protocol: S.proto },
  });
  const rows: Record<string, any> = {};
  _resetDedupForTest();
  rows.beats = view(await viaPipeline(beatsDocToLog(ecs("message"), "192.0.2.10"), "beats"));
  rows.fluentbit = view(await viaPipeline(fluentbitRecordsToLogs(JSON.stringify([ecs("log")]), "192.0.2.11")[0], "fluentbit"));
  rows.hec = view(await viaPipeline(hec.eventToLog({ event: LINE(), time: 1_750_000_000, sourcetype: "linux:iptables", fields: {
    "source.ip": S.srcIp, "source.port": S.srcPort, "destination.ip": S.dstIp, "destination.port": S.dstPort,
    "process.name": S.proc, "user.name": S.user, "network.protocol": S.proto } }, "192.0.2.12"), "splunk_hec"));
  const kv = (key: string, v: any) => ({ key, value: typeof v === "number" ? { intValue: v } : { stringValue: v } });
  rows.otlp = view(await viaPipeline({ ...otlpLogsToEntries({ resourceLogs: [{
    resource: { attributes: [kv("service.name", "parity"), kv("process.executable.name", S.proc)] },
    scopeLogs: [{ logRecords: [{ timeUnixNano: "1750000000000000000", body: { stringValue: LINE() }, attributes: [
      kv("client.address", S.srcIp), kv("client.port", S.srcPort), kv("server.address", S.dstIp), kv("server.port", S.dstPort),
      kv("network.protocol.name", S.proto), kv("user.name", S.user)] }] }] }] })[0], posterIp: "192.0.2.13" }, "otlp"));
  {
    const before = captured.length;
    const r = await post("/api/logs/ingest", JSON.stringify(ecs("message")), { authorization: `Bearer ${INGEST_TOKEN}`, "content-type": "application/json" });
    rows.generic = r.status === 200 && captured.length > before ? view(captured[captured.length - 1]) : { status: r.status };
  }
  {
    const before = captured.length;
    const r = await post("/api/logs/ingest", JSON.stringify(ecs("message")) + "\n", { authorization: `Bearer ${INGEST_TOKEN}`, "content-type": "application/x-ndjson" });
    rows.ndjson = r.status === 200 && captured.length > before ? view(captured[captured.length - 1]) : { status: r.status };
  }
  for (const [t, row] of Object.entries(rows)) {
    ok(same(row, EXPECTED), `${t}: stores the record's endpoints, ports, protocol, process and user  ${same(row, EXPECTED) ? "" : JSON.stringify(row)}`);
  }
  const distinct = new Set(Object.values(rows).map((r) => JSON.stringify(r)));
  ok(distinct.size === 1, `all ${Object.keys(rows).length} transports store the identical normalized row (${distinct.size} distinct)`);
  ok(hec.eventToLog({ event: LINE(), fields: { src_ip: "2001:db8::9" } }, "192.0.2.12")?.sourceIp === "2001:db8::9",
    "HEC reads an IPv6 event address (the IPv4-only regex refused it)");

  console.log("\n── 2. text line: syslog listener path and HTTP agree ──");
  {
    _resetDedupForTest();
    const line = `<86>Nov  2 12:00:00 host110 sshd[${++seq}]: Failed password for alice from 203.0.113.9 port 4444 ssh2`;
    const entries = syslogWorker({ lines: [line], sourceIp: "192.0.2.200" });
    const [sys] = await gateSyslogEntries(entries as any, "");
    _resetDedupForTest();
    const httpRow = await viaPipeline({ ...hec.rawLineToLog(line, {}, "192.0.2.200") }, "splunk_hec");
    const pick = (e: any) => e && ({ sourceIp: e.sourceIp, user: e.user, port: e.port, action: e.action, parser: e.rawPayload?.parserUsed });
    ok(sys && httpRow && same(pick(sys), pick(httpRow)), `syslog and HTTP store the same fields for one line  ${JSON.stringify(pick(sys))} vs ${JSON.stringify(pick(httpRow))}`);
  }

  console.log("\n── 3. ING-06: the HEC envelope host is the emitter, not the event's source ──");
  {
    _resetDedupForTest();
    const log = hec.eventToLog({ event: LINE(), host: "10.9.9.9", sourcetype: "linux:iptables" }, "192.0.2.12")!;
    const e = await viaPipeline(log, "splunk_hec");
    ok(e?.sourceIp === "203.0.113.9" && e?.normalizedPayload?.source?.ip === "203.0.113.9",
      `source is the event's own peer, not the envelope host  [${e?.sourceIp} / ${e?.normalizedPayload?.source?.ip}]`);
    ok(Array.isArray(e?.normalizedPayload?.host?.ip) && e.normalizedPayload.host.ip.includes("10.9.9.9"),
      `…and the envelope host is kept as host identity  [${JSON.stringify(e?.normalizedPayload?.host)}]`);
    const named = hec.eventToLog({ event: "x", host: "fw-edge-01" }, "192.0.2.12")!;
    ok(named.sourceIp === undefined && (named.normalizedPayload as any)?.host?.name === "fw-edge-01", "a named host is host.name");
  }

  console.log("\n── 4. ING-07: one address grammar, structured and fallback ──");
  for (const bad of ["1::2::3", "1:2:3:4:5:6:7:8::", "10.0.0.1/not-a-prefix", "10.0.0.1/33", "999.999.999.999", "::ffff:999.999.999.999", "not-an-ip", "00:11:22:33:44:55"]) {
    ok(safeIp(bad) === undefined, `safeIp refuses ${JSON.stringify(bad)} (net.isIP=${isIP(bad)})`);
  }
  ok(safeIp("::ffff:10.0.0.1") === "10.0.0.1" && safeIp("fe80::1%eth0") === "fe80::1" && safeIp("2001:db8::1") === "2001:db8::1",
    "mapped IPv4 and zone handling are deliberate and unchanged");
  ok(safeIp("10.0.0.0/24") === "10.0.0.0/24", "a well-formed CIDR is still a parser-level value");
  {
    _resetDedupForTest();
    const p = parseLogLine(JSON.stringify({ src_ip: "1::2::3", dst_ip: "10.0.0.2", message: `blocked ${++seq}` }));
    ok(p.sourceIp === undefined, `the full parser no longer extracts 1::2::3 (${p.sourceIp})`);
    // A parser value that is a prefix, not an endpoint, never becomes the endpoint column or leaf.
    const gate: any = { level: "warn", category: "network", message: "m", parsedFields: { sourceIp: "10.0.0.0/24", destinationIp: "1::2::3" },
      normalizedPayload: { source: { ip: "10.0.0.0/24" }, destination: { ip: "1::2::3" } } };
    const merged = push.receivedRowColumns({ posterIp: undefined }, gate);
    ok(merged.sourceIp === undefined && merged.destinationIp === undefined && merged.normalizedPayload.source === undefined && merged.normalizedPayload.destination === undefined,
      `the merge refuses a CIDR / malformed parser fallback in column and document  ${JSON.stringify({ s: merged.sourceIp, d: merged.destinationIp, np: merged.normalizedPayload })}`);
    const viaLine = await viaPipeline({ timestamp: new Date(), source: "json", level: "warn", category: "network",
      message: JSON.stringify({ src_ip: "1::2::3", dst_ip: "10.0.0.2", action: "blocked", message: `ransomware blocked ${++seq}` }), rawPayload: {} }, "otlp");
    ok(viaLine && viaLine.sourceIp === undefined && viaLine.normalizedPayload?.source?.ip === undefined && viaLine.destinationIp === "10.0.0.2",
      `the stored row has no malformed source in column or document  [${viaLine?.sourceIp} / ${viaLine?.normalizedPayload?.source?.ip} / ${viaLine?.destinationIp}]`);
  }

  console.log("\n── 5. ING-08: the direct push / webhook row stores no invalid address ──");
  for (const bad of ["not-an-ip", "999.999.999.999", "::ffff:999.999.999.999", "10.0.0.1/24"]) {
    const obj = { message: "security blocked", source_ip: bad, dest_ip: bad };
    const norm = normalizeLog(obj);
    const row = push.pushedLogRow(obj, norm, { now: new Date(), sourceName: "api" });
    ok(row.sourceIp === undefined && row.destinationIp === undefined && (row.normalizedPayload as any)?.source?.ip === undefined,
      `${JSON.stringify(bad)}: no typed column, no document leaf  [${row.sourceIp} / ${(row.normalizedPayload as any)?.source?.ip}]`);
    ok((row.rawPayload as any)?.source_ip === bad, "…and the record as sent is kept as evidence");
  }
  {
    const obj = { message: "ok", source_ip: "::ffff:10.0.0.9" };
    const row = push.pushedLogRow(obj, normalizeLog(obj), { now: new Date(), sourceName: "api" });
    ok(row.sourceIp === "10.0.0.9" && (row.normalizedPayload as any)?.source?.ip === "10.0.0.9", "a valid mapped address is stored canonically in both");
  }

  console.log("\n── 6. ING-14: the agent and Fluent Bit grade a level as every other path does ──");
  for (const word of ["err", "crit", "panic", "notice", "high", "low", "warning", "fatal"]) {
    const fb = fluentbitRecordsToLogs(JSON.stringify([{ log: "x", level: word }]))[0].level;
    ok(fb === normalizeLevel(word), `Fluent Bit ${word} → ${fb} (shared: ${normalizeLevel(word)})`);
  }
  {
    const words = ["err", "crit", "panic", "high"];
    const batch = words.map((w) => ({ message: `scheduled task completed run ${w}${++seq}`, category: "general", level: w, timestamp: "2025-06-15T10:00:00Z" }));
    const before = captured.length;
    const r = await post("/api/agents/logs", JSON.stringify(batch), { authorization: `Bearer ${AGENT_KEY}`, "content-type": "application/json" });
    const got = captured.slice(before);
    for (const w of words) {
      const row = got.find((e) => String(e.rawPayload?.originalMessage ?? e.message).includes(`run ${w}`));
      ok(row && row.level === normalizeLevel(w), `agent ${w} → ${row?.level} (shared: ${normalizeLevel(w)})  [${r.status}]`);
    }
  }

  console.log("\n── 7. ING-04: NDJSON — one row per line, structured fields kept, malformed lines counted ──");
  for (const ct of ["application/x-ndjson", "application/nd-json", "application/ndjson"]) {
    _resetDedupForTest();
    const a = { message: LINE(), source_ip: "10.1.1.1" }, b = { message: LINE(), source_ip: "10.1.1.2" };
    // The malformed line is security-relevant text, so the gate keeps it: what
    // is asserted is that it reaches the gate as its own record.
    const bad = `{truncated ransomware malware detected on host ${++seq} from 203.0.113.50`;
    const body = JSON.stringify(a) + "\n" + JSON.stringify(b) + "\n" + bad + "\n";
    const before = captured.length;
    const r = await post("/api/logs/ingest", body, { authorization: `Bearer ${INGEST_TOKEN}`, "content-type": ct });
    const got = captured.slice(before);
    ok(r.status === 200 && r.body?.total === 3 && r.body?.malformedLines === 1, `${ct}: 3 records, 1 counted malformed (${r.status} ${JSON.stringify(r.body)})`);
    ok(got.length === 3, `${ct}: three rows, not one (${got.length})`);
    ok(got[0]?.sourceIp === "10.1.1.1" && got[1]?.sourceIp === "10.1.1.2", `${ct}: each line keeps its structured source_ip (${got[0]?.sourceIp}, ${got[1]?.sourceIp})`);
    ok(got[0]?.rawPayload?.source_ip === "10.1.1.1" && got[0]?.rawPayload?.["0"] === undefined, `${ct}: rawPayload is the record, not character-indexed text`);
    ok(got[2]?.message === bad, `${ct}: the malformed line is retained as text, not dropped`);
  }
} finally {
  server.close();
}

console.log(`\n${failed ? "❌" : "✅"} ingest-transport-parity: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
