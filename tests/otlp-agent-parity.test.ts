/**
 * Embedded agent OTLP receiver (agent/exsiem-otlp.js) — parity + functional test.
 *
 * The agent is a standalone CommonJS artifact and cannot import the server's
 * TS/ESM OTLP code, so agent/exsiem-otlp.js carries a PORTED copy of the protobuf
 * decoder (server/otlpProtobuf.ts) and the resource→scope→record flatteners
 * (server/otlpIngest.ts). This test pins the two copies together so a change to
 * one that isn't mirrored fails CI:
 *
 *   1. PARITY — the same JSON payload flattened by the agent and by the server
 *      yields identical entries (logs, metrics, traces); the same protobuf buffer
 *      decoded by both decoders yields identical objects.
 *   2. FUNCTIONAL — the embedded HTTP receiver accepts JSON + protobuf on
 *      /v1/{logs,metrics,traces}, enqueues mapped events, answers with the OTLP
 *      Export*ServiceResponse, and rejects wrong method / media-type / path.
 *
 * Usage: npx tsx tests/otlp-agent-parity.test.ts   (no DB required)
 */
import { createRequire } from "module";
import { freePort } from "./_free-port";
import http from "http";
import {
  otlpLogsToEntries as srvLogs,
  otlpMetricsToEntries as srvMetrics,
  otlpTracesToEntries as srvTraces,
} from "../server/otlpIngest";
import { decodeOtlpLogs as srvDecodeLogs } from "../server/otlpProtobuf";
import { otlpRecordFields } from "../server/otlpIngest";
import { readRouteSource } from "./_route-source";

const requireCjs = createRequire(import.meta.url);
const agent = requireCjs("../agent/exsiem-otlp.js");

let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

// Compare two flattened-entry arrays ignoring the Date identity (compare epoch ms).
function entriesEqual(a: any[], b: any[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const x = { ...a[i], timestamp: a[i].timestamp?.getTime?.() };
    const y = { ...b[i], timestamp: b[i].timestamp?.getTime?.() };
    if (JSON.stringify(x) !== JSON.stringify(y)) return false;
  }
  return true;
}

// ── 1. JSON flatten parity: agent === server ────────────────────────────────
const logsPayload = {
  resourceLogs: [{
    resource: { attributes: [
      { key: "service.name", value: { stringValue: "checkout-api" } },
      { key: "host.name", value: { stringValue: "web-1" } },
    ] },
    scopeLogs: [{
      scope: { name: "express", version: "4.18" },
      logRecords: [
        { timeUnixNano: "1700000000000000000", severityNumber: 17, severityText: "ERROR",
          body: { stringValue: "payment gateway timeout" },
          attributes: [
            { key: "client.address", value: { stringValue: "203.0.113.7" } },
            { key: "user.name", value: { stringValue: "alice" } },
            { key: "http.status_code", value: { intValue: "504" } },
            { key: "server.port", value: { intValue: "8443" } },
            { key: "network.protocol.name", value: { stringValue: "http" } },
          ], traceId: "abc123", spanId: "def456" },
        { timeUnixNano: "1700000001000000000", severityNumber: 9, severityText: "INFO",
          body: { stringValue: "request handled" }, attributes: [] },
      ],
    }],
  }],
};
// Since audit 110 ING-05 the server's receiver also reads each record through
// the shared ExNorm normalizer (otlpRecordFields): port, protocol, action and
// the normalized document. The agent cannot run that normalizer, so its
// receiver ships the record's resource + attributes and /api/agents/logs reads
// them through the SAME otlpRecordFields. The flatten parity therefore covers
// everything but those server-derived fields — and the next checks pin that the
// agent's entry carries what the server needs to derive them identically, and
// that the agent route does derive them.
const SERVER_DERIVED = ["normalizedPayload", "port", "protocol", "action"] as const;
const withoutDerived = (es: any[]) => es.map((e) => { const c = { ...e }; for (const k of SERVER_DERIVED) delete c[k]; return c; });
const agentLogs = agent.otlpLogsToEntries(logsPayload);
const serverLogs = srvLogs(logsPayload);
check(entriesEqual(agentLogs, withoutDerived(serverLogs)), "logs JSON flatten parity");
check(!agentLogs.some((e: any) => SERVER_DERIVED.some((k) => e[k] !== undefined)),
  "the agent's flattener leaves the normalizer-derived fields to the server");
check(serverLogs[0]?.port === 8443 && serverLogs[0]?.protocol === "http" && !!serverLogs[0]?.normalizedPayload,
  "the server's receiver derives port, protocol and the document from the record (the comparison below is not vacuous)",
  JSON.stringify({ port: serverLogs[0]?.port, protocol: serverLogs[0]?.protocol, np: serverLogs[0]?.normalizedPayload }));
{
  let same = agentLogs.length === serverLogs.length;
  for (let i = 0; same && i < agentLogs.length; i++) {
    const fromAgent: any = otlpRecordFields(agentLogs[i].rawPayload.resource, agentLogs[i].rawPayload.attributes);
    for (const k of SERVER_DERIVED) if (JSON.stringify(fromAgent[k]) !== JSON.stringify((serverLogs[i] as any)[k])) same = false;
  }
  check(same, "the agent-relayed record's resource + attributes yield the server receiver's port/protocol/action/document through otlpRecordFields");
}
{
  // /api/agents/logs: an OTLP-flagged metadata goes through otlpRecordFields,
  // and its document and typed fields reach the stored row.
  const routes = readRouteSource();
  const at = routes.indexOf('app.post("/api/agents/logs"');
  const h = at >= 0 ? routes.slice(at, routes.indexOf("processIngestedLogs(gatedEntries", at)) : "";
  check(/const otlpRec = metadata\?\.otlp === true[\s\S]{0,200}otlpRecordFields\(/.test(h)
      && /\?\? otlpRec\?\.port;/.test(h) && /\?\? otlpRec\?\.protocol;/.test(h) && /\?\? otlpRec\?\.action;/.test(h) && /\?\? otlpRec\?\.destinationIp;/.test(h)
      && /\{ \.\.\.\(otlpRec\?\.normalizedPayload \?\? \{\}\) \}/.test(h) && /rawPayload, normalizedPayload, syslog/.test(h),
    "/api/agents/logs reads an agent-relayed OTLP record through otlpRecordFields into the row's typed fields and document");
}

const metricsPayload = {
  resourceMetrics: [{
    resource: { attributes: [{ key: "service.name", value: { stringValue: "auth" } }] },
    scopeMetrics: [{
      scope: { name: "runtime" },
      metrics: [
        { name: "auth.failures", unit: "1", sum: { isMonotonic: true, aggregationTemporality: 2,
          dataPoints: [{ timeUnixNano: "1700000000000000000", asInt: "42",
            attributes: [{ key: "user.name", value: { stringValue: "bob" } }] }] } },
        { name: "heap.used", unit: "By", gauge: {
          dataPoints: [{ timeUnixNano: "1700000000000000000", asDouble: 1234.5 }] } },
      ],
    }],
  }],
};
check(entriesEqual(agent.otlpMetricsToEntries(metricsPayload), srvMetrics(metricsPayload)), "metrics JSON flatten parity");
// D5 parity: a log record carrying only server.address (the destination it reached)
// has NO source address on either side — the agent once filed it as the source.
{
  const destOnly = { resourceLogs: [{ resource: { attributes: [{ key: "service.name", value: { stringValue: "web" } }] },
    scopeLogs: [{ logRecords: [{ timeUnixNano: "1700000000000000000", body: { stringValue: "GET /" },
      attributes: [{ key: "server.address", value: { stringValue: "203.0.113.9" } }] }] }] }] };
  const [e] = agent.otlpLogsToEntries(destOnly);
  check(!!e && e.sourceIp === undefined, "agent: server.address alone is not the source address", `got ${e?.sourceIp}`);
}

const tracesPayload = {
  resourceSpans: [{
    resource: { attributes: [{ key: "service.name", value: { stringValue: "gateway" } }] },
    scopeSpans: [{
      scope: { name: "http" },
      spans: [
        { traceId: "aa", spanId: "bb", parentSpanId: "cc", name: "GET /pay", kind: 2,
          startTimeUnixNano: "1700000000000000000", endTimeUnixNano: "1700000000250000000",
          status: { code: 2, message: "upstream 504" },
          attributes: [{ key: "client.address", value: { stringValue: "203.0.113.9" } }] },
      ],
    }],
  }],
};
const aT = agent.otlpTracesToEntries(tracesPayload);
const sT = srvTraces(tracesPayload);
check(entriesEqual(aT, sT), "traces JSON flatten parity");
// BigInt-duration correctness survived the port (250 ms span must not read as 249).
check(aT[0]?.rawPayload?.durationMs === 250, "span durationMs = 250 (BigInt subtraction)", String(aT[0]?.rawPayload?.durationMs));

// ── 2. protobuf decode parity: agent decoder === server decoder ─────────────
// Minimal inline OTLP-logs protobuf encoder (only the fields the flatteners read).
const vint = (n: number): Buffer => {
  const out: number[] = [];
  let v = n >>> 0;
  while (v > 0x7f) { out.push((v & 0x7f) | 0x80); v >>>= 7; }
  out.push(v);
  return Buffer.from(out);
};
const tag = (field: number, wire: number) => vint((field << 3) | wire);
const ld = (field: number, body: Buffer) => Buffer.concat([tag(field, 2), vint(body.length), body]); // length-delimited
const str = (field: number, s: string) => ld(field, Buffer.from(s, "utf8"));
const fixed64 = (field: number, big: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(big); return Buffer.concat([tag(field, 1), b]); };
const varintField = (field: number, n: number) => Buffer.concat([tag(field, 0), vint(n)]);

// AnyValue { string_value = 1 }
const anyStr = (s: string) => str(1, s);
// KeyValue body { key=1, value=2:AnyValue } — caller wraps with its own field number.
const keyValue = (k: string, valInner: Buffer) => Buffer.concat([str(1, k), ld(2, valInner)]);
// LogRecord: time(1) fixed64, severity_number(2) varint, severity_text(3) str,
//            body(5) AnyValue, attributes(6) KeyValue
const logRecordBody = Buffer.concat([
  fixed64(1, 1700000000000000000n),
  varintField(2, 17),
  str(3, "ERROR"),
  ld(5, anyStr("payment gateway timeout")),
  ld(6, keyValue("client.address", anyStr("203.0.113.7"))),
  ld(6, keyValue("user.name", anyStr("alice"))),
]);
// ScopeLogs: scope(1){name(1)}, logRecords(2)
const scopeBody = str(1, "express");
const scopeLogsBody = Buffer.concat([ld(1, scopeBody), ld(2, logRecordBody)]);
// ResourceLogs: resource(1){attributes(1)}, scopeLogs(2)
const resourceBody = ld(1, keyValue("service.name", anyStr("checkout-api")));
const resourceLogsBody = Buffer.concat([ld(1, resourceBody), ld(2, scopeLogsBody)]);
// ExportLogsServiceRequest: resourceLogs(1)
const protoBuf = ld(1, resourceLogsBody);

const agentDecoded = agent.decodeOtlpLogs(protoBuf);
const srvDecoded = srvDecodeLogs(protoBuf);
check(JSON.stringify(agentDecoded) === JSON.stringify(srvDecoded), "protobuf decode parity (agent === server)",
  JSON.stringify(agentDecoded));
// And the decoded object flattens to the right entry through the agent path.
const decEntries = agent.otlpLogsToEntries(agentDecoded);
check(decEntries.length === 1 && decEntries[0].message === "payment gateway timeout"
  && decEntries[0].level === "error" && decEntries[0].source === "checkout-api"
  && decEntries[0].sourceIp === "203.0.113.7" && decEntries[0].user === "alice",
  "protobuf → flatten end-to-end", JSON.stringify(decEntries[0]));

// ── 3. functional HTTP receiver ─────────────────────────────────────────────
type Enq = { message: string; source: string; level: string; category: string; metadata: any };

function httpReq(port: number, method: string, path: string, ctype: string | null, body: Buffer | string):
  Promise<{ status: number; body: string; ctype: string }> {
  return new Promise((resolve, reject) => {
    const headers: any = {};
    if (ctype) headers["content-type"] = ctype;
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({
        status: res.statusCode || 0,
        body: Buffer.concat(chunks).toString("utf8"),
        ctype: String(res.headers["content-type"] || ""),
      }));
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

async function functional() {
  const enqueued: Enq[] = [];
  const fed: string[] = [];
  const port = await freePort(); // never hard-coded: two copies of the suite must not collide
  const recv = agent.createOtlpReceiver({
    enqueue: (e: Enq) => enqueued.push(e),
    feedDetectionLog: (line: string) => fed.push(line),
    log: () => {},
    port,
    bind: "127.0.0.1",
  });
  recv.start();
  await new Promise((r) => setTimeout(r, 150)); // let listen() settle

  try {
    // JSON logs → 200 {partialSuccess:{}}, one enqueued event, one detection feed.
    const r1 = await httpReq(port, "POST", "/v1/logs", "application/json", JSON.stringify(logsPayload));
    check(r1.status === 200 && r1.body.includes("partialSuccess"), "POST /v1/logs JSON → 200 partialSuccess", `${r1.status} ${r1.body}`);
    check(enqueued.length === 2, "logs enqueued 2 events", String(enqueued.length));
    check(enqueued[0]?.source === "otlp:checkout-api" && enqueued[0]?.level === "error", "event source/level mapped", JSON.stringify(enqueued[0]));
    check(enqueued[0]?.metadata?.otlpTimestamp === "2023-11-14T22:13:20.000Z", "otlp event-time preserved in metadata", enqueued[0]?.metadata?.otlpTimestamp);
    check(enqueued[0]?.metadata?.sourceIp === "203.0.113.7", "sourceIp in metadata", JSON.stringify(enqueued[0]?.metadata));
    check(fed.length === 2, "log messages fed to local detection", String(fed.length));

    // protobuf logs → 200 empty body, content-type protobuf.
    enqueued.length = 0;
    const r2 = await httpReq(port, "POST", "/v1/logs", "application/x-protobuf", protoBuf);
    check(r2.status === 200 && r2.body === "" && r2.ctype.includes("protobuf"), "POST /v1/logs protobuf → 200 empty protobuf", `${r2.status} ct=${r2.ctype} len=${r2.body.length}`);
    check(enqueued.length === 1 && enqueued[0].message === "payment gateway timeout", "protobuf enqueued the record", JSON.stringify(enqueued[0]));

    // metrics + traces endpoints work through the same server.
    enqueued.length = 0;
    const r3 = await httpReq(port, "POST", "/v1/metrics", "application/json", JSON.stringify(metricsPayload));
    check(r3.status === 200 && enqueued.length === 2, "POST /v1/metrics → 2 events", `${r3.status} ${enqueued.length}`);
    enqueued.length = 0;
    const r4 = await httpReq(port, "POST", "/v1/traces", "application/json", JSON.stringify(tracesPayload));
    check(r4.status === 200 && enqueued.length === 1, "POST /v1/traces → 1 event", `${r4.status} ${enqueued.length}`);

    // rejections: GET → 405, bad content-type → 415, unknown path → 404, malformed JSON → 400.
    const r5 = await httpReq(port, "GET", "/v1/logs", null, "");
    check(r5.status === 405, "GET → 405", String(r5.status));
    const r6 = await httpReq(port, "POST", "/v1/logs", "text/csv", "a,b");
    check(r6.status === 415, "text/csv → 415", String(r6.status));
    const r7 = await httpReq(port, "POST", "/v1/nope", "application/json", "{}");
    check(r7.status === 404, "unknown path → 404", String(r7.status));
    const r8 = await httpReq(port, "POST", "/v1/logs", "application/json", "{not json");
    check(r8.status === 400, "malformed JSON → 400", String(r8.status));

    // /api/otlp/v1/logs prefix parity with the server route.
    enqueued.length = 0;
    const r9 = await httpReq(port, "POST", "/api/otlp/v1/logs", "application/json", JSON.stringify(logsPayload));
    check(r9.status === 200 && enqueued.length === 2, "/api/otlp/v1/logs prefix accepted", `${r9.status} ${enqueued.length}`);
  } finally {
    recv.stop();
  }
}

functional().then(() => {
  console.log(`\notlp-agent-parity: ${pass} passed, ${fail} failed`);
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
}).catch((e) => { console.error(e); process.exit(1); });
