/**
 * An OTLP exporter is never told "success" for telemetry that was not retained.
 *
 * Audit 2.1339.0 M-03, on both OTLP surfaces:
 *
 *   server  `/v1/logs` (and its metrics/traces siblings) built `partialSuccess`
 *           from the AGGREGATE `result.dropped`, labelled all of it "records
 *           dropped by ExSIEM noise filter", ignored `backpressureDropped`, and
 *           answered HTTP 200. In OTLP, `partialSuccess.rejectedLogRecords`
 *           means "the receiver rejected these on purpose and a retry will not
 *           help" — the exporter records the loss and advances. Reporting a
 *           writer-saturation drop that way tells the exporter to throw away
 *           data ExSIEM needs re-sent, and tells the operator a filter did it.
 *   gRPC    `server/otlpGrpc.ts` hard-coded the SAME "noise filter" string for
 *           every drop and fed it the aggregate count at grpc-status OK. The
 *           HTTP halves of M-03 were fixed without it, so an exporter speaking
 *           OTLP/gRPC — the default transport of the OpenTelemetry Collector —
 *           kept being told its lost telemetry was discarded on purpose.
 *   agent   `agent/exsiem-otlp.js` caught a failing `enqueue`, incremented an
 *           internal `stats.rejected` that only ever reached the agent's own
 *           stdout, and then answered the OTLP FULL-SUCCESS message — empty
 *           `{partialSuccess:{}}` JSON or a zero-byte protobuf body.
 *
 * The protocol's retryable answer is a non-2xx status (exporters retry 503/429
 * and honour Retry-After), not a 200 partialSuccess. So:
 *
 *   backpressure / enqueue loss → 503 + Retry-After, with the real count and a
 *                                 reason that does NOT blame a filter.
 *   noise-filter loss           → 200 `partialSuccess.rejected<X>` — which is
 *                                 exactly what partialSuccess is for.
 *   no loss                     → 200 with an empty partialSuccess.
 *
 * This is the forced enqueue/forward-failure test the audit asked for, driven
 * through the REAL routes and the REAL agent receiver over real sockets, not
 * through source text.
 *
 * DB-free: `registerRoutes` is driven against an unreachable placeholder
 * database (every tenant-rule read fails closed to "no rules"), and the writer
 * is the only thing that decides whether a record is held.
 *
 * RED-PROOF: in server/routes.ts restore
 *   `const partialSuccess = result.dropped > 0 ? { rejectedLogRecords: String(result.dropped), … } : {};
 *    return res.status(200).json({ partialSuccess });`
 * and the server saturation cases go red; in agent/exsiem-otlp.js delete the
 * `if (notHeld > 0)` block and the agent cases go red.
 *
 * Usage: npx tsx tests/otlp-ack-honesty.test.ts
 */
process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/otlp_ack_gate_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.FIELD_ENCRYPTION_KEY ||= "0000000000000000000000000000000000000000000000000000000000000000";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error";

import express from "express";
import http from "node:http";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { freePort } from "./_free-port";

// This file pins what the gate does when volume reduction is switched ON
// (LOG_GATE_REDUCTION=on). Off — the default — the gate's own heuristics drop
// nothing; tests/the-gate-keeps-every-accepted-log.test.ts pins that.
process.env.LOG_GATE_REDUCTION = "on";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require_ = createRequire(import.meta.url);

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const { otlpAckOutcome } = await import("../server/lib/ingestAckContract");

console.log("\n=== the pure contract (every cell of the table, all three signals) ===");
{
  for (const signal of ["logs", "metrics", "traces"] as const) {
    const clean = otlpAckOutcome({ accepted: 3, dropped: 0, policyDropped: 0, backpressureDropped: 0, total: 3 }, signal);
    ok(clean.status === 200 && Object.keys(clean.body.partialSuccess).length === 0,
      `${signal}: everything held → 200 with an EMPTY partialSuccess (full success)`);

    const policy = otlpAckOutcome({ accepted: 1, dropped: 2, policyDropped: 2, backpressureDropped: 0, total: 3 }, signal);
    const field = signal === "logs" ? "rejectedLogRecords" : signal === "metrics" ? "rejectedDataPoints" : "rejectedSpans";
    ok(policy.status === 200 && policy.body.partialSuccess[field] === "2",
      `${signal}: noise-filter loss → 200 partialSuccess.${field}="2" (deliberate rejection, which is what partialSuccess means)`);
    ok(/do not re-send/i.test(policy.body.partialSuccess.errorMessage),
      `${signal}: …and the message tells the exporter not to re-send it`);

    const shed = otlpAckOutcome({ accepted: 1, dropped: 2, policyDropped: 0, backpressureDropped: 2, total: 3 }, signal);
    ok(shed.status === 503, `${signal}: backpressure loss → 503, NOT a 200 partialSuccess — got ${shed.status}`);
    ok(shed.retryAfterSeconds! > 0 && shed.body.retryable === true && shed.body.rejected === 2,
      `${signal}: …with Retry-After, retryable:true and the real rejected count (${shed.body.rejected})`);
    ok(!/noise filter/i.test(shed.body.message) && /not retain/i.test(shed.body.message),
      `${signal}: …and a reason that says "not retained", never "noise filter"`);
    ok(shed.body.code === 14, `${signal}: …carrying gRPC UNAVAILABLE (14), the status OTLP maps a retryable refusal to`);

    const mixed = otlpAckOutcome({ accepted: 1, dropped: 3, policyDropped: 2, backpressureDropped: 1, total: 4 }, signal);
    ok(mixed.status === 503 && mixed.body.rejected === 1 && mixed.body.policyDropped === 2,
      `${signal}: both classes present → retryable, and the counts stay separate (${mixed.body.rejected} unheld, ${mixed.body.policyDropped} filtered)`);
  }
}

// ── The real server routes, with the writer forced to refuse ────────────────
const { batchLogWriter } = await import("../server/batchLogWriter");
const realEnqueue = (batchLogWriter as any).enqueue.bind(batchLogWriter);
let enqueueVerdict = true;
let enqueueCalls = 0;
(batchLogWriter as any).enqueue = () => { enqueueCalls++; return enqueueVerdict; };

const app = express();
// What index.ts's pre-body OTLP auth gate sets. Supplying it here keeps the
// credential lookup (a database read) out of a database-free gate.
app.use((req: any, _res, next) => { req.__otlpAuth = { tenantId: "otlp-ack-gate" }; next(); });
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const serverPort = (server.address() as any).port;

let n = 0;
// Parses and scores well clear of the gate's MIN_SCORE, so the writer is the
// only thing that can reject it. Distinct per call so the dedup LRU never turns
// a later case into a policy drop.
const storeLine = () => `Failed password for invalid user otlpgate${++n} from 203.0.113.${(n % 250) + 1} port 22 ssh2`;
// The gate's health-check noise pattern — a deliberate POLICY drop.
const NOISE_LINE = 'GET /healthz HTTP/1.1" 200 -';

const logsBody = (msg: string) => JSON.stringify({
  resourceLogs: [{
    resource: { attributes: [{ key: "service.name", value: { stringValue: "otlp-ack-gate" } }] },
    scopeLogs: [{ scope: { name: "gate" }, logRecords: [{ timeUnixNano: "1700000000000000000", severityNumber: 17, severityText: "ERROR", body: { stringValue: msg } }] }],
  }],
});
// The metric NAME becomes the flattened message, and the gate scores that text:
// a `gate.counter.1 = 7` scores 0 and is a POLICY drop before the writer is ever
// reached, which would prove nothing about saturation. A security-relevant name
// (unique per call, so the gate's dedup LRU cannot turn a later one into a
// duplicate drop) reaches the writer, which is what this case is about.
const metricsBody = () => JSON.stringify({
  resourceMetrics: [{
    resource: { attributes: [{ key: "service.name", value: { stringValue: "otlp-ack-gate" } }] },
    scopeMetrics: [{ metrics: [{ name: `security.auth.failed_password_invalid_user_from_203.0.113.${(++n % 250) + 1}`, sum: { dataPoints: [{ timeUnixNano: "1700000000000000000", asInt: String(n) }] } }] }],
  }],
});
const tracesBody = () => JSON.stringify({
  resourceSpans: [{
    resource: { attributes: [{ key: "service.name", value: { stringValue: "otlp-ack-gate" } }] },
    scopeSpans: [{ spans: [{ traceId: "abc", spanId: `s${++n}`, name: `gate-span-${n}`, startTimeUnixNano: "1700000000000000000", endTimeUnixNano: "1700000001000000000", status: { code: 2 } }] }],
  }],
});

async function postOtlp(path: string, body: string) {
  const r = await fetch(`http://127.0.0.1:${serverPort}${path}`, {
    method: "POST", headers: { "content-type": "application/json" }, body,
  });
  let j: any = null; try { j = await r.json(); } catch { /* not JSON */ }
  return { status: r.status, retryAfter: r.headers.get("retry-after"), body: j };
}

try {
  console.log("\n=== server: forced saturation on all three OTLP signals ===");
  {
    const cases: Array<[string, string, () => string, string]> = [
      ["/v1/logs", "logs", () => logsBody(storeLine()), "record"],
      ["/v1/metrics", "metrics", metricsBody, "data point"],
      ["/v1/traces", "traces", tracesBody, "span"],
    ];
    for (const [path, signal, mk, unit] of cases) {
      enqueueVerdict = false; enqueueCalls = 0;
      const r = await postOtlp(path, mk());
      ok(enqueueCalls >= 1, `${path}: the writer was actually reached and refused (${enqueueCalls} enqueue call(s))`);
      ok(r.status === 503, `${path}: the exporter receives HTTP 503, not 200 — got ${r.status}`);
      ok(r.retryAfter !== null, `${path}: …with a Retry-After header — got ${r.retryAfter ?? "none"}`);
      ok(r.body?.retryable === true && r.body?.rejected >= 1,
        `${path}: …a retryable body naming ${r.body?.rejected} unheld ${unit}(s)`);
      ok(r.body?.partialSuccess === undefined,
        `${path}: …and NO partialSuccess, which would have told the exporter the loss was deliberate`);
      ok(typeof r.body?.message === "string" && !/noise filter/i.test(r.body.message),
        `${path}: …and the ${signal} reason does not blame a noise filter — "${String(r.body?.message).slice(0, 70)}…"`);
    }
  }

  console.log("\n=== server: a held export is still a full success ===");
  {
    enqueueVerdict = true;
    const r = await postOtlp("/v1/logs", logsBody(storeLine()));
    ok(r.status === 200 && r.body?.partialSuccess && Object.keys(r.body.partialSuccess).length === 0,
      `a held export is 200 with an empty partialSuccess — got ${r.status} ${JSON.stringify(r.body)}`);
    ok(r.retryAfter === null, "…and no Retry-After on a success");
    const empty = await postOtlp("/v1/logs", JSON.stringify({ resourceLogs: [] }));
    ok(empty.status === 200, `an empty export is still 200 — got ${empty.status}`);
  }

  console.log("\n=== server: noise-filter loss stays a 200 partialSuccess ===");
  {
    enqueueVerdict = true; enqueueCalls = 0;
    const r = await postOtlp("/v1/logs", logsBody(NOISE_LINE));
    ok(enqueueCalls === 0, "a policy-dropped record never reaches the writer");
    ok(r.status === 200, `the gate judging a record is not a retryable refusal — got ${r.status}`);
    ok(r.body?.partialSuccess?.rejectedLogRecords === "1",
      `…it is a deliberate partialSuccess — got ${JSON.stringify(r.body?.partialSuccess)}`);
    ok(/noise filter/i.test(r.body?.partialSuccess?.errorMessage ?? ""),
      "…and THIS is where naming the noise filter is accurate");
  }
} finally {
  (batchLogWriter as any).enqueue = realEnqueue;
  server.close();
}

// ── The real agent receiver, with enqueue forced to fail ────────────────────
function agentPost(port: number, path: string, ctype: string, body: string | Buffer):
  Promise<{ status: number; retryAfter: string | undefined; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method: "POST", path, headers: { "Content-Type": ctype, "Content-Length": Buffer.byteLength(body as any) } },
      (res) => {
        let b = ""; res.on("data", (c) => (b += c));
        res.on("end", () => resolve({ status: res.statusCode || 0, retryAfter: res.headers["retry-after"] as any, body: b }));
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

console.log("\n=== agent receiver: forced enqueue failure ===");
{
  const agent: any = require_(join(ROOT, "agent", "exsiem-otlp.js"));
  let enqueueOk = false;
  const enqueued: any[] = [];
  const port = await freePort();
  const recv = agent.createOtlpReceiver({
    enqueue: (e: any) => {
      if (!enqueueOk) throw new Error("agent queue is full and the disk spool is unwritable");
      enqueued.push(e);
    },
    feedDetectionLog: () => {},
    log: () => {},
    port,
    bind: "127.0.0.1",
  });
  recv.start();
  await new Promise((r) => setTimeout(r, 150));
  try {
    const body = JSON.stringify({
      resourceLogs: [{ resource: { attributes: [] }, scopeLogs: [{ logRecords: [{ body: { stringValue: "a" } }, { body: { stringValue: "b" } }] }] }],
    });

    enqueueOk = false;
    const refused = await agentPost(port, "/v1/logs", "application/json", body);
    ok(refused.status === 503, `an enqueue that throws → 503, not a full-success 200 — got ${refused.status}`);
    ok(refused.retryAfter !== undefined, `…with a Retry-After header — got ${refused.retryAfter ?? "none"}`);
    const j = JSON.parse(refused.body || "{}");
    ok(j.rejected === 2 && j.accepted === 0, `…and the real counts (rejected ${j.rejected}, accepted ${j.accepted})`);
    ok(j.retryable === true && /re-send/i.test(j.message), `…and an explicit "re-send this export" — "${String(j.message).slice(0, 80)}…"`);
    ok(!/noise filter/i.test(j.message) && /not a filtering decision/i.test(j.message),
      "…and says in as many words that this was not a filtering decision");
    ok(recv.stats().rejected === 2, `the internal counter still records it (${recv.stats().rejected}) — but it is no longer the ONLY place it is said`);

    // The protobuf lane must answer the same way: a zero-byte 200 body is the
    // protobuf full-success message, so it cannot be used for a refusal.
    const protoRefused = await agentPost(port, "/v1/logs", "application/x-protobuf", Buffer.alloc(0));
    ok(protoRefused.status === 200, "an EMPTY protobuf body is still a valid no-op export (200) — nothing was lost");
    ok(enqueued.length === 0, "…and nothing was enqueued for it");

    enqueueOk = true;
    const held = await agentPost(port, "/v1/logs", "application/json", body);
    ok(held.status === 200 && JSON.parse(held.body || "{}").partialSuccess !== undefined,
      `a queued export is still the OTLP full-success message — got ${held.status} ${held.body}`);
    ok(enqueued.length === 2, `…and both records really were queued (${enqueued.length})`);
    ok(held.retryAfter === undefined, "…with no Retry-After on a success");
  } finally {
    try { recv.stop(); } catch { /* ignore */ }
  }
}

console.log("\n=== agent receiver: a PARTIAL enqueue failure refuses the whole export ===");
{
  const agent: any = require_(join(ROOT, "agent", "exsiem-otlp.js"));
  let seen = 0;
  const port = await freePort();
  const recv = agent.createOtlpReceiver({
    enqueue: () => { if (++seen > 1) throw new Error("agent queue is full"); },
    feedDetectionLog: () => {}, log: () => {},
    port, bind: "127.0.0.1",
  });
  recv.start();
  await new Promise((r) => setTimeout(r, 150));
  try {
    const body = JSON.stringify({
      resourceLogs: [{ resource: { attributes: [] }, scopeLogs: [{ logRecords: [{ body: { stringValue: "a" } }, { body: { stringValue: "b" } }] }] }],
    });
    const r = await agentPost(port, "/v1/logs", "application/json", body);
    ok(r.status === 503, `one of two records unheld → the export is refused (503) — got ${r.status}`);
    const j = JSON.parse(r.body || "{}");
    ok(j.rejected === 1 && j.accepted === 1,
      `…naming exactly what was and was not held (accepted ${j.accepted}, rejected ${j.rejected}); the re-send is safe because the server write path is idempotent by event id`);
  } finally {
    try { recv.stop(); } catch { /* ignore */ }
  }
}

// ── The real gRPC receiver, with the writer forced to refuse ────────────────
// OTLP/gRPC is the Collector's DEFAULT exporter transport, so this is the lane
// most real deployments use. It carries no HTTP status of its own — every gRPC
// reply is HTTP 200 and the verdict rides in the `grpc-status` trailer — so the
// retryable refusal here is UNAVAILABLE (14), which is what an OTLP exporter
// retries, and the deliberate one stays OK (0) with a partial_success body.
console.log("\n=== gRPC receiver: forced backpressure, then forced policy loss ===");
{
  process.env.ENABLE_OTLP_GRPC = "true";
  process.env.OTLP_GRPC_BIND = "127.0.0.1";
  const { startOtlpGrpcServer, stopOtlpGrpcServer } = await import("../server/otlpGrpc");
  const http2 = await import("node:http2");
  const { freePort } = await import("./_free-port");

  const vint = (n: number): Buffer => {
    const out: number[] = []; let v = n >>> 0;
    while (v > 0x7f) { out.push((v & 0x7f) | 0x80); v >>>= 7; } out.push(v);
    return Buffer.from(out);
  };
  const gtag = (f: number, w: number) => vint((f << 3) | w);
  const ld = (f: number, b: Buffer) => Buffer.concat([gtag(f, 2), vint(b.length), b]);
  const gstr = (f: number, v: string) => ld(f, Buffer.from(v, "utf8"));
  const f64 = (f: number, big: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(big); return Buffer.concat([gtag(f, 1), b]); };
  const vfield = (f: number, n: number) => Buffer.concat([gtag(f, 0), vint(n)]);
  const kv = (k: string, v: string) => Buffer.concat([gstr(1, k), ld(2, gstr(1, v))]);
  const rec = Buffer.concat([f64(1, 1700000000000000000n), vfield(2, 17), gstr(3, "ERROR"), ld(5, gstr(1, "gw timeout"))]);
  const LOGS_REQ = ld(1, Buffer.concat([ld(1, ld(1, kv("service.name", "checkout"))), ld(2, Buffer.concat([ld(1, gstr(1, "x")), ld(2, rec)]))]));
  const frame = (m: Buffer) => { const h = Buffer.alloc(5); h[0] = 0; h.writeUInt32BE(m.length, 1); return Buffer.concat([h, m]); };

  // What the writer did with the batch, set per case.
  let verdict: any = { dropped: 0, accepted: 1, policyDropped: 0, backpressureDropped: 0, total: 1 };
  const port = await freePort();
  process.env.OTLP_GRPC_PORT = String(port);
  startOtlpGrpcServer({
    resolveTenant: async () => "tenant-1",
    ingest: async () => verdict,
  } as any);
  await new Promise((r) => setTimeout(r, 250));

  const call = (): Promise<{ status: string; message: string; body: Buffer }> => new Promise((resolve, reject) => {
    const c = http2.default.connect(`http://127.0.0.1:${port}`);
    c.on("error", reject);
    const req = c.request({
      ":method": "POST", ":path": "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
      "content-type": "application/grpc+proto", te: "trailers", "x-api-key": "k",
    });
    let tr: any = {}; const chunks: Buffer[] = [];
    req.on("trailers", (t) => { tr = t; });
    req.on("data", (d) => chunks.push(d as Buffer));
    req.on("end", () => { c.close(); resolve({ status: String(tr["grpc-status"]), message: decodeURIComponent(String(tr["grpc-message"] ?? "")), body: Buffer.concat(chunks) }); });
    req.on("error", reject);
    req.end(frame(LOGS_REQ));
  });

  try {
    // 1. Backpressure: the writer shed it. Retryable, and it must not be a body
    //    that tells the exporter the loss was intentional.
    verdict = { dropped: 1, accepted: 0, policyDropped: 0, backpressureDropped: 1, total: 1 };
    const b = await call();
    ok(b.status === "14", `an unheld record answers grpc-status 14 UNAVAILABLE, which an OTLP exporter retries — got ${b.status}`);
    ok(/did not retain/i.test(b.message), `…and the grpc-message says it was not retained ("${b.message.slice(0, 80)}")`);
    ok(!/noise filter/i.test(b.message), "…and does NOT blame the noise filter, which never ran");
    ok(/re-send/i.test(b.message), "…and tells the exporter to re-send, which is the whole point of a retryable code");
    ok(b.body.length === 0, `…with no partial_success body, which would have said the loss was deliberate (${b.body.length} bytes)`);

    // 2. Policy: the noise filter really did discard it. Deliberate, so OK with
    //    partial_success — the exporter should NOT re-send this one.
    verdict = { dropped: 1, accepted: 0, policyDropped: 1, backpressureDropped: 0, total: 1 };
    const p = await call();
    ok(p.status === "0", `a noise-filter drop stays grpc-status 0 (OK) — got ${p.status}`);
    ok(p.body.length > 5, `…and carries a partial_success body (${p.body.length} bytes)`);
    ok(/do not re-send|deliberate/i.test(p.body.toString("utf8")), "…whose reason says the drop was deliberate");

    // 3. No loss at all is still a plain empty full-success.
    verdict = { dropped: 0, accepted: 1, policyDropped: 0, backpressureDropped: 0, total: 1 };
    const okr = await call();
    ok(okr.status === "0" && okr.body.length === 5 && okr.body.readUInt32BE(1) === 0,
      `a fully retained export is an empty full-success message (status ${okr.status}, ${okr.body.length} bytes)`);
  } finally {
    try { stopOtlpGrpcServer(); } catch { /* ignore */ }
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) console.log("Failures:\n  - " + fails.join("\n  - "));
process.exit(failed ? 1 : 0);
