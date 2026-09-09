/**
 * OTLP/gRPC receiver (server/otlpGrpc.ts) — functional test over a real HTTP/2
 * client. Proves the license-clean, dependency-free gRPC server (no @grpc/grpc-js)
 * speaks the gRPC wire contract and reuses the shared OTLP decode/flatten/ingest
 * path: unary Export on the three signal methods, gRPC framing + trailers, the
 * Export*ServiceResponse body (empty = OK, partial_success on drops), auth via
 * gRPC metadata, and the error-status mapping (UNAUTHENTICATED / INVALID_ARGUMENT
 * / UNIMPLEMENTED).
 *
 * Usage: npx tsx tests/otlp-grpc.test.ts   (no DB required)
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";
// Enable the listener + pin a test port BEFORE importing the module (start() reads env).
process.env.ENABLE_OTLP_GRPC = "true";
process.env.OTLP_GRPC_BIND = "127.0.0.1";

import http2 from "http2";
import { startOtlpGrpcServer, stopOtlpGrpcServer } from "../server/otlpGrpc";
import { freePort } from "./_free-port";

let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

// ── inline OTLP-logs protobuf encoder (only the fields the flattener reads) ──
const vint = (n: number): Buffer => {
  const out: number[] = []; let v = n >>> 0;
  while (v > 0x7f) { out.push((v & 0x7f) | 0x80); v >>>= 7; } out.push(v);
  return Buffer.from(out);
};
const tag = (f: number, w: number) => vint((f << 3) | w);
const ld = (f: number, b: Buffer) => Buffer.concat([tag(f, 2), vint(b.length), b]);
const str = (f: number, s: string) => ld(f, Buffer.from(s, "utf8"));
const fixed64 = (f: number, big: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(big); return Buffer.concat([tag(f, 1), b]); };
const vfield = (f: number, n: number) => Buffer.concat([tag(f, 0), vint(n)]);
const anyStr = (s: string) => str(1, s);
const keyValue = (k: string, v: Buffer) => Buffer.concat([str(1, k), ld(2, v)]);

// ExportLogsServiceRequest with one ERROR LogRecord.
const logRecord = Buffer.concat([
  fixed64(1, 1700000000000000000n), vfield(2, 17), str(3, "ERROR"),
  ld(5, anyStr("payment gateway timeout")),
  ld(6, keyValue("client.address", anyStr("203.0.113.7"))),
]);
const scopeLogs = Buffer.concat([ld(1, str(1, "express")), ld(2, logRecord)]);
const resourceLogs = Buffer.concat([ld(1, ld(1, keyValue("service.name", anyStr("checkout-api")))), ld(2, scopeLogs)]);
const LOGS_REQ = ld(1, resourceLogs);

// gRPC length-prefixed frame: [flag=0][uint32 BE len][message].
function grpcFrame(msg: Buffer): Buffer {
  const h = Buffer.alloc(5); h[0] = 0; h.writeUInt32BE(msg.length, 1);
  return Buffer.concat([h, msg]);
}

// ── injected deps: record ingest calls; auth only on the right key ──
const ingested: Array<{ entries: any[]; source: string }> = [];
let dropNext = 0;
const deps = {
  resolveTenant: async (req: any) => {
    if (req.headers?.["x-api-key"] === "goodkey") return "tenant-1";
    if (String(req.headers?.authorization || "").startsWith("Bearer good")) return "tenant-1";
    return null;
  },
  ingest: async (entries: any[], _t: string, _b: string, source: string) => {
    ingested.push({ entries, source });
    const dropped = dropNext; dropNext = 0;
    return { dropped, accepted: entries.length - dropped };
  },
};

// The kernel picks the port; start() reads OTLP_GRPC_PORT when it is called,
// so this is set before that call rather than at import time. A hard-coded
// number cannot run beside another copy of this test.
const PORT = await freePort();
process.env.OTLP_GRPC_PORT = String(PORT);
const METHOD = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";

// Fire one unary gRPC call, resolve with { status, message, body, headers }.
function grpcCall(path: string, msgFrame: Buffer | null, meta: Record<string, string>, contentType = "application/grpc+proto"):
  Promise<{ status: string; message?: string; body: Buffer; httpStatus: number }> {
  return new Promise((resolve, reject) => {
    const client = http2.connect(`http://127.0.0.1:${PORT}`);
    client.on("error", reject);
    const req = client.request({ ":method": "POST", ":path": path, "content-type": contentType, "te": "trailers", ...meta });
    let httpStatus = 0; let trailers: any = {};
    const chunks: Buffer[] = [];
    req.on("response", (h) => { httpStatus = Number(h[":status"]); });
    req.on("trailers", (t) => { trailers = t; });
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      client.close();
      resolve({ status: String(trailers["grpc-status"]), message: trailers["grpc-message"], body: Buffer.concat(chunks), httpStatus });
    });
    req.on("error", reject);
    if (msgFrame) req.end(msgFrame); else req.end();
  });
}

async function run() {
  startOtlpGrpcServer(deps);
  await new Promise((r) => setTimeout(r, 200)); // let listen() settle

  try {
    // 1. Happy path: logs Export with x-api-key → OK, ingest called, empty body.
    const r1 = await grpcCall(METHOD, grpcFrame(LOGS_REQ), { "x-api-key": "goodkey" });
    check(r1.httpStatus === 200, "gRPC HTTP status is always 200", String(r1.httpStatus));
    check(r1.status === "0", "logs Export → grpc-status 0 (OK)", `${r1.status} ${r1.message ?? ""}`);
    check(r1.body.length === 5 && r1.body[0] === 0 && r1.body.readUInt32BE(1) === 0, "full-success body = empty framed message", r1.body.toString("hex"));
    check(ingested.length === 1 && ingested[0].source === "otlp", "ingest invoked with source=otlp", String(ingested.length));
    const e0 = ingested[0]?.entries?.[0];
    check(e0?.message === "payment gateway timeout" && e0?.level === "error" && e0?.source === "checkout-api" && e0?.sourceIp === "203.0.113.7",
      "flattened entry is correct", JSON.stringify(e0));

    // 2. Bearer-token auth also works.
    ingested.length = 0;
    const r2 = await grpcCall(METHOD, grpcFrame(LOGS_REQ), { authorization: "Bearer goodtoken" });
    check(r2.status === "0" && ingested.length === 1, "Bearer-token metadata authenticates", `${r2.status} ${ingested.length}`);

    // 3. partial_success: ingest reports drops → response body carries the count.
    ingested.length = 0; dropNext = 1;
    const r3 = await grpcCall(METHOD, grpcFrame(LOGS_REQ), { "x-api-key": "goodkey" });
    check(r3.status === "0" && r3.body.length > 5 && r3.body.includes(Buffer.from("noise filter")),
      "drops → partial_success body", `${r3.status} len=${r3.body.length}`);

    // 4. No/invalid auth → UNAUTHENTICATED (16), ingest NOT called.
    ingested.length = 0;
    const r4 = await grpcCall(METHOD, grpcFrame(LOGS_REQ), {});
    check(r4.status === "16" && ingested.length === 0, "no auth → grpc-status 16 (UNAUTHENTICATED)", `${r4.status} ${ingested.length}`);

    // 5. Unknown method → UNIMPLEMENTED (12).
    const r5 = await grpcCall("/opentelemetry.proto.collector.logs.v1.LogsService/Nope", grpcFrame(LOGS_REQ), { "x-api-key": "goodkey" });
    check(r5.status === "12", "unknown method → grpc-status 12 (UNIMPLEMENTED)", r5.status);

    // 6. Wrong content-type → INVALID_ARGUMENT (3).
    const r6 = await grpcCall(METHOD, grpcFrame(LOGS_REQ), { "x-api-key": "goodkey" }, "application/json");
    check(r6.status === "3", "non-grpc content-type → grpc-status 3 (INVALID_ARGUMENT)", r6.status);

    // 7. Malformed frame (truncated length prefix) → INVALID_ARGUMENT (3).
    const r7 = await grpcCall(METHOD, Buffer.from([0, 0, 0]), { "x-api-key": "goodkey" });
    check(r7.status === "3", "truncated frame → grpc-status 3", r7.status);

    // 8. Routing: metrics + traces methods resolve; an empty message → OK, no ingest.
    ingested.length = 0;
    const r8 = await grpcCall("/opentelemetry.proto.collector.metrics.v1.MetricsService/Export", grpcFrame(Buffer.alloc(0)), { "x-api-key": "goodkey" });
    check(r8.status === "0" && ingested.length === 0, "metrics method routes; empty → OK no ingest", `${r8.status} ${ingested.length}`);
    const r9 = await grpcCall("/opentelemetry.proto.collector.trace.v1.TraceService/Export", grpcFrame(Buffer.alloc(0)), { "x-api-key": "goodkey" });
    check(r9.status === "0", "traces method routes; empty → OK", r9.status);

    // 9. Health check (no auth needed) → OK + HealthCheckResponse status=SERVING(1).
    const r10 = await grpcCall("/grpc.health.v1.Health/Check", grpcFrame(Buffer.alloc(0)), {});
    check(r10.status === "0" && r10.body.length === 7 && r10.body[5] === 0x08 && r10.body[6] === 0x01,
      "Health/Check → SERVING", `${r10.status} ${r10.body.toString("hex")}`);

    // 10. Reflection list_services (field 6) → our service names in the response.
    const listReq = grpcFrame(Buffer.concat([tag(6, 2), vint(0)])); // list_services = ""
    const r11 = await grpcCall("/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", listReq, {});
    check(r11.status === "0" && r11.body.includes(Buffer.from("LogsService")) && r11.body.includes(Buffer.from("grpc.health.v1.Health")),
      "reflection list_services → service list", `${r11.status} ${r11.body.toString("utf8").replace(/[^\x20-\x7e]/g, ".")}`);

    // 11. Reflection non-list (file_containing_symbol, field 4) → error_response.
    const fileReq = grpcFrame(Buffer.concat([tag(4, 2), vint(3), Buffer.from("foo")]));
    const r12 = await grpcCall("/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", fileReq, {});
    check(r12.status === "0" && r12.body.includes(Buffer.from("only list_services")),
      "reflection file lookup → error_response", `${r12.status} len=${r12.body.length}`);
  } finally {
    stopOtlpGrpcServer();
  }
}

run().then(() => {
  console.log(`\notlp-grpc: ${pass} passed, ${fail} failed`);
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); stopOtlpGrpcServer(); process.exit(1); });
