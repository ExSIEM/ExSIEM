/**
 * OTLP/gRPC decompression-bomb guard (server/otlpGrpc.ts).
 *
 * The compressed-frame path called `zlib.gunzipSync(message)` with NO maxOutputLength,
 * and the size check ran AFTER the inflate. gzip's ratio reaches ~1032:1, so a frame
 * within the ~16 MB body cap inflates toward ~16 GB — `gunzipSync` allocates up to
 * Node's ~2 GiB buffer limit in ONE synchronous call before the post-inflate check can
 * reject it, stalling the event loop and OOM-killing the process. It runs BEFORE
 * resolveTenant, so it is an UNAUTHENTICATED memory-exhaustion DoS on the :4317 gRPC
 * listener (when ENABLE_OTLP_GRPC=true).
 *
 * Fix: gunzipSync(message, { maxOutputLength: maxBody }) — zlib aborts with
 * ERR_BUFFER_TOO_LARGE the instant the inflated size would exceed the cap, before the
 * large allocation, and the handler maps that to RESOURCE_EXHAUSTED.
 *
 * This drives the real gRPC server over HTTP/2: a bomb frame is rejected (status 8) and
 * the server stays alive; a legitimate small gzip frame still decodes (gzip not broken);
 * a non-gzip flag=1 payload is UNIMPLEMENTED (the too-large vs bad-encoding branches are
 * distinguished). Reverting the maxOutputLength fails the source-invariant.
 *
 * Usage: npx tsx tests/otlp-grpc-decompression-bomb.test.ts   (no DB required)
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue-at-least-16";
process.env.ENABLE_OTLP_GRPC = "true";
process.env.OTLP_GRPC_BIND = "127.0.0.1";
process.env.OTLP_GRPC_MAX_BODY_MB = "1"; // 1 MB cap keeps the test light + fast

import http2 from "http2";
import zlib from "zlib";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { startOtlpGrpcServer, stopOtlpGrpcServer } from "../server/otlpGrpc";
import { freePort } from "./_free-port";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let pass = 0, fail = 0; const fails: string[] = [];
const check = (c: boolean, name: string, d = "") => { if (c) { pass++; console.log("  ✓", name); } else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); console.log("  ✗ FAIL:", name, d); } };

// The kernel picks the port; start() reads OTLP_GRPC_PORT when it is called,
// so this is set before that call rather than at import time. A hard-coded
// number cannot run beside another copy of this test.
const PORT = await freePort();
process.env.OTLP_GRPC_PORT = String(PORT);
const METHOD = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";

// gRPC length-prefixed frame with an explicit compression flag.
function frame(flag: 0 | 1, msg: Buffer): Buffer {
  const h = Buffer.alloc(5); h[0] = flag; h.writeUInt32BE(msg.length, 1);
  return Buffer.concat([h, msg]);
}

function grpcCall(msgFrame: Buffer, meta: Record<string, string> = {}):
  Promise<{ status: string; message?: string; httpStatus: number }> {
  return new Promise((resolve, reject) => {
    const client = http2.connect(`http://127.0.0.1:${PORT}`);
    client.on("error", reject);
    const req = client.request({ ":method": "POST", ":path": METHOD, "content-type": "application/grpc+proto", "te": "trailers", ...meta });
    let httpStatus = 0; let trailers: any = {};
    req.on("response", (h) => { httpStatus = Number(h[":status"]); });
    req.on("trailers", (t) => { trailers = t; });
    req.on("data", () => {});
    req.on("end", () => { client.close(); resolve({ status: String(trailers["grpc-status"]), message: trailers["grpc-message"], httpStatus }); });
    req.on("error", reject);
    req.end(msgFrame);
  });
}

async function run() {
  startOtlpGrpcServer({
    resolveTenant: async (req: any) => (req.headers?.["x-api-key"] === "goodkey" ? "tenant-1" : null),
    ingest: async (entries: any[]) => ({ dropped: 0, accepted: entries.length }),
  } as any);
  await new Promise((r) => setTimeout(r, 200));

  try {
    // 1. A gzip bomb: ~64 MB of zeros compresses to ~64 KB (well under the 1 MB frame
    //    cap) and would inflate to 64 MB — 64× the 1 MB output cap. Must be rejected.
    const bomb = zlib.gzipSync(Buffer.alloc(64 * 1024 * 1024, 0));
    check(bomb.length < 1024 * 1024, "bomb frame fits under the raw body cap (only the INFLATE is oversized)", `${bomb.length}B`);
    const t0 = Date.now();
    const rBomb = await grpcCall(frame(1, bomb), { "x-api-key": "goodkey" });
    const dt = Date.now() - t0;
    check(rBomb.status === "8", "gzip bomb → grpc-status 8 (RESOURCE_EXHAUSTED), inflate bounded", `${rBomb.status} in ${dt}ms`);

    // 2. The server must still be alive after the bomb (no OOM / event-loop death):
    //    a follow-up legitimate uncompressed call still gets served.
    const rAlive = await grpcCall(frame(0, Buffer.alloc(0)), { "x-api-key": "goodkey" });
    check(rAlive.status === "0", "server still serving after the bomb (empty logs Export → OK)", rAlive.status);

    // 3. gzip is NOT broken by the cap: a legitimate small compressed frame decodes.
    const smallValid = zlib.gzipSync(Buffer.alloc(0)); // empty ExportLogsServiceRequest
    const rGood = await grpcCall(frame(1, smallValid), { "x-api-key": "goodkey" });
    check(rGood.status === "0", "legitimate small gzip frame still decodes → OK", `${rGood.status} ${rGood.message ?? ""}`);

    // 4. A flag=1 payload that is NOT gzip → UNIMPLEMENTED (12), distinct from the
    //    too-large (8) branch — proves the fix's catch discriminates the two.
    const notGzip = Buffer.from("this is not gzip data at all", "utf8");
    const rBad = await grpcCall(frame(1, notGzip), { "x-api-key": "goodkey" });
    check(rBad.status === "12", "non-gzip flag=1 payload → grpc-status 12 (UNIMPLEMENTED)", rBad.status);

    // 5. Source-invariant: the inflate is output-bounded.
    const src = readFileSync(join(ROOT, "server", "otlpGrpc.ts"), "utf8");
    check(/zlib\.gunzipSync\(message,\s*\{\s*maxOutputLength:\s*maxBody\s*\}\)/.test(src),
      "gunzipSync is called with { maxOutputLength: maxBody }");
    check(/e\?\.code === "ERR_BUFFER_TOO_LARGE" \|\| e instanceof RangeError/.test(src),
      "the too-large inflate is mapped to RESOURCE_EXHAUSTED, not swallowed as bad-encoding");
  } finally {
    stopOtlpGrpcServer();
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  OTLP/gRPC decompression-bomb guard: ${pass} passed, ${fail} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (fail) { for (const f of fails) console.log("   -", f); process.exit(1); }
  console.log("\n✅ A gzip bomb can no longer OOM the OTLP/gRPC ingest listener.");
  process.exit(0);
}

run().catch((e) => { console.error("crash:", e); process.exit(2); });
