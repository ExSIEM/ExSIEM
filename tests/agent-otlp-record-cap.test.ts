/**
 * The agent's OTLP receiver must cap RECORD COUNT, not just body bytes.
 *
 * maxBodyBytes (16 MB default) bounds the payload size, but an OTLP LogRecord can be a
 * couple of bytes ({} in JSON), so a body comfortably inside that cap still flattens to
 * MILLIONS of entries. The per-entry loop (enqueue + local detection feed) runs
 * synchronously on the agent's single event loop, so such a payload blocked the root
 * agent for tens of seconds and could drive a fatal OOM — from an unauthenticated
 * listener. The server-side equivalent already enforces exactly this cap
 * (MAX_LOGS_PER_REQUEST = 10_000 → 413 "split into smaller batches",
 * server/routes.ts); the agent port dropped it.
 *
 * Usage: npx tsx tests/agent-otlp-record-cap.test.ts
 */
import { createRequire } from "module";
import { freePort } from "./_free-port";
import http from "http";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const require_ = createRequire(import.meta.url);
const agent: any = require_(join(ROOT, "agent", "exsiem-otlp.js"));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

function httpReq(port: number, path: string, ctype: string, body: string):
  Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method: "POST", path, headers: { "Content-Type": ctype, "Content-Length": Buffer.byteLength(body) } },
      (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => resolve({ status: res.statusCode || 0, body: b }));
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

// One resourceLogs entry holding N minimal LogRecords — each is `{}` in JSON, so N can be
// enormous while the body stays small.
function payloadWithRecords(n: number): string {
  return JSON.stringify({
    resourceLogs: [{
      resource: { attributes: [] },
      scopeLogs: [{ scope: {}, logRecords: new Array(n).fill({}) }],
    }],
  });
}

async function main() {
  const enqueued: any[] = [];
  const port = await freePort(); // never hard-coded: two copies of the suite must not collide
  const recv = agent.createOtlpReceiver({
    enqueue: (e: any) => enqueued.push(e),
    feedDetectionLog: () => {},
    log: () => {},
    port,
    bind: "127.0.0.1",
  });
  recv.start();
  await new Promise((r) => setTimeout(r, 150));

  try {
    // ── Over the cap → rejected, and NOT enqueued (no event-loop flood) ──────────
    const overN = 50_000;
    const over = payloadWithRecords(overN);
    ok(Buffer.byteLength(over) < 16 * 1024 * 1024,
      `a ${overN}-record payload is only ${Math.round(Buffer.byteLength(over) / 1024)} KB — well inside the 16 MB byte cap (bytes alone are not a bound)`);
    enqueued.length = 0;
    const t0 = Date.now();
    const rOver = await httpReq(port, "/v1/logs", "application/json", over);
    const ms = Date.now() - t0;
    ok(rOver.status === 413, `${overN} records → 413 (rejected), got ${rOver.status}`);
    ok(/Too many OTLP logs records/.test(rOver.body), `the 413 explains the cap: ${rOver.body.slice(0, 90)}`);
    ok(enqueued.length === 0, `NOTHING was enqueued (the ${overN}-entry loop never ran); got ${enqueued.length}`);
    ok(ms < 5000, `rejected in ${ms}ms instead of blocking the event loop on 50k entries`);

    // ── At/under the cap → still accepted (no functional regression) ─────────────
    enqueued.length = 0;
    const rUnder = await httpReq(port, "/v1/logs", "application/json", payloadWithRecords(5));
    ok(rUnder.status === 200, `a 5-record payload is still accepted → 200, got ${rUnder.status}`);
    ok(enqueued.length === 5, `all 5 records enqueued normally; got ${enqueued.length}`);
  } finally {
    try { recv.stop(); } catch { /* ignore */ }
  }

  // ── Source-invariant: the cap exists and is applied before the per-entry loop ──
  const src = readFileSync(join(ROOT, "agent", "exsiem-otlp.js"), "utf8");
  ok(/maxRecords = 10_000/.test(src), "createOtlpReceiver defaults maxRecords to 10_000 (parity with the server)");
  const capIdx = src.indexOf("entries.length > maxRecords");
  const loopIdx = src.indexOf("for (const entry of entries)");
  ok(capIdx !== -1 && loopIdx !== -1 && capIdx < loopIdx,
    "the record-count check runs BEFORE the per-entry enqueue loop");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
