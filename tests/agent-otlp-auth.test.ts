/**
 * The agent's OTLP receiver must not be an unauthenticated off-host ingress.
 *
 * Anything this receiver accepts becomes SIEM telemetry ATTRIBUTED TO THIS HOST, so an
 * unauthenticated listener reachable off-box lets anyone on the network inject forged
 * events (log injection, detection poisoning, spoofed provenance). Previously a
 * non-loopback bind was only WARNED about after listening, and `otlpBind` was
 * server-pushable — so a server could set 0.0.0.0 and open that ingress on the customer's
 * host without operator involvement.
 *
 * Policy now:
 *   - loopback + no token  → listens, unauthenticated (normal OTLP posture; local
 *     exporters keep working — no break for the default deployment),
 *   - non-loopback + no token → REFUSES to listen (fail closed, loud),
 *   - any bind + token     → every request must present it (401 otherwise),
 *   - otlpBind is local-only (covered in agent-otlp-config-schema).
 *
 * Usage: npx tsx tests/agent-otlp-auth.test.ts
 */
import { createRequire } from "module";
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

const PAYLOAD = JSON.stringify({
  resourceLogs: [{ resource: { attributes: [] }, scopeLogs: [{ scope: {}, logRecords: [{}] }] }],
});

function post(port: number, headers: Record<string, string> = {}): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method: "POST", path: "/v1/logs",
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(PAYLOAD), ...headers } },
      (res) => { res.resume(); res.on("end", () => resolve(res.statusCode || 0)); },
    );
    req.on("error", reject);
    req.end(PAYLOAD);
  });
}
const listening = (port: number) => new Promise<boolean>((resolve) => {
  const r = http.request({ host: "127.0.0.1", port, method: "POST", path: "/v1/logs", timeout: 800 }, (res) => { res.resume(); resolve(true); });
  r.on("error", () => resolve(false));
  r.on("timeout", () => { r.destroy(); resolve(false); });
  r.end(PAYLOAD);
});

async function main() {
  // ── 1. Default deployment (loopback, no token) still works unauthenticated ────
  {
    const enq: any[] = [];
    const recv = agent.createOtlpReceiver({ enqueue: (e: any) => enq.push(e), log: () => {}, port: 44401, bind: "127.0.0.1" });
    recv.start();
    await new Promise((r) => setTimeout(r, 150));
    try {
      ok(await post(44401) === 200, "loopback + no token → 200 (local exporters keep working; no break)");
      ok(enq.length === 1, "…and the record is ingested");
    } finally { try { recv.stop(); } catch {} }
  }

  // ── 2. Off-host bind with no token → REFUSES to listen ───────────────────────
  {
    const logs: string[] = [];
    const recv = agent.createOtlpReceiver({ enqueue: () => {}, log: (m: string) => logs.push(m), port: 44402, bind: "0.0.0.0" });
    recv.start();
    await new Promise((r) => setTimeout(r, 150));
    try {
      ok(!(await listening(44402)), "non-loopback + no token → NOT listening (fail closed, not merely warned)");
      const msg = logs.join(" ");
      ok(/REFUSING to start/.test(msg), "…and it says so loudly");
      ok(/otlpAuthToken|OTLP_AUTH_TOKEN/.test(msg), "…naming the exact setting to configure");
    } finally { try { recv.stop(); } catch {} }
  }

  // ── 3. Off-host bind WITH a token → listens and enforces the credential ──────
  {
    const enq: any[] = [];
    const TOKEN = "s3cret-otlp-token";
    const recv = agent.createOtlpReceiver({
      enqueue: (e: any) => enq.push(e), log: () => {}, port: 44403, bind: "0.0.0.0", authToken: TOKEN,
    });
    recv.start();
    await new Promise((r) => setTimeout(r, 150));
    try {
      ok(await post(44403, { Authorization: `Bearer ${TOKEN}` }) === 200, "non-loopback + correct Bearer token → 200");
      ok(enq.length === 1, "…and the record is ingested");
      enq.length = 0;
      ok(await post(44403, { "x-api-key": TOKEN }) === 200, "x-api-key form is also accepted");
      enq.length = 0;
      ok(await post(44403) === 401, "no credential → 401");
      ok(await post(44403, { Authorization: "Bearer wrong-token" }) === 401, "wrong token → 401");
      ok(await post(44403, { Authorization: `Bearer ${TOKEN}x` }) === 401, "near-miss token (extra char) → 401");
      ok(enq.length === 0, "no rejected request ingested anything");
    } finally { try { recv.stop(); } catch {} }
  }

  // ── 4. Source-invariants ─────────────────────────────────────────────────────
  const src = readFileSync(join(ROOT, "agent", "exsiem-otlp.js"), "utf8");
  ok(/if \(!bindIsLoopback && !requireAuth\)/.test(src), "start() fails closed on a non-loopback bind without a token");
  ok(/crypto\.timingSafeEqual/.test(src), "the credential comparison is constant-time");
  const agentSrc = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");
  const keys = /REMOTE_CONFIG_KEYS\s*=\s*\[([\s\S]*?)\]/.exec(agentSrc)?.[1] ?? "";
  ok(!/"otlpBind"/.test(keys), "otlpBind is NOT server-pushable (a server cannot widen this host's exposure)");
  ok(!/"otlpAuthToken"/.test(keys), "otlpAuthToken is NOT server-pushable (a server cannot set the credential that gates it)");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
