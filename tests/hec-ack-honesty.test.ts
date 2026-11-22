/**
 * A Splunk HEC sender is never told "Success" for events ExSIEM did not hold.
 *
 * Audit 2.1339.0 M-02: `server/hecReceiver.ts` awaited `processIngestedLogs`
 * and then unconditionally answered `200 {"text":"Success","code":0}` with an
 * accepted/dropped extension. Splunk's `code: 0` at HTTP 200 is the
 * unambiguous "I have your events", so every HEC client — the Splunk logging
 * drivers, Fluentd/Fluent Bit `splunk_hec`, Vector's `splunk_hec_logs` sink,
 * the OTel Splunk HEC exporter — advanced past the batch. When the ingest
 * writer's lane was saturated with the durable spool off, the events were
 * shed; the sender had no reason to retry and the loss appeared only on a
 * metric it never sees. The canonical `/api/logs/ingest` route already had the
 * honest contract (`backpressureDropped` + `retryAdvised`); HEC bypassed it.
 *
 * This is the forced-saturation ROUTE test the audit asked for. It drives the
 * REAL receiver (`registerHecRoutes` on a real express app over a real socket)
 * with `batchLogWriter.enqueue` forced to refuse, and asserts the status code
 * and body a real Splunk forwarder receives — not the shape of the source.
 *
 * What the answer has to be, and why HEC's own vocabulary:
 *   backpressure loss → HTTP 503, `{"code": 9}` "server is busy" + Retry-After.
 *                       A real Splunk indexer answers exactly this when its
 *                       queues block, so HEC senders already retry it.
 *   policy (noise)    → HTTP 200, `{"code": 0}`. Those events were judged;
 *                       re-sending them re-sends noise.
 *
 * DB-free: the tenant is the empty string, which makes `gateLog` skip its
 * tenant-rule read, and the HEC token is pre-resolved the way the pre-body auth
 * gate in index.ts resolves it.
 *
 * RED-PROOF: in server/hecReceiver.ts replace the outcome mapping with the old
 * `return res.json({ ...HEC.success, accepted: result.accepted, dropped: result.dropped })`
 * and every saturation case goes red (200 / code 0 / no Retry-After).
 *
 * Usage: npx tsx tests/hec-ack-honesty.test.ts
 */
process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/hec_ack_gate_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.FIELD_ENCRYPTION_KEY ||= "0000000000000000000000000000000000000000000000000000000000000000";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error";

import express from "express";

// This file pins what the gate does when volume reduction is switched ON
// (LOG_GATE_REDUCTION=on). Off — the default — the gate's own heuristics drop
// nothing; tests/the-gate-keeps-every-accepted-log.test.ts pins that.
process.env.LOG_GATE_REDUCTION = "on";


let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const { registerHecRoutes } = await import("../server/hecReceiver");
const { batchLogWriter } = await import("../server/batchLogWriter");
const { hecAckOutcome, HEC_CODE_SERVER_BUSY, HEC_CODE_SUCCESS } = await import("../server/lib/ingestAckContract");

// ── The writer seam: `false` is "lane saturated, durable spool off" ──────────
const realEnqueue = (batchLogWriter as any).enqueue.bind(batchLogWriter);
let enqueueVerdict = true;
let enqueueCalls = 0;
(batchLogWriter as any).enqueue = () => { enqueueCalls++; return enqueueVerdict; };

// ── The real receiver on a real socket ──────────────────────────────────────
// Tenant is the EMPTY string on purpose: gateLog skips its tenant-rule DB read
// for a falsy tenant, so every path here is deterministic and database-free.
// __hecTenant is what index.ts's pre-body auth gate sets; setting it here is
// the same contract, and keeps the credential lookup (a DB read) out of it.
const app = express();
app.use((req: any, _res, next) => { req.__hecTenant = { tenantId: "" }; next(); });
registerHecRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;

// Parses and scores well clear of the gate's MIN_SCORE — a store verdict, so
// the only thing that can reject it is the writer. Distinct per call so the
// gate's dedup LRU never turns a later case into a policy drop.
let n = 0;
const storeLine = () => `Failed password for invalid user hecgate${++n} from 203.0.113.${(n % 250) + 1} port 22 ssh2`;
// Matches the gate's health-check noise pattern — a deliberate POLICY drop.
const noiseLine = () => 'GET /healthz HTTP/1.1" 200 -';

async function post(path: string, body: string, contentType = "application/json") {
  const r = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST", headers: { "content-type": contentType, authorization: "Splunk gate-token" }, body,
  });
  let j: any = null; try { j = await r.json(); } catch { /* not JSON */ }
  return { status: r.status, retryAfter: r.headers.get("retry-after"), body: j };
}
const hecEvent = (msg: string) => JSON.stringify({ event: msg, source: "hec-ack-gate", sourcetype: "syslog" });

try {
  console.log("\n=== the pure contract (every cell of the table) ===");
  {
    const held = hecAckOutcome({ accepted: 3, dropped: 0, policyDropped: 0, backpressureDropped: 0, total: 3 });
    ok(held.status === 200 && held.body.code === HEC_CODE_SUCCESS && held.body.retryAdvised === false,
      `everything held → 200, Splunk code ${HEC_CODE_SUCCESS} (Success), no retry`);
    const policy = hecAckOutcome({ accepted: 1, dropped: 2, policyDropped: 2, backpressureDropped: 0, total: 3 });
    ok(policy.status === 200 && policy.body.code === HEC_CODE_SUCCESS && policy.body.retryAdvised === false,
      "noise-filter drops alone → still 200/Success: those events were judged, re-sending re-sends noise");
    ok(policy.body.policyDropped === 2 && policy.body.backpressureDropped === 0,
      "…and the two rejection classes are named separately in the body");
    const shed = hecAckOutcome({ accepted: 1, dropped: 2, policyDropped: 0, backpressureDropped: 2, total: 3 });
    ok(shed.status === 503 && shed.body.code === HEC_CODE_SERVER_BUSY,
      `any backpressure loss → 503 with Splunk code ${HEC_CODE_SERVER_BUSY} ("server is busy") — got ${shed.status}/${shed.body.code}`);
    ok(shed.retryAfterSeconds! > 0 && shed.body.retryAdvised === true, "…with a retry delay and an explicit retry signal");
    ok(/not retained/i.test(shed.body.text) && !/noise/i.test(shed.body.text),
      `…and text that says the events were not retained, never that they were filtered — "${shed.body.text}"`);
    const mixed = hecAckOutcome({ accepted: 1, dropped: 3, policyDropped: 2, backpressureDropped: 1, total: 4 });
    ok(mixed.status === 503, "a batch with BOTH classes is refused: the backpressure part decides (the envelope has one verdict)");
  }

  console.log("\n=== forced saturation: POST /services/collector/event ===");
  {
    enqueueVerdict = false; enqueueCalls = 0;
    const r = await post("/services/collector/event", hecEvent(storeLine()));
    ok(enqueueCalls === 1, `the writer was actually reached and refused (${enqueueCalls} enqueue call)`);
    ok(r.status === 503, `a Splunk forwarder receives HTTP 503, not 200 — got ${r.status}`);
    ok(r.body?.code === HEC_CODE_SERVER_BUSY, `…with Splunk code ${HEC_CODE_SERVER_BUSY} ("server is busy") — got ${r.body?.code}`);
    ok(r.retryAfter !== null, `…and a Retry-After header — got ${r.retryAfter ?? "none"}`);
    ok(r.body?.backpressureDropped === 1 && r.body?.accepted === 0,
      `…and an honest ledger (accepted ${r.body?.accepted}, backpressureDropped ${r.body?.backpressureDropped})`);
    ok(r.body?.retryAdvised === true, "…and retryAdvised: true, the same signal /api/logs/ingest carries");
  }

  console.log("\n=== forced saturation: POST /services/collector (bare alias) and /raw ===");
  {
    enqueueVerdict = false;
    const bare = await post("/services/collector", hecEvent(storeLine()));
    ok(bare.status === 503 && bare.body?.code === HEC_CODE_SERVER_BUSY,
      `the bare collector alias refuses too — got ${bare.status}/${bare.body?.code}`);
    const raw = await post("/services/collector/raw", storeLine(), "text/plain");
    ok(raw.status === 503 && raw.body?.code === HEC_CODE_SERVER_BUSY,
      `/raw refuses too — got ${raw.status}/${raw.body?.code}`);
    const prefixed = await post("/api/hec/services/collector/event", hecEvent(storeLine()));
    ok(prefixed.status === 503 && prefixed.body?.code === HEC_CODE_SERVER_BUSY,
      `the /api/hec mount (prefix-stripping proxies) refuses too — got ${prefixed.status}/${prefixed.body?.code}`);
  }

  console.log("\n=== the writer accepting is still a Success (no new false refusal) ===");
  {
    enqueueVerdict = true; enqueueCalls = 0;
    const r = await post("/services/collector/event", hecEvent(storeLine()));
    ok(r.status === 200 && r.body?.code === HEC_CODE_SUCCESS,
      `a held batch is still 200/code 0 — got ${r.status}/${r.body?.code}`);
    ok(r.body?.accepted === 1 && r.body?.backpressureDropped === 0, `…accepted ${r.body?.accepted}, none shed`);
    ok(r.retryAfter === null, "…and no Retry-After on a success");
  }

  console.log("\n=== a noise-filtered batch is NOT a retryable refusal ===");
  {
    enqueueVerdict = true; enqueueCalls = 0;
    const r = await post("/services/collector/event", hecEvent(noiseLine()));
    ok(enqueueCalls === 0, "a policy-dropped event never reaches the writer");
    ok(r.status === 200 && r.body?.code === HEC_CODE_SUCCESS,
      `the gate judging an event is still a Success — got ${r.status}/${r.body?.code}`);
    ok(r.body?.policyDropped === 1 && r.body?.backpressureDropped === 0,
      `…classified as a policy drop, not backpressure (policy ${r.body?.policyDropped}, backpressure ${r.body?.backpressureDropped})`);
  }

  console.log("\n=== the non-ingest answers are unchanged ===");
  {
    const health = await fetch(`http://127.0.0.1:${port}/services/collector/health`);
    ok(health.status === 200 && (await health.json() as any).code === 17, "the health probe still answers 200 code 17");
    const empty = await post("/services/collector/event", "");
    ok(empty.status === 400 && empty.body?.code === 5, `an empty body is still 400 "No data" — got ${empty.status}/${empty.body?.code}`);
  }
} finally {
  (batchLogWriter as any).enqueue = realEnqueue;
  server.close();
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) console.log("Failures:\n  - " + fails.join("\n  - "));
process.exit(failed ? 1 : 0);
