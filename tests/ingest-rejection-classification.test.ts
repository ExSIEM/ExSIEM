/**
 * B37-P3-02 — the HTTP ingest surface must classify its two rejection classes
 * and carry an explicit retry signal.
 *
 * The Build-37 audit reproduced POST /api/logs/ingest answering a gate-rejected
 * batch with aggregate { accepted, rejected, batchId, total } only — no way for
 * an unattended sender to tell a POLICY drop (gate judged the event; never
 * re-send) from a BACKPRESSURE drop (writer refused the event; it is lost
 * unless re-sent). The classification fix landed in the shared pipeline and the
 * direct handler; this suite is the audit's required regression: it forces one
 * policy drop and one enqueue/backpressure refusal INDEPENDENTLY through the
 * shared processIngestedLogs pipeline, then pins the direct-route wiring (same
 * counters, response keys, and the retryAdvised signal).
 *
 * Run: npx tsx tests/ingest-rejection-classification.test.ts
 */
import { randomBytes } from "node:crypto";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://placeholder@127.0.0.1:1/placeholder";
// A real random secret: auth.ts (correctly) rejects low-entropy placeholders.
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");

// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

// This file pins what the gate does when volume reduction is switched ON
// (LOG_GATE_REDUCTION=on). Off — the default — the gate's own heuristics drop
// nothing; tests/the-gate-keeps-every-accepted-log.test.ts pins that.
process.env.LOG_GATE_REDUCTION = "on";

// Dynamic imports AFTER the env placeholders above — static imports hoist over
// the assignments and server/db throws at load when DATABASE_URL is unset.
const { processIngestedLogs } = await import("../server/routes");
const { batchLogWriter } = await import("../server/batchLogWriter");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

// Tenant is the EMPTY string on purpose: gateLog skips the tenant-rule layer
// (a DB read) for a falsy tenant, so every path this suite drives is
// deterministic and database-free. The policy drop below is a LAYER-1 noise
// drop, which fires before tenant rules regardless.
const TENANT = "";
const now = () => new Date();
// Matches NOISE_PATTERNS[0] (health-check chatter) — a deliberate gate policy drop.
const NOISE_LINE = 'GET /healthz HTTP/1.1" 200 -';
// Parses and scores well clear of MIN_SCORE — a store verdict. Distinct per
// case so the gate's dedup LRU never converts a later case into a duplicate
// policy drop.
const authLine = (n: number) =>
  `Failed password for invalid user probe${n} from 203.0.113.${n} port 22 ssh2`;
const mkLog = (message: string) => ({
  timestamp: now(), source: "rejection-classification-test", level: "warn" as const,
  category: "authentication", message, rawPayload: { message },
});

const realEnqueue = batchLogWriter.enqueue.bind(batchLogWriter);
let enqueueCalls = 0;
let enqueueVerdict = true;
(batchLogWriter as any).enqueue = () => { enqueueCalls++; return enqueueVerdict; };

try {
  console.log("=== policy drop: the gate judged the event — never re-send ===");
  {
    enqueueCalls = 0; enqueueVerdict = true;
    const r = await processIngestedLogs([mkLog(NOISE_LINE)] as any, TENANT, "batch-policy", "test");
    ok(r.total === 1 && r.accepted === 0 && r.dropped === 1, `noise line is dropped (accepted=${r.accepted} dropped=${r.dropped})`);
    ok(r.policyDropped === 1, `…classified as policyDropped (${r.policyDropped})`);
    ok(r.backpressureDropped === 0, `…and NOT as backpressure (${r.backpressureDropped})`);
    ok(enqueueCalls === 0, "a policy-dropped event never reaches the writer");
  }

  console.log("\n=== backpressure drop: the writer refused the event — re-send it ===");
  {
    enqueueCalls = 0; enqueueVerdict = false;
    const r = await processIngestedLogs([mkLog(authLine(1))] as any, TENANT, "batch-bp", "test");
    ok(r.total === 1 && r.accepted === 0 && r.dropped === 1, `refused event is dropped (accepted=${r.accepted} dropped=${r.dropped})`);
    ok(r.backpressureDropped === 1, `…classified as backpressureDropped (${r.backpressureDropped})`);
    ok(r.policyDropped === 0, `…and NOT as policy (${r.policyDropped})`);
    ok(enqueueCalls === 1, "the writer was actually offered the event");
  }

  console.log("\n=== accepted: a clean event is neither class ===");
  {
    enqueueCalls = 0; enqueueVerdict = true;
    const r = await processIngestedLogs([mkLog(authLine(2))] as any, TENANT, "batch-ok", "test");
    ok(r.accepted === 1 && r.dropped === 0 && r.policyDropped === 0 && r.backpressureDropped === 0,
      `accepted=1, both rejection classes 0 (got accepted=${r.accepted} policy=${r.policyDropped} bp=${r.backpressureDropped})`);
  }

  console.log("\n=== mixed batch: one of each class in a single request (the audit's exact ask) ===");
  {
    enqueueCalls = 0; enqueueVerdict = false;
    const r = await processIngestedLogs([mkLog(NOISE_LINE), mkLog(authLine(3))] as any, TENANT, "batch-mixed", "test");
    ok(r.total === 2 && r.accepted === 0 && r.dropped === 2, `both events rejected (accepted=${r.accepted} dropped=${r.dropped})`);
    ok(r.policyDropped === 1 && r.backpressureDropped === 1,
      `one policy + one backpressure, independently counted (policy=${r.policyDropped} bp=${r.backpressureDropped})`);
    ok(r.dropped === r.policyDropped + r.backpressureDropped, "aggregate `dropped` stays the sum of the two classes");
  }
} finally {
  (batchLogWriter as any).enqueue = realEnqueue;
}

console.log("\n=== wiring: the direct /api/logs/ingest handler carries the same contract ===");
{
  const src = readRouteSource();
  // The direct handler's per-log closure: gate drop → policy, enqueue refusal → backpressure.
  ok(/gate\.action === 'drop'\) \{ gateDropped\+\+; policyDropped\+\+;/.test(src),
    "direct handler counts a gate drop as policyDropped");
  ok(/gateAccepted--; gateDropped\+\+; backpressureDropped\+\+;/.test(src),
    "direct handler counts an enqueue refusal as backpressureDropped");
  // The response names both classes and the explicit retry signal.
  const resAt = src.indexOf("policyDropped, backpressureDropped,\n        retryAdvised");
  ok(resAt >= 0, "direct response returns policyDropped, backpressureDropped AND retryAdvised");
  ok(src.includes("retryAdvised: backpressureDropped > 0"),
    "retryAdvised is true exactly when the writer refused events (the re-send signal)");
  // The shared pipeline's return type documents the same split.
  ok(/policyDropped: number;[\s\S]{0,600}backpressureDropped: number;/.test(src),
    "processIngestedLogs return type declares both classes");
}

console.log(`\n=== ingest-rejection-classification: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
