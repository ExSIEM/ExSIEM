/**
 * An ingest node's forward-buffer loss must be COUNTED, not just logged.
 *
 * `exsiem_ingest_dropped_total` is documented as the zero-drop SLO: "valid
 * security logs are never dropped for performance. SLO target: 0." It is fed by
 * batchLogWriter — which an INGEST node never touches, because an ingest node
 * forwards to the manager instead of writing storage.
 *
 * So the one place an ingest node actually loses data — its 50,000-event
 * in-memory forward buffer overflowing while the manager is unreachable or the
 * node is unenrolled — fed no counter at all. It was a `fwdLog.warn` and nothing
 * else. An operator watching the metric that exists to prove zero-drop saw 0
 * while telemetry was being shed. That is the worst failure mode a SIEM has:
 * not losing data, but losing it invisibly.
 *
 * The 2.749 review's own reproduction is the case reproduced here — it "retained
 * only 50,000 of 60,000 events and dropped the oldest 10,000" — so this test
 * asserts that exact arithmetic shows up in the metrics rather than in a log line.
 *
 * Run: npx tsx tests/forward-buffer-drop-metric.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.EXSIEM_MODE = "ingest";
// Port 9 (discard) — the forward always fails, which is the outage being modelled.
process.env.EXSIEM_MANAGER_URL = "http://127.0.0.1:9";
process.env.METRICS_ENABLED = "true";
// Spool OFF: this test pins the drop-and-count path specifically. (With the
// durable forward spool on, overflow is held on disk and the drop counter
// correctly stays 0 — that is tests/forward-spool-durability.test.ts.)
process.env.INGEST_SPOOL_ENABLED = "false";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const fwd: any = await import("../server/ingestForwarder");
const { renderPrometheus } = await import("../server/routes/metrics");

const series = (text: string, name: string): number | null => {
  const m = new RegExp(`^${name} (\\d+)`, "m").exec(text);
  return m ? Number(m[1]) : null;
};

console.log("\n── Before: nothing lost, nothing counted ──");
let out = renderPrometheus();
const fwdBefore = series(out, "exsiem_forward_buffer_dropped_total");
const totBefore = series(out, "exsiem_ingest_dropped_total");
ok(fwdBefore === 0, `exsiem_forward_buffer_dropped_total starts at 0 (got ${fwdBefore})`);
ok(totBefore !== null, "exsiem_ingest_dropped_total is published");

console.log("\n── Overflow the 50k forward buffer while the manager is unreachable ──");
const MAX_BUFFER = 50_000;
const SENT = 60_000;
await fwd.forwardLogsToManager(
  Array.from({ length: SENT }, (_, i) => ({ message: `event-${i}` })),
  "tenant-a",
);

out = renderPrometheus();
const fwdAfter = series(out, "exsiem_forward_buffer_dropped_total");
const totAfter = series(out, "exsiem_ingest_dropped_total");

ok(fwdAfter === SENT - MAX_BUFFER,
  `the overflow is counted exactly: ${SENT} sent − ${MAX_BUFFER} buffered = ${SENT - MAX_BUFFER} (got ${fwdAfter})`);
ok(fwd.getForwardBufferDropped() === SENT - MAX_BUFFER,
  "the module-level counter agrees with the exported metric");

// The point of the change: an existing zero-drop alert must fire on an ingest
// node too, not only on a manager/standalone one.
ok((totAfter ?? 0) - (totBefore ?? 0) === SENT - MAX_BUFFER,
  `the headline SLO series moved by the same amount (${totBefore} → ${totAfter}) — existing zero-drop alerts now fire on an ingest node`);
ok((totAfter ?? 0) > 0, "exsiem_ingest_dropped_total is non-zero while data is being lost (it used to read 0)");

// Both series must be present with HELP/TYPE so a scraper can consume them.
ok(/# TYPE exsiem_forward_buffer_dropped_total counter/.test(out),
  "the dedicated series is exported as a counter with TYPE metadata");
ok(/# HELP exsiem_forward_buffer_dropped_total .*forward buffer/i.test(out),
  "…and carries HELP text naming the cause (forward buffer overflow)");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Forward-buffer drop metric gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ An ingest node can lose telemetry without it appearing in the metrics.");
  process.exit(1);
}
console.log("✅ Ingest-node forward-buffer loss is counted and visible in the zero-drop SLO!");
process.exit(0);
