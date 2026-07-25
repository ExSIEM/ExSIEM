/**
 * OTLP exporter (egress) — server/otlpExporter.ts. Unit test for the pure
 * alert→OTLP-logs converter, destination resolution (env + per-tenant drains with
 * a min-severity floor), and the non-blocking per-destination buffer/flush/stats,
 * using injected test hooks (no env, no real network, no DB).
 *
 * Usage: npx tsx tests/otlp-exporter.test.ts   (no DB required)
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import {
  alertToLogRecord, alertsToOtlpLogs, severityNumber, resolveTargets, setOtlpDestinations,
  exportAlert, flushOtlpExport, getOtlpExportStats, isOtlpExportActive,
  __setSenderForTest, __configureEnvForTest, __setBatchMaxForTest, __setRetryConfigForTest, __setNowForTest, __resetForTest,
  type OtlpDestination,
} from "../server/otlpExporter";

let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

// ── 1. converter: severity mapping + BigInt nanosecond precision + attributes ──
const rec = alertToLogRecord({
  ruleId: "r1", ruleName: "Brute force", severity: "critical",
  message: "5 failed logins", source: "auth", timestamp: "2023-11-14T22:13:20.000Z", tenantId: "t1",
});
check(rec.severityNumber === 21 && rec.severityText === "CRITICAL", "critical → severityNumber 21", String(rec.severityNumber));
check(rec.body.stringValue === "5 failed logins", "body = message");
check(rec.timeUnixNano === "1700000000000000000", "timeUnixNano is BigInt-precise", rec.timeUnixNano);
const attrKeys = rec.attributes.map((a: any) => a.key);
check(["exsiem.rule.id", "exsiem.rule.name", "exsiem.source", "exsiem.tenant_id"].every((k) => attrKeys.includes(k)),
  "rule/source/tenant attributes present", JSON.stringify(attrKeys));
check(severityNumber("high") === 17 && severityNumber("medium") === 13 && severityNumber("low") === 9 && severityNumber("x") === 9,
  "severity mapping high/medium/low/unknown");
check(alertToLogRecord({}).body.stringValue === "ExSIEM detection", "fallback body");

const payload = alertsToOtlpLogs([{ ruleName: "x", severity: "low" }, { ruleName: "y", severity: "high" }]);
const rl = payload.resourceLogs?.[0];
check(rl?.resource?.attributes?.some((a: any) => a.key === "service.name" && a.value.stringValue === "exsiem"),
  "resource service.name = exsiem");
check(rl?.scopeLogs?.[0]?.scope?.name === "exsiem.detection" && rl.scopeLogs[0].logRecords.length === 2, "scope + 2 records");

// ── 2. destination resolution: env + per-tenant drains + min-severity floor ────
function drain(id: string, tenantId: string, minSeverityNumber: number): OtlpDestination {
  return { id, tenantId, endpoint: `https://c.test/${id}`, headers: {}, timeoutMs: 5000, minSeverityNumber };
}
__resetForTest();
check(resolveTargets({ severity: "high", tenantId: "t1" }).length === 0, "no destinations → no targets");

__configureEnvForTest({ minSeverityNumber: 0 }); // env takes everything
setOtlpDestinations("t1", [drain("d-high", "t1", severityNumber("high"))]); // t1 drain: high+
check(resolveTargets({ severity: "low", tenantId: "t1" }).map((d) => d.id).sort().join(",") === "env",
  "low t1 → env only (below drain floor)", JSON.stringify(resolveTargets({ severity: "low", tenantId: "t1" }).map(d => d.id)));
check(resolveTargets({ severity: "critical", tenantId: "t1" }).map((d) => d.id).sort().join(",") === "d-high,env",
  "critical t1 → env + drain");
check(resolveTargets({ severity: "critical", tenantId: "t2" }).map((d) => d.id).join(",") === "env",
  "other tenant → env only (drain is t1-scoped)");
setOtlpDestinations("t1", []); // removing drains
check(resolveTargets({ severity: "critical", tenantId: "t1" }).map((d) => d.id).join(",") === "env", "drain removal takes effect");

// ── 3. per-destination buffer / flush / fan-out / stats with injected sender ───
async function runtime() {
  __resetForTest();
  check(isOtlpExportActive() === false, "inactive before configure");
  exportAlert({ ruleName: "ignored", severity: "high" });
  check(getOtlpExportStats().enqueued === 0, "enqueue is a no-op with no destinations");

  const sent: Array<{ dest: string; count: number }> = [];
  __configureEnvForTest({ minSeverityNumber: 0 });
  setOtlpDestinations("t1", [drain("d1", "t1", severityNumber("high"))]);
  __setBatchMaxForTest(3);
  __setSenderForTest(async (p, dest) => { sent.push({ dest: dest.id, count: p.resourceLogs[0].scopeLogs[0].logRecords.length }); return true; });
  check(isOtlpExportActive() === true, "active after configure");

  // A high-severity t1 alert fans out to BOTH env and the t1 drain (2 buffers).
  exportAlert({ ruleName: "a", severity: "high", tenantId: "t1" });
  check(getOtlpExportStats().queued === 2, "fan-out enqueues into 2 buffers", String(getOtlpExportStats().queued));

  // A low-severity alert only reaches env (drain floor is high).
  exportAlert({ ruleName: "b", severity: "low", tenantId: "t1" });
  check(getOtlpExportStats().queued === 3, "low alert → env buffer only", String(getOtlpExportStats().queued));

  // Flush everything; env got 2, drain got 1.
  await flushOtlpExport();
  const envSent = sent.find((s) => s.dest === "env");
  const drainSent = sent.find((s) => s.dest === "d1");
  check(envSent?.count === 2 && drainSent?.count === 1, "env delivered 2, drain delivered 1", JSON.stringify(sent));
  const s1 = getOtlpExportStats();
  check(s1.delivered === 3 && s1.queued === 0, "delivered=3, queues drained", JSON.stringify(s1));

  // batchMax auto-flush: 3 alerts to env cross the threshold and flush automatically.
  sent.length = 0; setOtlpDestinations("t1", []); // env-only now
  exportAlert({ ruleName: "c", severity: "high" }); exportAlert({ ruleName: "d", severity: "high" }); exportAlert({ ruleName: "e", severity: "high" });
  await new Promise((r) => setTimeout(r, 20));
  check(sent.length === 1 && sent[0].dest === "env" && sent[0].count === 3, "auto-flush at batchMax", JSON.stringify(sent));

  // Delivery failure → NOT dropped; scheduled for an in-process retry (backoff).
  // Drive a controllable clock so a scheduled retry is due only on a LATER flush
  // (real backoff is >0; a base-0 shortcut would make the retry due same-call).
  let t = 0; __setNowForTest(() => t);
  __setRetryConfigForTest({ maxAttempts: 2, baseMs: 1000 });
  __setSenderForTest(async () => false);
  exportAlert({ ruleName: "f", severity: "high" });
  await flushOtlpExport(); // initial send fails → schedule retry (nextAt = t + 1000)
  let s = getOtlpExportStats();
  check(s.droppedDelivery === 0 && s.retryScheduled === 1 && s.retrying === 1, "failure schedules a retry (not dropped)", JSON.stringify(s));

  // Not yet due: flushing before the backoff elapses leaves it pending.
  await flushOtlpExport();
  check(getOtlpExportStats().retrying === 1, "retry stays pending before backoff elapses", JSON.stringify(getOtlpExportStats()));

  // Recovery: advance past the backoff, collector comes back → pending retry delivers.
  t = 1000; __setSenderForTest(async () => true);
  await flushOtlpExport();
  s = getOtlpExportStats();
  check(s.retrying === 0 && s.droppedDelivery === 0, "retry recovers when the collector returns", JSON.stringify(s));

  // Exhaustion: a persistently-failing collector drops after maxAttempts retries.
  t = 2000; __setSenderForTest(async () => false);
  exportAlert({ ruleName: "g", severity: "high" });
  await flushOtlpExport();          // initial fail → retry #1 (due at 3000)
  t = 3000; await flushOtlpExport(); // retry #1 fail → retry #2 (due at 5000)
  t = 5000; await flushOtlpExport(); // retry #2 fail → attempts exhausted → dropped
  s = getOtlpExportStats();
  check(s.droppedDelivery === 1 && s.retrying === 0, "exhausted retries drop + count", JSON.stringify(s));

  // A throwing sender is caught (no crash) and also routed to retry.
  __setSenderForTest(async () => { throw new Error("boom"); });
  exportAlert({ ruleName: "h", severity: "high" });
  await flushOtlpExport();
  check(getOtlpExportStats().retrying === 1, "throwing sender caught + scheduled for retry", JSON.stringify(getOtlpExportStats()));

  __resetForTest();
}

runtime().then(() => {
  console.log(`\notlp-exporter: ${pass} passed, ${fail} failed`);
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
