/**
 * OTLP exporter (egress) — server/otlpExporter.ts. Unit test for the pure
 * alert→OTLP-logs converter and the non-blocking buffer/flush/stats behavior,
 * using the injected test sender (no env, no real network).
 *
 * Usage: npx tsx tests/otlp-exporter.test.ts   (no DB required)
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import {
  alertToLogRecord, alertsToOtlpLogs, exportAlert, flushOtlpExport,
  getOtlpExportStats, isOtlpExportActive, __setSenderForTest, __configureForTest, __resetForTest,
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
// 2023-11-14T22:13:20Z = 1700000000000 ms → *1e6 ns, full precision (no 2^53 loss).
check(rec.timeUnixNano === "1700000000000000000", "timeUnixNano is BigInt-precise", rec.timeUnixNano);
const attrKeys = rec.attributes.map((a: any) => a.key);
check(["exsiem.rule.id", "exsiem.rule.name", "exsiem.source", "exsiem.tenant_id"].every((k) => attrKeys.includes(k)),
  "rule/source/tenant attributes present", JSON.stringify(attrKeys));

check(alertToLogRecord({ severity: "high" }).severityNumber === 17, "high → 17");
check(alertToLogRecord({ severity: "medium" }).severityNumber === 13, "medium → 13");
check(alertToLogRecord({ severity: "low" }).severityNumber === 9, "low → 9");
check(alertToLogRecord({}).severityNumber === 9 && alertToLogRecord({}).body.stringValue === "ExSIEM detection",
  "unknown severity → INFO + fallback body");

// batch envelope shape
const payload = alertsToOtlpLogs([{ ruleName: "x", severity: "low" }, { ruleName: "y", severity: "high" }]);
const rl = payload.resourceLogs?.[0];
check(rl?.resource?.attributes?.some((a: any) => a.key === "service.name" && a.value.stringValue === "exsiem"),
  "resource service.name = exsiem");
check(rl?.scopeLogs?.[0]?.scope?.name === "exsiem.detection" && rl.scopeLogs[0].logRecords.length === 2,
  "scope + 2 log records");

// ── 2. buffer / flush / stats with an injected sender ──────────────────────────
async function runtime() {
  __resetForTest();
  check(isOtlpExportActive() === false, "inactive before configure");
  // enqueue while inactive → no-op
  exportAlert({ ruleName: "ignored" });
  check(getOtlpExportStats().enqueued === 0, "enqueue is a no-op when inactive");

  const sent: any[] = [];
  __configureForTest({ batchMax: 3 });
  __setSenderForTest(async (p) => { sent.push(p); return true; });
  check(isOtlpExportActive() === true, "active after configure");

  // Two alerts stay buffered (below batchMax=3).
  exportAlert({ ruleName: "a", severity: "low" });
  exportAlert({ ruleName: "b", severity: "high" });
  check(getOtlpExportStats().queued === 2 && sent.length === 0, "buffered below batchMax", `q=${getOtlpExportStats().queued}`);

  // Third crosses batchMax → auto-flush delivers all three in one request.
  exportAlert({ ruleName: "c", severity: "critical" });
  await new Promise((r) => setTimeout(r, 20)); // let the async flush run
  check(sent.length === 1 && sent[0].resourceLogs[0].scopeLogs[0].logRecords.length === 3,
    "auto-flush at batchMax → one request, 3 records", `sent=${sent.length}`);
  const s1 = getOtlpExportStats();
  check(s1.delivered === 3 && s1.queued === 0, "delivered=3, queue drained", JSON.stringify(s1));

  // Delivery failure → dropped + counted, not retried into oblivion.
  __setSenderForTest(async () => false);
  exportAlert({ ruleName: "d" }); exportAlert({ ruleName: "e" }); exportAlert({ ruleName: "f" });
  await new Promise((r) => setTimeout(r, 20));
  const s2 = getOtlpExportStats();
  check(s2.droppedDelivery === 3 && s2.failures >= 1, "failed delivery drops + counts", JSON.stringify(s2));

  // A throwing sender is caught (best-effort, no crash).
  __setSenderForTest(async () => { throw new Error("boom"); });
  exportAlert({ ruleName: "g" });
  await flushOtlpExport();
  check(getOtlpExportStats().droppedDelivery === 4, "throwing sender caught + counted", JSON.stringify(getOtlpExportStats()));

  __resetForTest();
}

runtime().then(() => {
  console.log(`\notlp-exporter: ${pass} passed, ${fail} failed`);
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
