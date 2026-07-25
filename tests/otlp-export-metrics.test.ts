/**
 * OTLP detection-egress observability — exporter health on /metrics.
 *
 * The retry/spool durability work (2.529.0/2.539.0) produced stats
 * (delivered / droppedDelivery / droppedOverflow / retrying / retryScheduled /
 * spoolActive) but nothing exposed them for alerting. This verifies
 * `renderPrometheus()` emits the `exsiem_otlp_export_*` series and that the SLO
 * series `exsiem_otlp_export_dropped_total{reason="delivery"}` tracks the
 * exporter's real drop counter.
 *
 * Run: npx tsx tests/otlp-export-metrics.test.ts   (no DB required)
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

let pass = 0, fail = 0; const fails: string[] = [];
const check = (c: boolean, name: string, d = "") => { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } };

async function main() {
  const { renderPrometheus } = await import("../server/routes/metrics");
  const {
    exportAlert, flushOtlpExport, setOtlpDestinations,
    __configureEnvForTest, __setSenderForTest, __setRetryConfigForTest, __setNowForTest, __resetForTest,
  } = await import("../server/otlpExporter");

  // ── With no exporter configured, the series still exist (zeros) so alerts can bind ──
  __resetForTest();
  let out = renderPrometheus();
  check(/# TYPE exsiem_otlp_export_dropped_total counter/.test(out), "dropped_total series is declared");
  check(/exsiem_otlp_export_dropped_total\{reason="delivery"\} 0/.test(out), "delivery-drop starts at 0");
  check(/exsiem_otlp_export_active 0/.test(out), "export inactive when unconfigured");
  check(/exsiem_otlp_export_spool_active 0/.test(out), "spool inactive when unconfigured");

  // ── Drive a permanent delivery failure so a detection is dropped after retries ──
  __configureEnvForTest({ minSeverityNumber: 0 });
  let t = 0; __setNowForTest(() => t);
  __setRetryConfigForTest({ maxAttempts: 1, baseMs: 1000 });
  __setSenderForTest(async () => false); // collector permanently down
  exportAlert({ ruleName: "x", severity: "high" });
  await flushOtlpExport();           // initial send fails → retry #1 scheduled (due at 1000)
  t = 1000; await flushOtlpExport(); // retry #1 fails → attempts exhausted → dropped

  out = renderPrometheus();
  check(/exsiem_otlp_export_active 1/.test(out), "export active once a destination is configured");
  check(/exsiem_otlp_export_destinations 1/.test(out), "one destination reported");
  check(/exsiem_otlp_export_dropped_total\{reason="delivery"\} 1/.test(out), "SLO drop counter reflects the lost detection", out.match(/exsiem_otlp_export_dropped_total[^\n]*/g)?.join(" | "));
  check(/exsiem_otlp_export_retry_scheduled_total [12]/.test(out), "retry-scheduled counter is emitted");
  check(/exsiem_otlp_export_failures_total [12]/.test(out), "failures counter is emitted");
  check(/exsiem_otlp_export_retrying 0/.test(out), "retrying gauge back to 0 after exhaustion");

  __resetForTest();
}

main().then(() => {
  console.log(`\notlp-export-metrics: ${pass} passed, ${fail} failed`);
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
