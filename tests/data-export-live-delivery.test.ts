/**
 * Data Export webhook + Splunk HEC LIVE delivery (backlog #226).
 *
 * The Data Export page let an admin configure webhook and Splunk-HEC drains, and
 * a "Test" button proved the endpoint was reachable — but nothing ever sent a real
 * event. Only `sendWebhookTest` / `sendHecTest` existed; no module outside
 * dataExportRoutes even read `data_export_webhooks` / `data_export_hec`. So a SOC
 * that wired a webhook or Splunk HEC believed detections were flowing and received
 * NOTHING, with a green test result to reassure them.
 *
 * Fix: both drain types now ride the SAME hardened delivery path as the OTLP
 * drains (bounded buffers, retry-with-backoff, restart-durable spool, metrics),
 * discriminated by `kind`. Only the payload shape and auth differ.
 *
 * Pinned here: the per-kind payload builders (JSON/CEF/LEEF/HEC incl. escaping),
 * the kind dispatch, and the invariant that matters most for the shared spool —
 * a webhook's signing secret is a CREDENTIAL and must never be written to disk.
 *
 * Run: npx tsx tests/data-export-live-delivery.test.ts   (no DB required)
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import {
  alertToExportEvent, alertsToWebhookPayload, alertsToHecPayload, alertToCef, alertToLeef,
  cefSeverity, buildExportPayload, exportAlert, flushOtlpExport, setOtlpDestinations,
  __setSenderForTest, __setSpoolForTest, __resetForTest,
  type OtlpDestination, type SpoolStore, type SpooledEntry,
} from "../server/otlpExporter";

let pass = 0, fail = 0; const fails: string[] = [];
const ok = (c: boolean, m: string, d = "") => { if (c) { pass++; console.log("  ✓ " + m); } else { fail++; fails.push(m + (d ? " — " + d : "")); console.log("  ✗ FAIL: " + m + (d ? " — " + d : "")); } };

const ALERT = {
  ruleId: "r-42", ruleName: "Brute force", severity: "critical",
  message: "5 failed logins", source: "auth", tenantId: "t1",
  timestamp: "2023-11-14T22:13:20.000Z",
};

async function main() {
  console.log("\n=== flat event shape (shared by webhook + HEC) ===");
  const ev = alertToExportEvent(ALERT);
  ok(ev.ruleName === "Brute force" && ev.severity === "critical" && ev.source === "auth", "carries rule/severity/source");
  ok(ev.timestamp === "2023-11-14T22:13:20.000Z", "preserves the alert timestamp");
  ok(alertToExportEvent({}).message === "ExSIEM detection", "falls back to a readable message");

  console.log("\n=== webhook JSON ===");
  const j = alertsToWebhookPayload([ALERT, ALERT], "json");
  ok(j.count === 2 && j.events.length === 2 && j.source === "exsiem", "batches events with a count");

  console.log("\n=== webhook CEF ===");
  ok(cefSeverity("critical") === 10 && cefSeverity("high") === 8 && cefSeverity("low") === 3 && cefSeverity("x") === 1,
    "severity maps onto CEF's 0–10 scale");
  const cef = alertToCef(ALERT);
  ok(cef.startsWith("CEF:0|ExSIEM|ExSIEM|1.0|r-42|Brute force|10|"), `well-formed CEF header (${cef.slice(0, 46)}…)`);
  ok(cef.includes("msg=5 failed logins"), "message rides in the extension");
  // A pipe in a header field, or an `=` in an extension value, would corrupt the record.
  const nastyCef = alertToCef({ ...ALERT, ruleName: "a|b", message: "k=v" });
  ok(nastyCef.includes("a\\|b"), `pipe escaped in the header (${nastyCef.split("|")[5]})`);
  ok(nastyCef.includes("msg=k\\=v"), "equals escaped in the extension value");
  const multiline = alertToCef({ ...ALERT, message: "line1\nline2" });
  ok(!multiline.includes("\n"), "newlines can't split a CEF record");
  ok(alertsToWebhookPayload([ALERT, ALERT], "cef").split("\n").length === 2, "CEF batch is newline-delimited records");

  console.log("\n=== webhook LEEF ===");
  const leef = alertToLeef(ALERT);
  ok(leef.startsWith("LEEF:1.0|ExSIEM|ExSIEM|1.0|r-42|"), `well-formed LEEF header (${leef.slice(0, 32)}…)`);
  ok(leef.includes("\t") && leef.includes("msg=5 failed logins"), "attributes are tab-delimited");
  ok(!alertToLeef({ ...ALERT, message: "a\tb" }).split("|")[5].split("\t").some((kv) => !kv.includes("=")),
    "a literal tab in a value can't fake a new attribute");

  console.log("\n=== Splunk HEC ===");
  const hec = alertsToHecPayload([ALERT, ALERT], "idx", "st");
  const lines = hec.split("\n");
  ok(lines.length === 2, "one JSON object per line");
  const first = JSON.parse(lines[0]);
  ok(first.index === "idx" && first.sourcetype === "st" && first.host === "exsiem", "routing metadata is set");
  ok(first.time === Math.floor(Date.parse(ALERT.timestamp) / 1000), "time is epoch SECONDS from the alert");
  ok(first.event.ruleName === "Brute force", "the detection rides in `event`");
  ok(!hec.trimStart().startsWith("["), "NOT a JSON array — HEC rejects arrays on /collector/event");

  console.log("\n=== kind dispatch ===");
  const base = { endpoint: "https://x.test", headers: {}, timeoutMs: 5000, minSeverityNumber: 0 };
  ok(!!buildExportPayload({ id: "a", ...base } as OtlpDestination, [ALERT]).resourceLogs,
    "no kind → OTLP (unchanged default)");
  ok(buildExportPayload({ id: "b", kind: "webhook", ...base } as OtlpDestination, [ALERT]).count === 1,
    "kind=webhook → JSON batch");
  ok(typeof buildExportPayload({ id: "c", kind: "webhook", webhookFormat: "cef", ...base } as OtlpDestination, [ALERT]) === "string",
    "kind=webhook + cef → text records");
  ok(typeof buildExportPayload({ id: "d", kind: "hec", ...base } as OtlpDestination, [ALERT]) === "string",
    "kind=hec → newline-delimited text");

  console.log("\n=== live fan-out: one detection reaches every drain kind ===");
  __resetForTest();
  const seen: Array<{ id: string; kind?: string }> = [];
  const drains: OtlpDestination[] = [
    { id: "otlp-1", kind: "otlp", tenantId: "t1", endpoint: "https://c.test/v1/logs", headers: {}, timeoutMs: 5000, minSeverityNumber: 0 },
    { id: "wh-1", kind: "webhook", webhookFormat: "cef", tenantId: "t1", endpoint: "https://w.test/hook", headers: {}, secret: "s3cr3t", timeoutMs: 5000, minSeverityNumber: 0 },
    { id: "hec-1", kind: "hec", tenantId: "t1", endpoint: "https://s.test/services/collector/event", headers: { Authorization: "Splunk tok" }, timeoutMs: 5000, minSeverityNumber: 0 },
  ];
  setOtlpDestinations("t1", drains);
  __setSenderForTest(async (_p, dest) => { seen.push({ id: dest.id, kind: dest.kind }); return true; });
  exportAlert(ALERT);
  await flushOtlpExport();
  ok(seen.length === 3, `one detection fanned out to all 3 drains (got ${seen.length})`);
  ok(["otlp-1", "wh-1", "hec-1"].every((id) => seen.some((s) => s.id === id)), "each drain kind received it", JSON.stringify(seen));

  console.log("\n=== the webhook signing secret is a credential: never spooled ===");
  __resetForTest();
  const stored: SpooledEntry[] = [];
  const store: SpoolStore = { append: (e) => stored.push(JSON.parse(JSON.stringify(e))), remove: () => {}, loadAll: () => [] };
  __setSpoolForTest(store);
  setOtlpDestinations("t1", [drains[1]]); // the webhook drain, secret "s3cr3t"
  __setSenderForTest(async () => false);  // force a retry → forces a spool write
  exportAlert(ALERT);
  await flushOtlpExport();
  ok(stored.length === 1, "the failed webhook batch was spooled");
  const blob = JSON.stringify(stored[0]);
  ok(!blob.includes("s3cr3t"), "the HMAC signing secret is NOT in the spooled record");
  ok(!("secret" in (stored[0].dest as any)) && !("headers" in (stored[0].dest as any)),
    "spooled dest carries no credentials at all", JSON.stringify(stored[0].dest));
  // Non-default format on purpose: a replayed batch must not silently switch
  // encoding back to JSON and hand a CEF-expecting collector the wrong bytes.
  ok((stored[0].dest as any).kind === "webhook" && (stored[0].dest as any).webhookFormat === "cef",
    "but it DOES keep the routing metadata needed to replay in the right format",
    JSON.stringify(stored[0].dest));
  __resetForTest();
}

main().then(() => {
  console.log(`\ndata-export-live-delivery: ${pass} passed, ${fail} failed`);
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
