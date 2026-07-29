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
  markDrainKindsLoaded, getOtlpExportStats, __loadSpoolForTest,
  __setSenderForTest, __setSpoolForTest, __setNowForTest, __setRetryConfigForTest, __resetForTest,
  type OtlpDestination, type SpoolStore, type SpooledEntry,
} from "../server/otlpExporter";
import { BRAND_PRODUCT, BRAND_VENDOR } from "../shared/brand";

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
  // CEF header is `CEF:Version|Device Vendor|Device Product|Device Version|…`.
  // Assert the vendor/product SPLIT, not two copies of one literal — both fields
  // used to carry the product name.
  const cefFields = cef.split("|");
  ok(cefFields[0] === "CEF:0" && cefFields[1] === BRAND_VENDOR && cefFields[2] === BRAND_PRODUCT,
    `CEF names the vendor company then the product (${cefFields.slice(0, 3).join("|")})`);
  ok(BRAND_VENDOR !== BRAND_PRODUCT, "…and those are genuinely two different names");
  ok(cef.startsWith(`CEF:0|${BRAND_VENDOR}|${BRAND_PRODUCT}|1.0|r-42|Brute force|10|`),
    `well-formed CEF header (${cef.slice(0, 46)}…)`);
  ok(cef.includes("msg=5 failed logins"), "message rides in the extension");
  ok(cef.includes("rt=1700000000000"), "rt= is epoch MILLISECONDS (CEF spec), not ISO text");
  // A pipe in a header field, or an `=` in an extension value, would corrupt the record.
  const nastyCef = alertToCef({ ...ALERT, ruleName: "a|b", message: "k=v" });
  ok(nastyCef.includes("a\\|b"), `pipe escaped in the header (${nastyCef.split("|")[5]})`);
  ok(nastyCef.includes("msg=k\\=v"), "equals escaped in the extension value");
  const multiline = alertToCef({ ...ALERT, message: "line1\nline2" });
  ok(!multiline.includes("\n"), "newlines can't split a CEF record");
  ok(alertsToWebhookPayload([ALERT, ALERT], "cef").split("\n").length === 2, "CEF batch is newline-delimited records");

  console.log("\n=== webhook LEEF ===");
  const leef = alertToLeef(ALERT);
  const leefFields = leef.split("|");
  ok(leefFields[1] === BRAND_VENDOR && leefFields[2] === BRAND_PRODUCT,
    `LEEF names the vendor company then the product (${leefFields.slice(0, 3).join("|")})`);
  ok(leef.startsWith(`LEEF:1.0|${BRAND_VENDOR}|${BRAND_PRODUCT}|1.0|r-42|`),
    `well-formed LEEF header (${leef.slice(0, 32)}…)`);
  ok(leef.includes("\t") && leef.includes("msg=5 failed logins"), "attributes are tab-delimited");
  ok(leef.includes("devTimeFormat="), "devTime's format is declared so QRadar can parse it");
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

  console.log("\n=== boot race: a replayed batch is DEFERRED, not orphan-dropped, until its kind loads ===");
  // The spool replays synchronously at startup; DB drains arrive >=2s later. In
  // that window a replayed batch's destination can't be resolved — dropping it
  // there (and deleting its spool file) destroys exactly what the restart-durable
  // spool exists to preserve.
  __resetForTest();
  let t = 10_000; __setNowForTest(() => t);
  __setRetryConfigForTest({ maxAttempts: 5, baseMs: 1000 });
  const removed: string[] = [];
  const replayEntry: SpooledEntry = {
    spoolId: "5-0",
    dest: { id: "wh-9", kind: "webhook", tenantId: "t1", endpoint: "https://w.test/h", timeoutMs: 5000, minSeverityNumber: 0, webhookFormat: "json" } as any,
    alerts: [ALERT], attempts: 1, nextAt: 0, // backoff elapsed during the downtime
  };
  __setSpoolForTest({ append: () => {}, remove: (id) => removed.push(id), loadAll: () => [replayEntry] });
  __loadSpoolForTest();
  ok(getOtlpExportStats().retrying === 1, "spool replayed the pending batch");
  __setSenderForTest(async () => true);
  await flushOtlpExport(); // due, but the webhook drain table hasn't loaded yet
  let ds = getOtlpExportStats();
  ok(ds.retrying === 1 && ds.droppedDelivery === 0 && removed.length === 0,
    "cache-cold flush DEFERS the batch (kept in queue, spool file kept, no drop)", JSON.stringify(ds));

  // The drain table loads and the drain exists → the deferred batch delivers.
  setOtlpDestinations("t1", [{ id: "wh-9", kind: "webhook", tenantId: "t1", endpoint: "https://w.test/h", headers: {}, secret: "sh", timeoutMs: 5000, minSeverityNumber: 0, webhookFormat: "json" }]);
  markDrainKindsLoaded(["webhook"]);
  t += 2_000;
  await flushOtlpExport();
  ds = getOtlpExportStats();
  ok(ds.retrying === 0 && ds.delivered === 1 && ds.droppedDelivery === 0,
    "once the kind is loaded and the drain exists, the replayed batch DELIVERS", JSON.stringify(ds));

  // And only a WARM cache may orphan-drop: kind loaded + drain genuinely absent.
  __resetForTest();
  t = 10_000; __setNowForTest(() => t);
  __setRetryConfigForTest({ maxAttempts: 5, baseMs: 1000 });
  removed.length = 0;
  __setSpoolForTest({ append: () => {}, remove: (id) => removed.push(id), loadAll: () => [replayEntry] });
  __loadSpoolForTest();
  markDrainKindsLoaded(["webhook"]); // table read fine — the drain row is just gone
  await flushOtlpExport();
  ds = getOtlpExportStats();
  ok(ds.retrying === 0 && ds.droppedDelivery === 1 && removed.includes("5-0"),
    "with the kind warm and the drain removed, the batch drops and the spool file is cleaned", JSON.stringify(ds));

  console.log("\n=== retries send the payload the destination's KIND expects ===");
  // The first attempt dispatches on kind (buildExportPayload); the retry path
  // used to hardcode the OTLP envelope — so a HEC batch that failed once
  // retried with a body Splunk rejects on every attempt until it burned out,
  // and a CEF webhook got OTLP JSON with a *valid* HMAC over the wrong bytes.
  __resetForTest();
  t = 10_000; __setNowForTest(() => t);
  __setRetryConfigForTest({ maxAttempts: 5, baseMs: 1000 });
  const hecDrain: OtlpDestination = { id: "hec-2", kind: "hec", tenantId: "t1", endpoint: "https://s.test/services/collector/event", headers: { Authorization: "Splunk tok" }, hecIndex: "idx", hecSourceType: "st", timeoutMs: 5000, minSeverityNumber: 0 };
  setOtlpDestinations("t1", [hecDrain]);
  markDrainKindsLoaded(["hec"]);
  const payloads: any[] = [];
  let failFirst = true;
  __setSenderForTest(async (p) => { payloads.push(p); if (failFirst) { failFirst = false; return false; } return true; });
  exportAlert(ALERT);
  await flushOtlpExport();          // attempt 1: fails
  t += 5_000;
  await flushOtlpExport();          // retry: must be HEC-shaped
  ok(payloads.length === 2, `one initial send + one retry (got ${payloads.length})`);
  ok(typeof payloads[1] === "string" && payloads[1].includes('"sourcetype":"st"'),
    "the RETRY body is newline-delimited HEC text, not an OTLP envelope", String(payloads[1]).slice(0, 80));
  ok(!(typeof payloads[1] === "object" && payloads[1]?.resourceLogs), "no resourceLogs envelope on the retry");

  console.log("\n=== retries go to the drain's CURRENT endpoint (not the one captured at failure) ===");
  __resetForTest();
  t = 10_000; __setNowForTest(() => t);
  __setRetryConfigForTest({ maxAttempts: 5, baseMs: 1000 });
  const endpoints: string[] = [];
  let failOnce = true;
  __setSenderForTest(async (_p, dest) => { endpoints.push(dest.endpoint); if (failOnce) { failOnce = false; return false; } return true; });
  setOtlpDestinations("t1", [{ ...drains[1] }]); // webhook at https://w.test/hook
  markDrainKindsLoaded(["webhook"]);
  exportAlert(ALERT);
  await flushOtlpExport();          // fails against the old endpoint
  // Operator moves the drain off the old host before the retry fires.
  setOtlpDestinations("t1", [{ ...drains[1], endpoint: "https://w2.test/hook" }]);
  t += 5_000;
  await flushOtlpExport();
  ok(endpoints.length === 2 && endpoints[0] === "https://w.test/hook" && endpoints[1] === "https://w2.test/hook",
    "the retry POSTs to the rotated endpoint", JSON.stringify(endpoints));

  console.log("\n=== bounded deferral: a never-loading kind parks to the spool instead of pinning memory ===");
  __resetForTest();
  t = 10_000; __setNowForTest(() => t);
  __setRetryConfigForTest({ maxAttempts: 5, baseMs: 1000, deferMaxMs: 4_000 });
  removed.length = 0;
  __setSpoolForTest({ append: () => {}, remove: (id) => removed.push(id), loadAll: () => [{ ...replayEntry, alerts: [ALERT] }] });
  __loadSpoolForTest();
  __setSenderForTest(async () => true);
  await flushOtlpExport();          // defer 1 (cache cold, inside the window)
  ok(getOtlpExportStats().retrying === 1, "still deferring inside the window");
  t += 10_000;                      // past deferMaxMs
  await flushOtlpExport();
  ds = getOtlpExportStats();
  ok(ds.retrying === 0 && removed.length === 0 && ds.droppedDelivery === 0,
    "past the window the batch is EVICTED from memory but its spool file is KEPT for the next restart (not counted dropped)",
    JSON.stringify(ds));
  __resetForTest();
}

main().then(() => {
  console.log(`\ndata-export-live-delivery: ${pass} passed, ${fail} failed`);
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
