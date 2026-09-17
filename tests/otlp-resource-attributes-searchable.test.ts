/**
 * OpenTelemetry resource attributes must be SEARCHABLE, not merely stored.
 *
 * The OTLP flatteners capture `resource.attributes` verbatim into
 * `rawPayload.resource` — as a FLAT map whose keys are the semantic-convention
 * names. Every semconv name contains dots:
 *
 *     {"service.name":"api","service.namespace":"acme","deployment.environment.name":"prod"}
 *
 * ExQL addresses JSONB by turning each `.` of an `rp.`/`np.` path into a path
 * separator (exqlEngine.ts, buildCondition / safeField):
 *
 *     rp.resource.service.namespace  →  raw_payload #>> '{resource,service,namespace}'
 *
 * which looks for a NESTED `service` object that does not exist — and the path
 * guard `/^[a-zA-Z0-9_,]+$/` rejects a literal dot, so the key cannot even be
 * expressed. Net effect: every OTel resource attribute was captured and
 * PERMANENTLY UNSEARCHABLE. No filtering by environment, Kubernetes namespace,
 * cloud account, or the service namespace semconv defines as "a namespace for
 * the service — e.g. team or product".
 *
 * `otelProjection()` mirrors the operationally-useful attributes into
 * `rawPayload.otel` under snake_case keys that contain no dots, so they are
 * addressable today (`rp.otel.service_namespace`) with NO change to the ExQL
 * grammar. The verbatim map is untouched, so nothing is lost or moved.
 *
 * Also covers `detectCollectorDistro()`: security_logs.source_agent_type has
 * carried a `bindplane` enum value all along and nothing ever set it — every
 * OTLP producer landed as the literal "otlp", so BindPlane-managed telemetry
 * was indistinguishable from an SDK writing direct.
 *
 * Pure: no DB, no network. Runs in the unit job.
 * Usage: npx tsx tests/otlp-resource-attributes-searchable.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
// Reverting the fix removes otelProjection/detectCollectorDistro entirely. Import
// the module dynamically and shim the missing exports with the OLD behaviour
// (no projection, no distro detection), so a revert reports WHICH property broke
// instead of dying on an undefined import.
const _mod: any = await import("../server/otlpIngest");
const { otlpLogsToEntries, otlpMetricsToEntries, otlpTracesToEntries } = _mod;
const otelProjection: (a: Record<string, any>) => Record<string, string> =
  _mod.otelProjection ?? (() => ({}));
const detectCollectorDistro: (a: Record<string, any>) => string | null =
  _mod.detectCollectorDistro ?? (() => null);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/** How ExQL turns an `rp.` path into a Postgres JSONB path. Copied from exqlEngine. */
function exqlJsonbPath(field: string): string | null {
  const rawPath = field.slice(3).replace(/\./g, ",");
  if (!/^[a-zA-Z0-9_,]+$/.test(rawPath)) return null;   // dots are rejected outright
  return rawPath;
}
/** Resolve a Postgres `#>>` path against a JS object, the way Postgres would. */
function resolveJsonbPath(obj: any, path: string): any {
  let cur = obj;
  for (const seg of path.split(",")) {
    if (cur == null || typeof cur !== "object") return undefined;
    cur = cur[seg];
  }
  return cur;
}

const RESOURCE = [
  { key: "service.name", value: { stringValue: "payments-api" } },
  { key: "service.namespace", value: { stringValue: "acme-corp" } },
  { key: "deployment.environment.name", value: { stringValue: "production" } },
  { key: "k8s.namespace.name", value: { stringValue: "prod-payments" } },
  { key: "cloud.account.id", value: { stringValue: "112233445566" } },
  { key: "telemetry.distro.name", value: { stringValue: "bindplane-otel-collector" } },
];
const LOGS = { resourceLogs: [{ resource: { attributes: RESOURCE },
  scopeLogs: [{ scope: { name: "auth" }, logRecords: [{ body: { stringValue: "failed login" } }] }] }] };

console.log("\n=== the defect: a dotted semconv key cannot be addressed at all ===");
{
  const entry = otlpLogsToEntries(LOGS)[0];
  const verbatim = entry.rawPayload.resource;
  ok(verbatim["service.namespace"] === "acme-corp",
    "the verbatim map still stores the attribute under its real, dotted semconv key");

  // What an analyst would naturally type.
  const path = exqlJsonbPath("rp.resource.service.namespace");
  ok(path === "resource,service,namespace", `ExQL flattens every dot to a separator (${path})`);
  ok(resolveJsonbPath(entry.rawPayload, path!) === undefined,
    "…so the query resolves to NULL — it looks for a nested `service` object that does not exist");

  // And the escape hatch does not exist either: a literal dot is rejected.
  ok(exqlJsonbPath("rp.resource.service_namespace_with.dot") !== null,
    "(sanity: the guard accepts ordinary paths)");
  const quoted = "rp.resource." + '"service.namespace"';
  ok(exqlJsonbPath(quoted) === null,
    "…and a quoted key is rejected by the path guard, so there is no way to express it");
}

console.log("\n=== the fix: a dot-free mirror that IS addressable ===");
{
  const entry = otlpLogsToEntries(LOGS)[0];
  const path = exqlJsonbPath("rp.otel.service_namespace");
  ok(path === "otel,service_namespace", "rp.otel.service_namespace is a legal ExQL path");
  ok(resolveJsonbPath(entry.rawPayload, path!) === "acme-corp",
    "…and it resolves to the real value (was: unreachable)");

  for (const [field, expected] of [
    ["otel,service_name", "payments-api"],
    ["otel,deployment_environment", "production"],
    ["otel,k8s_namespace", "prod-payments"],
    ["otel,cloud_account_id", "112233445566"],
  ] as const) {
    ok(resolveJsonbPath(entry.rawPayload, field) === expected, `${field} → ${expected}`);
  }
  ok(entry.rawPayload.resource["service.namespace"] === "acme-corp",
    "the verbatim map is untouched — the mirror adds, it does not move");
}

console.log("\n=== the mirror covers metrics and traces too, not just logs ===");
{
  const metrics = { resourceMetrics: [{ resource: { attributes: RESOURCE }, scopeMetrics: [{ scope: { name: "m" },
    metrics: [{ name: "auth.failures", sum: { dataPoints: [{ asInt: "3", timeUnixNano: "1700000000000000000" }] } }] }] }] };
  const traces = { resourceSpans: [{ resource: { attributes: RESOURCE }, scopeSpans: [{ scope: { name: "t" },
    spans: [{ name: "login", startTimeUnixNano: "1700000000000000000" }] }] }] };
  const m = otlpMetricsToEntries(metrics)[0];
  const t = otlpTracesToEntries(traces)[0];
  ok(m && resolveJsonbPath(m.rawPayload, "otel,service_namespace") === "acme-corp", "metrics carry the mirror");
  ok(t && resolveJsonbPath(t.rawPayload, "otel,service_namespace") === "acme-corp", "traces carry the mirror");
}

console.log("\n=== absent attributes stay absent ===");
{
  // A missing attribute must not become an empty string that looks like a real,
  // blank value — "environment is unset" and "environment is ''" are different.
  const bare = { resourceLogs: [{ resource: { attributes: [{ key: "service.name", value: { stringValue: "x" } }] },
    scopeLogs: [{ scope: { name: "s" }, logRecords: [{ body: { stringValue: "m" } }] }] }] };
  const e = otlpLogsToEntries(bare)[0];
  ok(e.rawPayload.otel?.service_name === "x", "a present attribute is mirrored");
  ok(!("service_namespace" in (e.rawPayload.otel ?? {})), "…and an absent one is simply not there");
  ok(!("deployment_environment" in (e.rawPayload.otel ?? {})), "…nor is an absent environment");

  // No resource attributes at all → no `otel` key, rather than an empty object.
  const none = { resourceLogs: [{ resource: { attributes: [] },
    scopeLogs: [{ scope: { name: "s" }, logRecords: [{ body: { stringValue: "m" } }] }] }] };
  ok(!("otel" in otlpLogsToEntries(none)[0].rawPayload), "a resource with no attributes adds no empty otel object");
}

console.log("\n=== the older deployment.environment spelling is accepted ===");
{
  // semconv renamed `deployment.environment` → `deployment.environment.name`;
  // both are in the wild, and a collector fleet is rarely uniform.
  ok(otelProjection({ "deployment.environment": "staging" }).deployment_environment === "staging",
    "the legacy attribute name still populates the field");
  ok(otelProjection({ "deployment.environment.name": "prod", "deployment.environment": "staging" })
      .deployment_environment === "prod",
    "…and the current name wins when both are present");
}

console.log("\n=== BindPlane telemetry is finally labelled as BindPlane ===");
{
  ok(detectCollectorDistro({ "telemetry.distro.name": "bindplane-otel-collector" }) === "bindplane",
    "the Bindplane distro is recognised from telemetry.distro.name");
  ok(detectCollectorDistro({ "telemetry.distro.name": "BDOT Collector" }) === "bindplane",
    "…by its other shipped name");
  ok(detectCollectorDistro({ "telemetry.sdk.name": "observiq-otel" }) === "bindplane",
    "…and from the SDK name when the distro attribute is absent");
  ok(detectCollectorDistro({}) === null,
    "an unknown producer returns null so the caller keeps 'otlp' rather than inventing a label");
  ok(detectCollectorDistro({ "telemetry.distro.name": "opentelemetry" }) === null,
    "…and a plain upstream collector is NOT mislabelled as BindPlane");

  // `bindplane` is a real value of the schema enum, not a new string.
  const schema = readFileSync(join(ROOT, "shared", "schema.ts"), "utf8");
  ok(/sourceAgentType: text\("source_agent_type", \{ enum: \[[^\]]*"bindplane"/.test(schema),
    "…and it is the enum value security_logs already declared");
}

console.log("\n=== the route labels the batch from the resource ===");
{
  const routes = readRouteSource();
  ok(/const distro = detectCollectorDistro\(firstResource\);/.test(routes),
    "the OTLP logs route reads the producing distro");
  ok(/processIngestedLogs\(withIp, tenantId, batchId, distro \?\? "otlp"\)/.test(routes),
    "…and falls back to 'otlp' when it cannot tell (never a guess)");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);
