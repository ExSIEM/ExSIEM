/**
 * OpenTelemetry (OTLP/HTTP JSON) logs → ExSIEM normalized entries. Unit test for
 * the pure transform that backs the /v1/logs ingest endpoint.
 *
 * Usage: npx tsx tests/otlp-ingest.test.ts   (no DB required)
 */
import { otlpLogsToEntries, severityToLevel, attrsToObject, countOtlpLogRecords } from "../server/otlpIngest";

let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

// A representative OTLP/HTTP JSON logs payload (proto-JSON camelCase form).
const payload = {
  resourceLogs: [
    {
      resource: { attributes: [
        { key: "service.name", value: { stringValue: "checkout-api" } },
        { key: "host.name", value: { stringValue: "web-1" } },
      ] },
      scopeLogs: [
        {
          scope: { name: "express", version: "4.18" },
          logRecords: [
            {
              timeUnixNano: "1700000000000000000",
              severityNumber: 17, severityText: "ERROR",
              body: { stringValue: "payment gateway timeout" },
              attributes: [
                { key: "client.address", value: { stringValue: "203.0.113.7" } },
                { key: "user.name", value: { stringValue: "alice" } },
                { key: "http.status_code", value: { intValue: "504" } },
              ],
              traceId: "abc123", spanId: "def456",
            },
            {
              timeUnixNano: "1700000001000000000",
              severityNumber: 9, severityText: "INFO",
              body: { stringValue: "request handled" },
              attributes: [],
            },
          ],
        },
      ],
    },
  ],
};

// 1. severity number → level mapping
check(severityToLevel(21) === "error", "severity 21 (FATAL) → error");
check(severityToLevel(17) === "error", "severity 17 (ERROR) → error");
check(severityToLevel(13) === "warn", "severity 13 (WARN) → warn");
check(severityToLevel(9) === "info", "severity 9 (INFO) → info");
check(severityToLevel(5) === "debug", "severity 5 (DEBUG) → debug");
check(severityToLevel(0, "Warning") === "warn", "no number → falls back to severityText");

// 2. attribute extraction (incl. intValue as string)
const o = attrsToObject([{ key: "a", value: { stringValue: "x" } }, { key: "n", value: { intValue: "42" } }, { key: "b", value: { boolValue: true } }]);
check(o.a === "x" && o.n === 42 && o.b === true, "attrsToObject extracts string/int/bool", JSON.stringify(o));

// 3. count helper
check(countOtlpLogRecords(payload) === 2, "countOtlpLogRecords = 2");

// 4. full transform
const entries = otlpLogsToEntries(payload);
check(entries.length === 2, "transform yields 2 entries", `got ${entries.length}`);
const e0 = entries[0];
check(e0.source === "checkout-api", "source ← resource service.name", e0?.source);
check(e0.level === "error", "level ← severityNumber 17", e0?.level);
check(e0.message === "payment gateway timeout", "message ← body.stringValue", e0?.message);
check(e0.category === "express", "category ← scope.name", e0?.category);
check(e0.sourceIp === "203.0.113.7", "sourceIp ← client.address attr", e0?.sourceIp);
check(e0.user === "alice", "user ← user.name attr", e0?.user);
check(e0.timestamp instanceof Date && e0.timestamp.getTime() === 1700000000000, "timestamp ← timeUnixNano (ns→ms)", String(e0?.timestamp?.getTime()));
check(e0.rawPayload?.traceId === "abc123" && e0.rawPayload?.attributes?.["http.status_code"] === 504, "rawPayload keeps trace + attrs");
check(entries[1].level === "info" && entries[1].source === "checkout-api", "2nd record inherits resource source, INFO level");

// 5. snake_case tolerance (some encoders) + missing timestamp
const snake = { resource_logs: [{ resource: { attributes: [{ key: "service.name", value: { stringValue: "svc2" } }] },
  scope_logs: [{ log_records: [{ severity_text: "WARN", body: { stringValue: "hi" } }] }] }] };
const se = otlpLogsToEntries(snake);
check(se.length === 1 && se[0].source === "svc2" && se[0].level === "warn", "snake_case payload supported", JSON.stringify(se[0]));
check(se[0].timestamp instanceof Date, "missing timestamp → now()");

// 6. empty / malformed inputs don't throw
check(otlpLogsToEntries({}).length === 0, "empty body → 0 entries");
check(otlpLogsToEntries(null).length === 0, "null body → 0 entries");
check(otlpLogsToEntries({ resourceLogs: [{}] }).length === 0, "resourceLogs without scopeLogs → 0");

console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  OTLP ingest: ${pass} passed, ${fail} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
process.exit(fail > 0 ? 1 : 0);
