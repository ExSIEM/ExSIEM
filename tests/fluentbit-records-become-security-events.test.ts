/** ExSIEM — release regression test. */
/**
 * A Fluent Bit forwarder's records must become security events.
 *
 * `POST /api/fluentbit/logs/:agentId` is advertised beside Beats and the generic
 * HTTP route as a forwarder target. Until 2026-11-01 it stored the body as an
 * uploaded file for the AI / rule file analysis and did nothing else: the
 * system-wide check posted a useradd line carrying a marker, was answered 201
 * "Fluent Bit logs processed successfully", and never found the marker in
 * search. Nothing a Fluent Bit `http` output sent was ever a security log.
 *
 * Two halves:
 *   1. server/fluentbitIngest.ts turns every body shape the Fluent Bit http
 *      output produces (json array, json_lines, json_stream, a bare line) into
 *      IngestableLog rows — message from `log`/`message`/`msg`, time from the
 *      epoch-seconds `date` key or an ISO string, never an Invalid Date.
 *   2. The route hands those rows to processIngestedLogs — the gate → writer
 *      path Beats and the generic route use — before it answers, and the answer
 *      carries the ingest accounting (recordsReceived, accepted, policyDropped,
 *      backpressureDropped) so a forwarder operator can see what landed.
 *
 * Shown to fail: with the processIngestedLogs call removed from the route the
 * wiring pins go red; with the mapper returning nothing for an array the shape
 * pins go red.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fluentbitRecordsToLogs, parseFluentbitBody } from "../server/fluentbitIngest";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}

console.log("\n── 1. Every Fluent Bit http-output body shape becomes IngestableLog rows ──");
{
  const t = 1761000000.123; // epoch seconds with Fluent Bit's fractional part
  const arr = JSON.stringify([
    { date: t, log: "Nov  1 21:00:00 host1 useradd[1107]: new user: name=svc, UID=1107 MARKER-A", host: "host1" },
    { date: t + 1, log: "Nov  1 21:00:01 host1 sshd[2]: Accepted publickey for ops from 10.0.0.9 port 1 ssh2 MARKER-B", host: "host1", level: "warning" },
  ]);
  const logs = fluentbitRecordsToLogs(Buffer.from(arr), "203.0.113.5");
  ok(logs.length === 2, `format json (array): 2 records → ${logs.length} rows`);
  ok(logs[0]?.message.includes("MARKER-A") && logs[1]?.message.includes("MARKER-B"), "…the tail-input `log` line is the message");
  ok(logs[0]?.timestamp.getTime() === Math.round(t * 1000), `…the epoch-seconds \`date\` key is the timestamp (${logs[0]?.timestamp.toISOString()})`);
  ok(logs[0]?.source === "host1" && logs[0]?.posterIp === "203.0.113.5", "…`host` is the source and the poster's IP rides along");
  ok(logs[0]?.level === "info" && logs[1]?.level === "warn", "…a record without a level is info; `warning` maps to warn");
  ok(logs[0]?.rawPayload?.log && logs[0]?.category === "fluentbit", "…the record is kept as rawPayload and the category defaults to fluentbit");

  const lines = `{"date":${t},"message":"line one","tag":"kube.var.log"}\n{"date":${t},"msg":"line two"}\n`;
  const fromLines = fluentbitRecordsToLogs(lines);
  ok(fromLines.length === 2 && fromLines[0]?.message === "line one" && fromLines[1]?.message === "line two",
    "format json_lines (NDJSON): one row per line, `message` and `msg` both accepted");
  ok(fromLines[0]?.category === "kube.var.log", "…the Fluent Bit `tag` becomes the category");

  const stream = `{"date":"${new Date(1761000000000).toISOString()}","log":"s1"}{"date":${t},"log":"s2"}`;
  const fromStream = fluentbitRecordsToLogs(stream);
  ok(fromStream.length === 2 && fromStream[0]?.message === "s1" && fromStream[1]?.message === "s2", "format json_stream (concatenated documents): both rows");
  ok(fromStream[0]?.timestamp.getTime() === 1761000000000, "…an ISO-8601 `date` (json_date_format iso8601) parses");

  const bare = fluentbitRecordsToLogs("plain text that is not JSON MARKER-C");
  ok(bare.length === 1 && bare[0]?.message.includes("MARKER-C"), "a non-JSON body is one record whose message is the text");

  const structured = fluentbitRecordsToLogs(JSON.stringify({ date: "not a date", user: "ops", source_ip: "10.1.1.1", k: "v" }));
  ok(structured[0]?.message === JSON.stringify({ date: "not a date", user: "ops", source_ip: "10.1.1.1", k: "v" }),
    "a record without log/message/msg is stored as its JSON text, not dropped");
  ok(!Number.isNaN(structured[0]?.timestamp.getTime()) && Math.abs(Date.now() - structured[0]!.timestamp.getTime()) < 10_000,
    "…an unparseable date falls back to now, never an Invalid Date (which RangeError-throws at the insert)");
  ok(structured[0]?.user === "ops" && structured[0]?.sourceIp === "10.1.1.1", "…`user` and `source_ip` are lifted into the structured columns");

  ok(parseFluentbitBody("").length === 0 && parseFluentbitBody(Buffer.alloc(0)).length === 0, "an empty body is no records (the route 400s it before this)");
  const long = fluentbitRecordsToLogs(JSON.stringify({ log: "x".repeat(40_000) }));
  ok(long[0]!.message.length < 40_000 && long[0]!.message.endsWith("…[truncated]"), "an oversized line is truncated the way Beats truncates");
}

console.log("\n── 2. The route feeds those rows to the shared ingest path before it answers ──");
{
  const here = dirname(fileURLToPath(import.meta.url));
  const src = readFileSync(join(here, "..", "server", "routes.ts"), "utf8");
  const start = src.indexOf('app.post("/api/fluentbit/logs/:agentId"');
  ok(start > 0, "the Fluent Bit route exists in server/routes.ts");
  const end = src.indexOf("\n  app.", start + 10);
  const route = src.slice(start, end > start ? end : undefined).replace(/^\s*\/\/.*$/gm, "");
  ok(/import \{ fluentbitRecordsToLogs(?:, FluentbitRecordBudgetError)? \} from "\.\/fluentbitIngest";/.test(src), "routes.ts imports the mapper");
  ok(/logs = fluentbitRecordsToLogs\(logData, req\.ip\);/.test(route), "the route maps the body with the poster's IP");
  const ingestAt = route.search(/const ingest = await processIngestedLogs\(logs, tenant\.id, randomUUID\(\), "fluentbit"\);/);
  ok(ingestAt > 0, "…and awaits processIngestedLogs(rows, tenant, batch, \"fluentbit\") — the Beats / generic-route path");
  const respondAt = route.search(/res\.status\(201\)\.json\(\{/);
  ok(respondAt > ingestAt, "…before it answers 201, so the answer means the rows were handed to the pipeline");
  ok(/recordsReceived: logs\.length,/.test(route) && /accepted: ingest\.accepted, policyDropped: ingest\.policyDropped, backpressureDropped: ingest\.backpressureDropped,/.test(route),
    "…and the answer carries recordsReceived, accepted, policyDropped and backpressureDropped");
  ok(/await performFluentbitLogProcessing\(uploadedFile, tenant, logData\);/.test(route), "the uploaded-file analysis still runs on the same payload");
}

console.log(`\n${failed ? "❌" : "✅"} fluentbit-records-become-security-events: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
