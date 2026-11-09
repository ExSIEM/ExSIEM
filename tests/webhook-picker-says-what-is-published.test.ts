/**
 * The webhook event picker says which events are published.
 *
 * WHAT WAS WRONG. Data Export's Add Webhook dialog offered four events; the
 * live detection tap publishes one (alert.created). A webhook subscribed only
 * to the other three was skipped by the server with a warning in its log and
 * nothing on the page — a configured, tested-green webhook that never received
 * an event, with no hint why.
 *
 * WHAT THIS PINS. shared/dataExportEvents.ts is the one truth for both sides:
 * the server's "is this drain served by the tap" decision and the page's
 * picker read the same module. The picker marks the unpublished events, the
 * dialog warns when the selection would receive nothing, and the webhook table
 * marks such a row. Every picker id is one the API accepts.
 *
 * Run: npx tsx tests/webhook-picker-says-what-is-published.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { DETECTION_EVENT, UNWIRED_EVENTS, webhookIsWired } from "../shared/dataExportEvents";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the predicate: what the server's tap serves ===");
ok(webhookIsWired([]), "an empty selection receives everything the tap publishes");
ok(webhookIsWired([DETECTION_EVENT]), "the detection event alone is served");
ok(webhookIsWired(["offense.created", DETECTION_EVENT]), "…and so is a selection that includes it");
ok(webhookIsWired(["all"]) && webhookIsWired(["alert"]), "the REST API's broader names count as the detection event");
ok(!webhookIsWired(["offense.created"]), "offense.created alone receives nothing");
ok(!webhookIsWired(["log.critical", "log.warning"]), "the two log events alone receive nothing");
for (const ev of UNWIRED_EVENTS) ok(!webhookIsWired([ev]), `${ev} is unwired`);
ok(!UNWIRED_EVENTS.has(DETECTION_EVENT), "the detection event is not in the unwired set");

console.log("\n=== 2. the server decides with the shared predicate ===");
const server = read("server/dataExportRoutes.ts");
ok(/import \{ DETECTION_EVENT, webhookIsWired \} from "@shared\/dataExportEvents";/.test(server), "dataExportRoutes imports the shared module");
ok(/const wired = webhookIsWired\(events\);/.test(server), "…and the drain's wired decision is the shared predicate");
ok(!/const UNWIRED_EVENTS = new Set\(/.test(server) && !/const DETECTION_EVENT = /.test(server), "…with no private copy of the event names left in the server");
ok(/which have no live tap yet/.test(server) && /it will receive nothing/.test(server), "the once-per-drain server warning is still there");

console.log("\n=== 3. the page offers what the API accepts, and says what is published ===");
const page = read("client/src/pages/data-export.tsx");
const pickerBlock = page.match(/const AVAILABLE_EVENTS = \[([\s\S]*?)\];/)?.[1] ?? "";
const pickerIds = [...pickerBlock.matchAll(/id: "([^"]+)"/g)].map((m) => m[1]);
ok(pickerIds.length >= 4 && pickerIds.includes(DETECTION_EVENT), `the picker offers ${pickerIds.length} events including the detection event  [${pickerIds.join(", ")}]`);
for (const ev of UNWIRED_EVENTS) ok(pickerIds.includes(ev), `the unwired ${ev} is a picker option (so the caveat is about a real choice)`);
const validSets = [...server.matchAll(/const VALID_EVENTS(?:_PUT)? = new Set\(\[([\s\S]*?)\]\);/g)].map((m) => [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]));
ok(validSets.length === 2, `the create and update routes each whitelist events  [${validSets.length} sets]`);
for (const ids of validSets) for (const id of pickerIds) ok(ids.includes(id), `the API accepts picker id ${id}`);
ok(/import \{ DETECTION_EVENT, UNWIRED_EVENTS, webhookIsWired \} from "@shared\/dataExportEvents";/.test(page), "the page imports the shared module");
ok(/\{UNWIRED_EVENTS\.has\(ev\.id\) && <span className="[^"]*">\(not published yet\)<\/span>\}/.test(page), "the picker marks each unpublished event");
ok(/\{events\.length > 0 && !webhookIsWired\(events\) && \(\s*<p className="[^"]*" data-testid="webhook-events-unwired">\s*This webhook would receive nothing: only \{PUBLISHED_LABEL\} is published today\./.test(page), "the dialog warns when the selection would receive nothing");
ok(/\{!webhookIsWired\(Array\.isArray\(wh\.events\) \? wh\.events : \[\]\) && \(\s*<Badge variant="destructive"[^>]*data-testid="webhook-receives-nothing">\s*receives nothing/.test(page), "…and the webhook table marks a row that receives nothing");
ok(/Leave all unchecked to receive every published event\./.test(page), "the helper text says 'every published event', not 'every event'");
ok(/webhook event picker says which events are published today/.test(read("README.md")), "README says so");

console.log(`\n${"═".repeat(60)}\n  webhook-picker-says-what-is-published: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
