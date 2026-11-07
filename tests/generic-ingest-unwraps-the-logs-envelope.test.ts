/** ExSIEM — release regression test. */
/**
 * `POST /api/logs/ingest` must read the records out of an envelope.
 *
 * The route documents a bare JSON array, but the shape most senders reach for
 * first is the one ExSIEM's own agent endpoint uses: `{ "logs": [ … ] }`
 * (Vector and Splunk-style shippers send `events`, Kinesis-style ones
 * `records`). Until 2026-11-01 the route took that envelope as ONE record
 * whose message was the whole body as text — the kv-generic parser claimed
 * it, scored it 0, and the gate dropped it as noise while the route answered
 * 200 with `accepted: 0, policyDropped: 1, retryAdvised: false`. The sender
 * saw "working"; nothing ever landed; and the system-wide check of that day
 * spent an hour proving the gate itself was fine.
 *
 * Pins:
 *   1. ingestItems (server/lib/pushIngestRow.ts): a bare array is itself, a
 *      single record is one item, and a `logs` / `events` / `records` array
 *      inside an object is the record list. An object whose `logs` is not an
 *      array is still one record, so a log that happens to have a `logs`
 *      field is not torn apart.
 *   2. The route uses it for both the sanitized items and the raw-body
 *      snapshot, so the per-record rawPayload zip still lines up.
 *
 * Shown to fail: with ingestItems returning `[body]` for every object, the
 * envelope cases go red; with the route back on `Array.isArray(body) ? body :
 * [body]`, the wiring pins go red.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ENVELOPE_KEYS, ingestItems } from "../server/lib/pushIngestRow";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}

console.log("\n── 1. ingestItems: array, single record, envelope ──");
{
  const a = { message: "one" };
  const b = { message: "two" };
  ok(ingestItems([a, b]).length === 2 && ingestItems([a, b])[0] === a, "a bare array is the record list, same objects");
  ok(ingestItems(a).length === 1 && ingestItems(a)[0] === a, "a single record is one item");
  ok(ingestItems({ logs: [a, b] }).length === 2 && ingestItems({ logs: [a, b] })[1] === b, "{ logs: [...] } — the agent endpoint's envelope — is the record list");
  ok(ingestItems({ events: [a] }).length === 1 && ingestItems({ events: [a] })[0] === a, "{ events: [...] } is the record list");
  ok(ingestItems({ records: [a, b, a] }).length === 3, "{ records: [...] } is the record list");
  ok(JSON.stringify([...ENVELOPE_KEYS]) === JSON.stringify(["logs", "events", "records"]), "…and those are the only envelope keys (no guessing at arbitrary arrays)");
  const notEnvelope = { message: "a log about logs", logs: "rotated 3 files" };
  ok(ingestItems(notEnvelope).length === 1 && ingestItems(notEnvelope)[0] === notEnvelope, "an object whose `logs` is not an array is one record, not an envelope");
  const empty = { logs: [] };
  ok(ingestItems(empty).length === 0, "an empty envelope is zero records (the route then reports total 0, not one noise drop)");
  ok(ingestItems("a bare syslog line").length === 1 && ingestItems("a bare syslog line")[0] === "a bare syslog line", "a string body is one item");
  ok(ingestItems(null).length === 1 && ingestItems(undefined).length === 1, "null / undefined stay one item, for the route's own handling");
}

console.log("\n── 2. The route reads records through it, raw snapshot included ──");
{
  const here = dirname(fileURLToPath(import.meta.url));
  const src = readFileSync(join(here, "..", "server", "routes.ts"), "utf8");
  const start = src.indexOf('app.post("/api/logs/ingest"');
  ok(start > 0, "the generic ingest route exists in server/routes.ts");
  const end = src.indexOf("\n  app.", start + 10);
  const route = src.slice(start, end > start ? end : undefined).replace(/^\s*\/\/.*$/gm, "");
  ok(/import \{[^}]*\bingestItems\b[^}]*\} from '\.\/lib\/pushIngestRow';/.test(src), "routes.ts imports ingestItems from the shared row contract");
  // An NDJSON body (audit 110 ING-04) is one record per line and has its own
  // per-line decode; every other JSON body goes through ingestItems.
  ok(/const items = ndjsonItems \?\? ingestItems\(body\);/.test(route), "the sanitized body goes through ingestItems");
  ok(/const rawItems: any\[\] = ndjsonRaw \?\? \(rawBody !== undefined \? ingestItems\(rawBody\) : \[\]\);/.test(route), "…and so does the raw-body snapshot, so rawPayload zips by index");
  ok(!/Array\.isArray\(body\) \? body : \[body\]/.test(route), "the old one-record fallback is gone from the route");
}

console.log(`\n${failed ? "❌" : "✅"} generic-ingest-unwraps-the-logs-envelope: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
