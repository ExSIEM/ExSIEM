/**
 * POST /api/logs/ingest's stored rawPayload keeps the sender's real field
 * names AND any NUL byte it sent, even where sanitizeBody/the NUL-strip
 * middleware would otherwise delete them (MEDIUM #7 and #8, 2.1366.0
 * external review).
 *
 * Two global middleware in server/index.ts rewrite every JSON request body:
 *   - the NUL-strip pass deletes any U+0000 from string VALUES (jsonb can't
 *     store a raw NUL; an insert containing one 500s);
 *   - server/securityHardening.ts's sanitizeBody deletes any object KEY
 *     equal to __proto__/constructor/prototype, or starting with "$"
 *     (prototype pollution / NoSQL-injection keys).
 * Both are correct for most routes — a body that gets spread into a JS
 * object, or built into a query, must not carry those. But POST
 * /api/logs/ingest stores req.body verbatim as `rawPayload`, the forensic
 * "what the sender actually sent" copy an analyst pivots to from a log row.
 * Before this fix, a source whose JSON legitimately used a `$`-prefixed key
 * (Mongo-style extended JSON; several vendors' export formats), a field
 * literally named `constructor`, or that happened to contain a NUL byte
 * (which can itself be forensically interesting — e.g. a crafted filename or
 * header) had that key or byte silently vanish from its OWN stored evidence,
 * with nothing anywhere to say so.
 *
 * The fix: server/index.ts snapshots the parsed body into req.rawBody right
 * after the body parsers run and BEFORE either mutating pass — via
 * structuredClone, so later reassignment or in-place mutation of req.body
 * can never reach it. A NUL still cannot survive into req.rawBody as a
 * literal byte (the same jsonb constraint applies to it too), so the
 * snapshot ENCODES any NUL it finds as the visible six-character text
 * "\u0000" instead of deleting it — the record keeps showing a NUL was
 * present, and where, rather than silently becoming a shorter string.
 * routes.ts's ingest handler stores rawPayload from that snapshot (zipped by
 * array index — neither mutating pass ever changes the element count, only
 * object keys/string contents) instead of from the fully-processed req.body.
 * Everything else — typed columns, the normalizer, any future code that
 * spreads the body into a JS object — still reads the processed req.body, so
 * neither existing protection changes.
 *
 * Source invariants on server/index.ts (snapshot exists, runs first, uses
 * structuredClone + NUL-encoding) and server/routes.ts (the ingest handler
 * reads rawPayload from the snapshot, falls back safely), plus a behavioral
 * test of the real, imported sanitizeBody and an equivalent NUL-strip
 * re-implementation, showing the exact divergence this fix depends on: a
 * clone/encode taken before either pass keeps what that pass would have
 * deleted from the object it actually mutates.
 *
 * Usage: npx tsx tests/ingest-rawpayload-preserves-evidence.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── 1. Source invariants ─────────────────────────────────────────────────────

const indexSrc = readFileSync(join(__dirname, "..", "server", "index.ts"), "utf8");
const routesSrc = readFileSync(join(__dirname, "..", "server", "routes.ts"), "utf8");

console.log("server/index.ts: req.rawBody snapshot exists and is correctly positioned:");

const defaultJsonParserIdx = indexSrc.indexOf('app.use(express.json({ limit: "1mb" }));');
const rawBodySnapshotIdx = indexSrc.indexOf('(req as any).rawBody = encodeNul(structuredClone(b), 0);');
const nulStripBodyIdx = indexSrc.indexOf('// Strip NUL (0x00) bytes from structured request bodies');
const nulStripQueryIdx = indexSrc.indexOf('// Same NUL strip for query-string params');
const sanitizeBodyUseIdx = indexSrc.indexOf('app.use(sanitizeBody)');

ok(defaultJsonParserIdx !== -1, "default express.json() body parser located");
ok(rawBodySnapshotIdx !== -1, "req.rawBody snapshot assignment located");
ok(nulStripBodyIdx !== -1, "body NUL-strip middleware located");
ok(nulStripQueryIdx !== -1, "query NUL-strip middleware located");
ok(sanitizeBodyUseIdx !== -1, "app.use(sanitizeBody) located");

ok(
  defaultJsonParserIdx !== -1 && rawBodySnapshotIdx !== -1 && rawBodySnapshotIdx > defaultJsonParserIdx,
  "the snapshot runs after the body is parsed (there is a req.body to snapshot)",
);
ok(
  rawBodySnapshotIdx !== -1 && nulStripBodyIdx !== -1 && rawBodySnapshotIdx < nulStripBodyIdx,
  "the snapshot is taken BEFORE the body NUL-strip — so a NUL the strip would delete is still visible to it",
);
ok(
  rawBodySnapshotIdx !== -1 && nulStripQueryIdx !== -1 && rawBodySnapshotIdx < nulStripQueryIdx,
  "...and before the (unrelated) query-string NUL-strip, i.e. early — not bolted on at the end",
);
ok(
  rawBodySnapshotIdx !== -1 && sanitizeBodyUseIdx !== -1 && rawBodySnapshotIdx < sanitizeBodyUseIdx,
  "the snapshot is taken BEFORE sanitizeBody runs — this is the whole point of the MEDIUM #7 half of the fix",
);
ok(
  /const encodeNul = \(v: any, depth: number\): any => \{/.test(indexSrc) &&
  /v\.includes\("\\u0000"\) \? v\.replace\(\/\\u0000\/g, "\\\\u0000"\) : v/.test(indexSrc),
  "the snapshot encodes a literal NUL as the visible text \\u0000 instead of deleting it (MEDIUM #8 half of the fix)",
);
ok(
  /\(req as any\)\.rawBody = encodeNul\(structuredClone\(b\), 0\);/.test(indexSrc),
  "the snapshot clones (structuredClone — independent of later mutation) THEN encodes, in that order",
);
ok(
  indexSrc.slice(Math.max(0, rawBodySnapshotIdx - 1200), rawBodySnapshotIdx).includes('!Buffer.isBuffer(b)'),
  "the snapshot middleware skips Buffer bodies (raw bytes — no keys/strings to preserve, and Buffer structuredClone is wasteful)",
);

console.log("\nserver/routes.ts: POST /api/logs/ingest reads rawPayload from the snapshot:");

const ingestIdx = routesSrc.indexOf('app.post("/api/logs/ingest"');
ok(ingestIdx !== -1, "POST /api/logs/ingest handler located");
// The whole handler — up to the next route registration — rather than a fixed
// character window that silently stops covering the code as the handler grows.
const nextRoute = routesSrc.slice(ingestIdx + 10).search(/\n\s*app\.(?:get|post|put|patch|delete|use)\(/);
const ingestBody = routesSrc.slice(ingestIdx, nextRoute === -1 ? undefined : ingestIdx + 10 + nextRoute);

ok(ingestBody.includes('const rawBody = (req as any).rawBody;'), "reads req.rawBody");
ok(
  /const rawItems: any\[\] = ndjsonRaw \?\? \(rawBody !== undefined \? ingestItems\(rawBody\) : \[\]\);/.test(ingestBody) && /const items = ndjsonItems \?\? ingestItems\(body\);/.test(ingestBody),
  "normalizes req.rawBody into an array the same way `items` is derived from req.body (both through ingestItems: array, single record, or a logs/events/records envelope); an NDJSON body's evidence and items both come from its per-line decode",
);
// NDJSON (audit 110 ING-04) arrives as TEXT, so neither index.ts pass touches
// it: the route must take both halves from decodeNdjsonIngest, never the raw
// parsed lines as `items`.
ok(
  /const nd = decodeNdjsonIngest\(body\);/.test(ingestBody) && /ndjsonItems = nd\.items;/.test(ingestBody) && /ndjsonRaw = nd\.rawItems;/.test(ingestBody),
  "an NDJSON body is processed from the sanitized per-line items and stores the as-sent lines as evidence",
);
ok(
  ingestBody.includes('const rawAvailable = rawItems.length === items.length;'),
  "only trusts the snapshot when its shape actually matches `items` (defends against a future refactor changing one without the other)",
);
ok(
  /rawPayload: rawAvailable \? rawItems\[idx\] : item/.test(ingestBody),
  "rawPayload is read from the pre-mutation snapshot, falling back to the (fully processed) item if the snapshot is unavailable or mismatched",
);
// The guard rail that makes the fallback safe: processing itself must still
// use the SANITIZED/NUL-stripped item/obj, not the raw one — neither existing
// protection this fix must weaken.
ok(
  /const obj: Record<string, unknown> = item !== null && typeof item === "object"/.test(ingestBody),
  "parsing/normalization (`obj`) still derives from the processed `item`, not from the raw snapshot — both protections for downstream use are unchanged",
);

// ── 2. Behavioral: the real sanitizeBody / an equivalent NUL-strip actually ──
// mutate the object they're given; a clone+encode taken BEFORE either runs
// does not see either mutation (the exact mechanism the fix depends on).

console.log("\nBehavioral: the real sanitizeBody mutates req.body; a prior structuredClone does not see it:");

process.env.DATABASE_URL ??= "postgresql://placeholder@127.0.0.1:1/placeholder";
if (!process.env.SESSION_SECRET) {
  const { randomBytes } = await import("node:crypto");
  process.env.SESSION_SECRET = randomBytes(48).toString("hex");
}
const { sanitizeBody } = await import("../server/securityHardening");

function runSanitize(body: any): any {
  const req: any = { body };
  sanitizeBody(req, {} as any, () => {});
  return req.body;
}

// The exact encodeNul function, reproduced here to test the MECHANISM
// independently of the wiring already pinned by the source invariants above
// (same pattern tests/ingest-nul-strip.test.ts uses for the sibling strip).
function encodeNul(v: any, depth: number): any {
  if (depth > 64) return v;
  if (typeof v === "string") return v.includes("\u0000") ? v.replace(/\u0000/g, "\\u0000") : v;
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = encodeNul(v[i], depth + 1); return v; }
  if (v && typeof v === "object") { for (const k of Object.keys(v)) v[k] = encodeNul(v[k], depth + 1); return v; }
  return v;
}
function stripNul(v: any, depth: number): any {
  if (depth > 64) return v;
  if (typeof v === "string") return v.includes("\u0000") ? v.replace(/\u0000/g, "") : v;
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = stripNul(v[i], depth + 1); return v; }
  if (v && typeof v === "object") { for (const k of Object.keys(v)) v[k] = stripNul(v[k], depth + 1); return v; }
  return v;
}

// A single event carrying a $-prefixed key (Mongo-style extended JSON — e.g.
// a field exported as {"_id": {"$oid": "..."}}), a field literally named
// "constructor" (an unusual but legitimate key some JSON exporters produce),
// and a NUL byte embedded in a filename-like field. Built via JSON.parse,
// exactly as express.json() would parse the wire body — a
// `{ __proto__: ... }` OBJECT LITERAL in JS source sets the prototype instead
// of adding an own key, which is not what arrives over the wire; a literal
// \0 inside a JSON string, likewise, is only reachable via JSON.parse here.
const wireEvent = JSON.parse(
  '{"message":"disk check","_id":{"$oid":"abc123"},"constructor":"dell-exporter-v2","__proto__":"not-a-real-attack-here","file":"report\\u0000.pdf"}',
);

const rawSnapshot = encodeNul(structuredClone(wireEvent), 0);
const sanitized = runSanitize(structuredClone(wireEvent));
const nulStripped = stripNul(structuredClone(wireEvent), 0);

ok(
  "$oid" in (sanitized._id ?? {}) === false,
  "sanitizeBody really does delete a $-prefixed key from the object it mutates (confirms the premise, not vacuous)",
);
ok(!("constructor" in sanitized) || sanitized.constructor === Object.prototype.constructor,
  "sanitizeBody really does delete an own 'constructor' key from the object it mutates",
);
ok(!("__proto__" in sanitized) || Object.getPrototypeOf(sanitized) !== wireEvent,
  "sanitizeBody really does delete an own '__proto__' key from the object it mutates",
);
ok(!nulStripped.file.includes("\u0000"), "the NUL-strip really does delete the NUL byte from the value it mutates (confirms the premise, not vacuous)");
ok(nulStripped.file === "report.pdf", "...leaving no trace a NUL was ever there");

ok("$oid" in (rawSnapshot._id as any), "...but the snapshot still has the $-prefixed key");
ok(Object.prototype.hasOwnProperty.call(rawSnapshot, "constructor"), "...and still has the literal 'constructor' key");
ok(!rawSnapshot.file.includes("\u0000"), "...and the snapshot's NUL is encoded, not a literal byte (jsonb-safe to store)");
ok(rawSnapshot.file === "report\\u0000.pdf", "...specifically as the visible six-character text \\u0000, so the record shows a NUL was present and where");
ok(rawSnapshot.message === "disk check", "...and the snapshot is otherwise a faithful copy (unrelated fields intact)");

// Array body (the common ingest shape: a batch of events) — lengths must
// still match after either pass, which is what makes the index-zip in
// routes.ts ("rawItems[idx]") safe.
const wireBatch = [
  JSON.parse('{"message":"a","$set":{"x":1}}'),
  JSON.parse('{"message":"b\\u0000x","constructor":"z"}'),
  { message: "c" },
];
const rawBatchSnapshot = wireBatch.map((e) => encodeNul(structuredClone(e), 0));
const sanitizedBatch = runSanitize(structuredClone(wireBatch));
const nulStrippedBatch = wireBatch.map((e) => stripNul(structuredClone(e), 0));
ok(Array.isArray(sanitizedBatch) && sanitizedBatch.length === wireBatch.length, "sanitizing an array body preserves its length");
ok(rawBatchSnapshot.length === wireBatch.length, "...and so does the snapshot taken before either pass (the zip-by-index precondition holds)");
ok(!("$set" in sanitizedBatch[0]), "the first item's $-prefixed key is gone from the sanitized batch");
ok("$set" in rawBatchSnapshot[0], "...but present in the snapshot at the same index");
ok(!nulStrippedBatch[1].message.includes("\u0000"), "the second item's NUL is gone from the NUL-stripped batch");
ok(rawBatchSnapshot[1].message === "b\\u0000x", "...but encoded (not deleted) in the snapshot at the same index");

// NDJSON — the same two halves, per line, from the route's own decoder.
console.log("\nBehavioral: an NDJSON body gets the same two protections, per line:");
{
  const { decodeNdjsonIngest } = await import("../server/lib/ndjsonIngest");
  const nd = decodeNdjsonIngest([
    '{"message":"a","$where":"1==1","__proto__":{"polluted":true}}',
    '{"message":"b\\u0000x","constructor":"z"}',
    "not json at all",
  ].join("\n"));
  const it0: any = nd.items[0], raw0: any = nd.rawItems[0];
  ok(nd.items.length === 3 && nd.rawItems.length === 3 && nd.malformedLines === 1, "three lines → three items and three evidence copies, one malformed");
  ok(!("$where" in it0) && !Object.prototype.hasOwnProperty.call(it0, "__proto__") && (it0 as any).polluted === undefined,
    "processing never sees an NDJSON line's $-prefixed or __proto__ key (as sanitizeBody does for JSON)");
  ok(!Object.prototype.hasOwnProperty.call(nd.items[1] as any, "constructor"), "…nor its 'constructor' key");
  ok(raw0.$where === "1==1" && Object.prototype.hasOwnProperty.call(raw0, "__proto__") && Object.getPrototypeOf(raw0) === Object.prototype,
    "…while the stored evidence keeps both keys, as own data (no prototype re-pointed)");
  ok((nd.rawItems[1] as any).message === "b\\u0000x", "an NDJSON NUL escape is stored as the visible text \\u0000, not lost");
  ok((nd.rawItems[2] as any).message === "not json at all" && (nd.rawItems[2] as any).ndjsonMalformed === true, "a non-JSON line is kept as its text");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
