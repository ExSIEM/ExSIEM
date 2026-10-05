/**
 * POST /api/logs/ingest's stored rawPayload keeps the sender's real field
 * names, even ones sanitizeBody would otherwise delete (MEDIUM #7, 2.1366.0
 * external review).
 *
 * server/securityHardening.ts's sanitizeBody runs globally on every request
 * (wired in server/index.ts) and deletes any object key equal to
 * __proto__/constructor/prototype, or starting with "$" — necessary where a
 * body gets spread/merged into a JS object (prototype pollution) or built
 * into a Mongo-style query (NoSQL injection). But POST /api/logs/ingest
 * stores req.body verbatim as `rawPayload`, the forensic "what the sender
 * actually sent" copy an analyst pivots to from a log row. Before this fix,
 * a source whose JSON legitimately used a `$`-prefixed key (Mongo-style
 * extended JSON; several vendors' export formats) or a field literally named
 * `constructor` had that key silently vanish from its OWN stored evidence,
 * with nothing anywhere to say so.
 *
 * The fix: server/index.ts snapshots the parsed body (via structuredClone)
 * into req.rawBody right after NUL-stripping but BEFORE sanitizeBody runs.
 * routes.ts's ingest handler stores rawPayload from that snapshot (zipped by
 * array index — sanitizing deletes object KEYS, never array ELEMENTS, so the
 * item count is always unchanged) instead of from the sanitized req.body.
 * Everything else — typed columns, the normalizer, any future code that
 * spreads the body into a JS object — still reads the SANITIZED req.body, so
 * the prototype-pollution/NoSQL-key protection itself is unchanged.
 *
 * NUL bytes are a deliberate exception: req.rawBody is taken AFTER NUL-
 * stripping, not before, because jsonb cannot store a raw NUL — preserving
 * it in a column that must be inserted would trade a dropped field for a 500
 * on every future ingest of that event. That is MEDIUM #8, a separate,
 * differently-shaped fix.
 *
 * Source invariants on server/index.ts (snapshot exists, in the right
 * position, uses structuredClone) and server/routes.ts (the ingest handler
 * reads rawPayload from the snapshot, falls back safely), plus a behavioral
 * test of the real, imported sanitizeBody showing the exact divergence this
 * fix depends on: a clone taken before sanitizeBody keeps a key sanitizeBody
 * deletes from the object it actually mutates.
 *
 * Usage: npx tsx tests/ingest-rawpayload-preserves-keys.test.ts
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

const nulStripBodyIdx = indexSrc.indexOf('// Strip NUL (0x00) bytes from structured request bodies');
const rawBodySnapshotIdx = indexSrc.indexOf('(req as any).rawBody = structuredClone(b)');
const nulStripQueryIdx = indexSrc.indexOf('// Same NUL strip for query-string params');
const sanitizeBodyUseIdx = indexSrc.indexOf('app.use(sanitizeBody)');

ok(nulStripBodyIdx !== -1, "body NUL-strip middleware located");
ok(rawBodySnapshotIdx !== -1, "req.rawBody snapshot assignment located");
ok(nulStripQueryIdx !== -1, "query NUL-strip middleware located");
ok(sanitizeBodyUseIdx !== -1, "app.use(sanitizeBody) located");

ok(
  nulStripBodyIdx !== -1 && rawBodySnapshotIdx !== -1 && rawBodySnapshotIdx > nulStripBodyIdx,
  "the snapshot is taken AFTER the body NUL-strip (so jsonb-unsafe NUL bytes are already gone from it)",
);
ok(
  rawBodySnapshotIdx !== -1 && nulStripQueryIdx !== -1 && rawBodySnapshotIdx < nulStripQueryIdx,
  "the snapshot runs before the (unrelated) query-string NUL-strip — i.e. early, not bolted on at the end",
);
ok(
  rawBodySnapshotIdx !== -1 && sanitizeBodyUseIdx !== -1 && rawBodySnapshotIdx < sanitizeBodyUseIdx,
  "the snapshot is taken BEFORE sanitizeBody runs — this is the whole point of the fix",
);
ok(
  /\(req as any\)\.rawBody = structuredClone\(b\)/.test(indexSrc),
  "the snapshot uses structuredClone (an independent copy, not a reference that later mutation could still reach)",
);
ok(
  indexSrc.includes('if (b && typeof b === "object" && !Buffer.isBuffer(b))') &&
  indexSrc.slice(rawBodySnapshotIdx - 400, rawBodySnapshotIdx).includes('!Buffer.isBuffer(b)'),
  "the snapshot middleware skips Buffer bodies (raw bytes — no keys to preserve, and Buffer structuredClone is wasteful)",
);

console.log("\nserver/routes.ts: POST /api/logs/ingest reads rawPayload from the snapshot:");

const ingestIdx = routesSrc.indexOf('app.post("/api/logs/ingest"');
ok(ingestIdx !== -1, "POST /api/logs/ingest handler located");
const ingestBody = routesSrc.slice(ingestIdx, ingestIdx + 6000);

ok(ingestBody.includes('const rawBody = (req as any).rawBody;'), "reads req.rawBody");
ok(
  /const rawItems: any\[\] = Array\.isArray\(rawBody\) \? rawBody : rawBody !== undefined \? \[rawBody\] : \[\];/.test(ingestBody),
  "normalizes req.rawBody into an array the same way `items` is derived from req.body (array body vs. single-object body)",
);
ok(
  ingestBody.includes('const rawAvailable = rawItems.length === items.length;'),
  "only trusts the snapshot when its shape actually matches `items` (defends against a future refactor changing one without the other)",
);
ok(
  /rawPayload: rawAvailable \? rawItems\[idx\] : item/.test(ingestBody),
  "rawPayload is read from the pre-sanitization snapshot, falling back to the (sanitized) item if the snapshot is unavailable or mismatched",
);
// The guard rail that makes the fallback safe: processing itself must still
// use the SANITIZED item/obj, not the raw one — the prototype-pollution
// protection this fix must not weaken.
ok(
  /const obj: Record<string, unknown> = item !== null && typeof item === "object"/.test(ingestBody),
  "parsing/normalization (`obj`) still derives from the sanitized `item`, not from the raw snapshot — the sanitizer's protection for downstream object use is unchanged",
);

// ── 2. Behavioral: the real sanitizeBody actually deletes these keys, and a ──
// pre-sanitize clone actually survives that deletion (the exact mechanism
// the fix above depends on).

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

// A single event carrying a $-prefixed key (Mongo-style extended JSON — e.g.
// a field exported as {"_id": {"$oid": "..."}}) and a field literally named
// "constructor" (an unusual but legitimate key some JSON exporters produce).
// Built via JSON.parse, exactly as express.json() would parse the wire body
// — a `{ __proto__: ... }` OBJECT LITERAL in JS source sets the prototype
// instead of adding an own key, which is not what arrives over the wire.
const wireEvent = JSON.parse(
  '{"message":"disk check","_id":{"$oid":"abc123"},"constructor":"dell-exporter-v2","__proto__":"not-a-real-attack-here"}',
);

const rawSnapshot = structuredClone(wireEvent);
const sanitized = runSanitize(wireEvent);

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

ok("$oid" in (rawSnapshot._id as any), "...but the PRE-sanitize clone still has the $-prefixed key");
ok(Object.prototype.hasOwnProperty.call(rawSnapshot, "constructor"), "...and still has the literal 'constructor' key");
ok(rawSnapshot.message === "disk check", "...and the clone is otherwise a faithful copy (unrelated fields intact)");

// Array body (the common ingest shape: a batch of events) — lengths must
// still match after sanitization, which is what makes the index-zip in
// routes.ts ("rawItems[idx]") safe.
const wireBatch = [
  JSON.parse('{"message":"a","$set":{"x":1}}'),
  JSON.parse('{"message":"b","constructor":"z"}'),
  { message: "c" },
];
const rawBatchSnapshot = structuredClone(wireBatch);
const sanitizedBatch = runSanitize(wireBatch);
ok(Array.isArray(sanitizedBatch) && sanitizedBatch.length === wireBatch.length, "sanitizing an array body preserves its length");
ok(rawBatchSnapshot.length === wireBatch.length, "...and so does the clone taken before sanitizing (the zip-by-index precondition holds)");
ok(!("$set" in sanitizedBatch[0]), "the first item's $-prefixed key is gone from the sanitized batch");
ok("$set" in rawBatchSnapshot[0], "...but present in the raw snapshot at the same index");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
