/** ExSIEM — release regression test. */
/**
 * Normalising a record indexes its keys once, and answers exactly as before.
 *
 * WHERE THIS CAME FROM. After the parser fixes of 2026-11-16, normalising a
 * parsed line (server/logNormalizer.ts) cost more than parsing it: about 45 µs
 * against 12–18. One normalize asked some 750 times whether the record has a
 * given key — every spelling of every field — of a record with ten to thirty
 * keys, and each "no" was a property lookup (plus a split() for the ~150 dotted
 * spellings). doNormalize now stamps the record's keys into a small table
 * first; a spelling whose slot is empty is answered without touching the
 * record. Measured on the bundled server, same machine: 45 → 17 µs per line.
 *
 * A stamped slot means "possibly present" and the real lookup still decides,
 * so the index can only save time — unless it is wrong about absence. That is
 * what this test is for.
 *
 * WHAT IT HOLDS.
 *   1. Over the whole parser corpus, both doors (a parsed line, and a JSON
 *      record handed to normalizeLog) give byte-identical output with the
 *      index on and with it off.
 *   2. With the index on, a normalize makes a fraction of the lookups.
 *   3. Dotted spellings still resolve both ways: a literal `host.name` key and
 *      a nested `host: { name }`.
 *   4. The index does not outlive the normalize that built it: a key added to
 *      the same object afterwards is seen.
 *   5. No field spelling is the name of an Object.prototype member (the plain
 *      lookup would have read the prototype for it; the index would not).
 *
 * Run: npx tsx tests/normalize-indexes-record-keys-once.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseLogLine } from "../server/logParsers";
import { normalizeLog, normalizeParsedLine, resolveBareQuery, _setRecordKeyIndexForTest, _recordKeyLookupsForTest } from "../server/logNormalizer";
import { EXNORM_INGEST, EXNORM_PASSTHROUGH_FIELDS } from "../shared/exnorm";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};

// The corpus: every string in tests/fixtures/parser-corpus that could be a log line.
const dir = path.join(ROOT, "tests/fixtures/parser-corpus");
const lines: string[] = [];
const grab = (v: unknown): void => {
  if (typeof v === "string") { if (v.length > 8) lines.push(v); }
  else if (Array.isArray(v)) v.forEach(grab);
  else if (v && typeof v === "object") Object.values(v).forEach(grab);
};
for (const f of fs.readdirSync(dir)) if (f.endsWith(".json")) grab(JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")));
check("the corpus was read", lines.length > 5000, `${lines.length} strings`);

// 1 — same output, index on and off, through both doors
type Parsed = Parameters<typeof normalizeParsedLine>[0];
const parsedLines: Array<[Parsed, string]> = [];
const records: Record<string, unknown>[] = [];
for (const l of lines) {
  const p = parseLogLine(l);
  if (p) parsedLines.push([p as Parsed, l]);
  if (l.startsWith("{")) { try { const o = JSON.parse(l); if (o && typeof o === "object" && !Array.isArray(o)) records.push(o); } catch { /* not JSON */ } }
}
const runAll = (): string[] => {
  const out: string[] = [];
  for (const [p, l] of parsedLines) out.push(JSON.stringify(normalizeParsedLine(p, undefined, l) ?? null));
  for (const r of records) out.push(JSON.stringify(normalizeLog(structuredClone(r)).normalizedPayload));
  return out;
};
_setRecordKeyIndexForTest(false);
_recordKeyLookupsForTest(true);
const plain = runAll();
const plainLookups = _recordKeyLookupsForTest(true);
_setRecordKeyIndexForTest(true);
const indexed = runAll();
const indexedLookups = _recordKeyLookupsForTest(true);
let differ = -1;
for (let i = 0; i < plain.length; i++) if (plain[i] !== indexed[i]) { differ = i; break; }
check(`${parsedLines.length} parsed lines and ${records.length} JSON records normalise identically with the index on and off`,
  plain.length === indexed.length && plain.length > 5000 && differ === -1,
  differ >= 0 ? `first difference at #${differ}: ${plain[differ].slice(0, 160)} ≠ ${indexed[differ].slice(0, 160)}` : `${plain.length} outputs`);

// 2 — and it actually skips
check("with the index off, nothing is skipped", plainLookups.skipped === 0 && plainLookups.made > 0, JSON.stringify(plainLookups));
const share = indexedLookups.made / (indexedLookups.made + indexedLookups.skipped);
check(`with the index on, at most a tenth of the lookups touch the record (${(share * 100).toFixed(1)}%)`, indexedLookups.skipped > 0 && share <= 0.1, JSON.stringify(indexedLookups));
check("on or off, the same number of questions is asked", plainLookups.made === indexedLookups.made + indexedLookups.skipped,
  `${plainLookups.made} vs ${indexedLookups.made + indexedLookups.skipped}`);

// 3 — dotted spellings, both shapes
const flatRec = normalizeLog({ "host.name": "web01", "source.ip": "10.0.0.5", message: "x" }).normalizedPayload as { host?: { name?: string }; source?: { ip?: string } };
check("a literal dotted key is read", flatRec.host?.name === "web01" && flatRec.source?.ip === "10.0.0.5", JSON.stringify(flatRec));
const nestedRec = normalizeLog({ host: { name: "web02" }, source: { ip: "10.0.0.6" }, message: "x" }).normalizedPayload as { host?: { name?: string }; source?: { ip?: string } };
check("a nested key is read", nestedRec.host?.name === "web02" && nestedRec.source?.ip === "10.0.0.6", JSON.stringify(nestedRec));

// 4 — the index dies with the normalize
const live: Record<string, unknown> = { message: "x" };
const first = normalizeLog(live).normalizedPayload as { source?: { ip?: string } };
live.src_ip = "10.9.8.7";
const second = normalizeLog(live).normalizedPayload as { source?: { ip?: string } };
check("a key added after a normalize is seen by the next one", first.source?.ip === undefined && second.source?.ip === "10.9.8.7", JSON.stringify(second));
// …and by a reader outside any normalize: resolveBareQuery takes the same object.
const later: Record<string, unknown> = { message: "x" };
normalizeLog(later);
later.query = "select 1 from t";
later.dns = { question: { name: "example.com" } };
const bare = resolveBareQuery(later);
check("a reader outside a normalize is not answered from a finished normalize's index", bare.dns === undefined && bare.statement === undefined, JSON.stringify(bare));
const src = fs.readFileSync(path.join(ROOT, "server/logNormalizer.ts"), "utf8");
check("doNormalize clears the index on the way out, error or not", /try \{ return doNormalizeIndexed\(rawIn, opts\); \} finally \{ _indexedRecord = null; \}/.test(src));

// 5 — no spelling names a prototype member
const protoNames = new Set(Object.getOwnPropertyNames(Object.prototype));
const spellings = [...Object.values(EXNORM_INGEST).flat(), ...EXNORM_PASSTHROUGH_FIELDS.map((f) => f.name)];
const onProto = spellings.filter((s) => protoNames.has(s.split(".")[0]));
check(`none of ${spellings.length} field spellings names an Object.prototype member`, spellings.length > 500 && onProto.length === 0, onProto.join(", "));

console.log(`\n${failed === 0 ? "✅" : "❌"} normalize-indexes-record-keys-once: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
