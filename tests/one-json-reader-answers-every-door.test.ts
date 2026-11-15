/**
 * A record's fields must not depend on which door into the generic JSON
 * fallback it came through.
 *
 * There were three, and only one of them led to the reader that had been
 * maintained:
 *
 *   1. the generic-only FAST PATH near the top of parseJSON, which skips the
 *      dispatch chain when every top-level key is a universal log field,
 *   2. the END OF THE CHAIN, where a record no vendor parser claimed lands,
 *   3. the CATCH, which salvages a record whose vendor parser threw.
 *
 * Doors 1 and 3 called a copy in pack18-pingone.ts whose comment said it
 * "mirrors the inline fallback at the bottom of parseJSON; shared so the
 * fast-path and the after-chain path produce identical results". Door 2 grew
 * for release after release — nested and case-variant peer addresses, the
 * actor, `application`, the destination, port, protocol, action, fifteen
 * message spellings, the severity fallback — and the copy kept reading two IP
 * spellings and no user.
 *
 * Measured by sending each record twice, once as-is and once with one unclaimed
 * key added so it had to take the long way round: 6 of 7 shapes answered
 * differently. The two worst are level, a REQUIRED column — an ECS record
 * stating `log.level: "error"` arrived as `info`, below every alerting
 * threshold, and that shape is Filebeat's default, three keys wide.
 *
 * No corpus line satisfies the fast path's trigger (0 of 1,225 top-level JSON
 * objects), which is why no corpus gate saw the drift. This one does not read
 * the corpus: it sends each shape through both doors and compares.
 *
 * WHAT THIS PINS
 *   1. One reader exists. Two copies is the defect, not a detail of it.
 *   2. All three doors call it.
 *   3. Door 1 and door 2 return the same fields for the same record — and the
 *      right ones, so the gate cannot pass by both doors breaking equally.
 *   4. The reader the catch salvages through keeps what that path's comment
 *      promises: source, level, message, addresses AND user.
 *
 * Usage: npx tsx tests/one-json-reader-answers-every-door.test.ts
 */
import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const { parseLogLine } = await import("../server/logParsers");
const { parseJSON, _jsonChainRunsForTest } = await import("../server/parsers/jsonDispatch");
const { _GENERIC_JSON_KEYS, _buildGenericJsonResult } =
  await import("../server/parsers/jsonGenericFallback");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\none json reader answers every door\n");

// ── 1. There is exactly one generic reader ───────────────────────────────────
// Ground truth rather than a pinned copy: the generic result is the only place
// in the parser library that stamps `parserUsed: "json"`, so counting that
// literal counts the readers. A second one appearing — a new fast path, a new
// salvage, a copy made "temporarily" — is the defect returning, and it fails
// here before it can drift.
{
  const dir = join(ROOT, "server", "parsers");
  const files = ["server/logParsers.ts",
    ...readdirSync(dir).filter((f) => f.endsWith(".ts")).map((f) => `server/parsers/${f}`)];
  const emitters = files.filter((f) => /parserUsed:\s*"json",/.test(read(f)));
  ok(emitters.length === 1 && emitters[0] === "server/parsers/jsonGenericFallback.ts",
    `1: exactly one module builds the generic JSON result (${emitters.join(", ") || "none"})`);

  const src = read("server/parsers/jsonGenericFallback.ts");
  ok((src.match(/export function _buildGenericJsonResult\(/g) || []).length === 1,
    "1: it exports one _buildGenericJsonResult");
}

// ── 2. All three doors call that one reader ──────────────────────────────────
// The fast path and the chain end are exercised behaviourally in section 3; the
// catch cannot be reached from a corpus line (the type-fuzz invariant in
// security-regression asserts nothing reaches it), so its door is pinned here
// at the call site and its reader exercised directly in section 5.
{
  const d = read("server/parsers/jsonDispatch.ts");
  const calls = (d.match(/_buildGenericJsonResult\(obj, line\)/g) || []).length;
  ok(calls === 3, `2: all three doors in parseJSON call the shared reader (${calls} call sites)`);
  ok(/try \{ return _buildGenericJsonResult\(obj, line\); \} catch/.test(d),
    "2: the salvage door calls it too");
  // The fast path's whole justification is that it is indistinguishable from
  // the long way round, so it must not carry a reader of its own.
  ok(!/_objKeys\.every\(k => _GENERIC_JSON_KEYS\.has\(k\)\)\) \{\s*\n\s*return \{/.test(d),
    "2: the fast path returns the shared reader's result, not an object literal of its own");
}

// ── 3. The two reachable doors answer the same, and answer correctly ─────────
// Each shape goes in twice: as-is, which satisfies the fast path's trigger, and
// with one key no parser claims added, which pushes it down the whole dispatch
// chain to the other door. `expect` is asserted as well as the agreement, so
// the section cannot pass by both doors losing the same field.
const COLS = ["source", "level", "category", "message", "sourceIp", "destinationIp",
  "port", "protocol", "action", "user", "application", "hostname"] as const;
type Expect = Partial<Record<(typeof COLS)[number], string | number>>;

const SHAPES: Array<[string, Record<string, unknown>, Expect]> = [
  ["Filebeat's ECS default — level under log.level",
   { "@timestamp": "2026-02-01T10:00:00Z", log: { level: "error" }, message: "auth backend unreachable" },
   { level: "error", message: "auth backend unreachable" }],
  ["syslog-ng's ECS shape — log.syslog.severity.name",
   { "@timestamp": "2026-02-01T10:00:00Z", log: { syslog: { severity: { name: "warning" } } }, message: "queue depth high" },
   { level: "warn" }],
  ["the syslog severity CODE, which runs the other way",
   { "@timestamp": "2026-02-01T10:00:00Z", log: { syslog: { severity: { code: 2 } } }, message: "raid degraded" },
   { level: "error" }],
  ["`app` names the producing program",
   { timestamp: "2026-02-01T10:00:00Z", app: "nginx", message: "upstream timed out", level: "warn" },
   { application: "nginx", level: "warn" }],
  ["`application` names it under its own name",
   { timestamp: "2026-02-01T10:00:00Z", application: "sshd", message: "session opened", level: "info" },
   { application: "sshd" }],
  ["a `fields` envelope carrying the peer and the actor",
   { timestamp: "2026-02-01T10:00:00Z", message: "login", fields: { src_ip: "198.51.100.22", user: "alice" } },
   { sourceIp: "198.51.100.22", user: "alice" }],
  ["a `log` envelope carrying the peer and the actor",
   { timestamp: "2026-02-01T10:00:00Z", message: "login", log: { src_ip: "198.51.100.23", user: "bob" } },
   { sourceIp: "198.51.100.23", user: "bob" }],
  // Two shapes that always agreed, kept so a future narrowing cannot pass by
  // dropping the ones that used to fail.
  ["a plain level and message",
   { timestamp: "2026-02-01T10:00:00Z", level: "warn", message: "disk 85% full" },
   { level: "warn", message: "disk 85% full" }],
  ["a host and a house category",
   { timestamp: "2026-02-01T10:00:00Z", host: "web-07", category: "network", message: "link flap" },
   { hostname: "web-07", category: "network", source: "web-07" }],
];

function pick(r: any): Record<string, unknown> {
  const o: Record<string, unknown> = {};
  for (const c of COLS) if (r && r[c] !== undefined && r[c] !== null) o[c] = r[c];
  return o;
}

for (const [name, obj, expect] of SHAPES) {
  const keys = Object.keys(obj);
  // The trigger, read from the source of truth rather than restated: if a
  // probe stopped satisfying it, the "fast" half would quietly become a second
  // trip down the chain and the comparison would compare nothing.
  ok(keys.length > 0 && keys.length <= 6 && keys.every((k) => _GENERIC_JSON_KEYS.has(k)),
    `3: ${name} — satisfies the fast path's trigger, so the comparison is real`);

  const viaFastPath = pick(parseLogLine(JSON.stringify(obj)));
  const viaChain = pick(parseLogLine(JSON.stringify({ ...obj, unclaimed_marker_zz: 1 })));
  ok(JSON.stringify(viaFastPath) === JSON.stringify(viaChain),
    `3: ${name} — both doors answer the same\n      fast : ${JSON.stringify(viaFastPath)}\n      chain: ${JSON.stringify(viaChain)}`);

  for (const [k, v] of Object.entries(expect)) {
    ok((viaFastPath as any)[k] === v,
      `3: ${name} — ${k} = ${JSON.stringify(v)} through the fast path (got ${JSON.stringify((viaFastPath as any)[k])})`);
  }
}

// ── 4. The fast path is still a shortcut, and section 3 really used it ───────
// It exists for speed, and this change put a much bigger reader behind it — so
// pin that it still skips the chain. This also underwrites section 3: if the
// fast path stopped firing, both halves of every comparison there would be the
// same trip down the chain and the agreement assertions would compare nothing.
//
// This used to be a timing RATIO (the same record through each door, 2.2–2.4x
// apart with the fast path live). Once the chain was key-gated and cut into
// parts (tests/json-dispatch-is-key-gated.test.ts) an unclaimed record went
// down it almost as cheaply as it skipped it — 1.4–1.5x, on the threshold — so
// the ratio no longer told the two apart. The dispatcher now counts the
// documents that enter the chain, and this reads the count: exact, and it does
// not depend on how busy the machine is.
{
  const direct = JSON.stringify({ timestamp: "2026-02-01T10:00:00Z", level: "info", message: "x" });
  const chained = JSON.stringify({ timestamp: "2026-02-01T10:00:00Z", level: "info", message: "x", unclaimed_marker_zz: 1 });
  const entered = (s: string) => { const before = _jsonChainRunsForTest(); for (let i = 0; i < 50; i++) parseJSON(s); return _jsonChainRunsForTest() - before; };
  const viaFast = entered(direct), viaChain = entered(chained);
  ok(viaFast === 0 && viaChain === 50,
    `4: the fast path skips the dispatch chain — 50 universal-field records entered it ${viaFast} times, 50 with one extra key entered it ${viaChain} times`);
}

// ── 5. The salvage reader keeps what the salvage path promises ───────────────
// The catch's comment says a salvaged record keeps "the source, level, message,
// addresses and user". The copy it used to call read no user, no destination,
// no port, no protocol, no action and no application — so a record whose vendor
// parser threw lost every one of them on the way to being "salvaged". Called
// directly, because no input reaches that catch any more.
{
  const obj = {
    sourcetype: "acme:audit", Severity: "critical", eventType: "authentication",
    Message: "Failed login for user alice from 203.0.113.9",
    client_ip: "203.0.113.9", destination_ip: "10.0.0.8", dest_port: 443,
    proto: "tcp", Action: "deny", userName: "alice", appName: "acme-sso",
    Hostname: "sso-01", timestamp: "2026-02-01T10:00:00Z",
  };
  const r: any = _buildGenericJsonResult(obj, JSON.stringify(obj));
  const want: Array<[string, unknown]> = [
    // `critical` through normalizeLevel is the house level `error`.
    ["source", "acme:audit"], ["level", "error"], ["category", "authentication"],
    ["message", "Failed login for user alice from 203.0.113.9"],
    ["sourceIp", "203.0.113.9"], ["destinationIp", "10.0.0.8"], ["port", 443],
    ["protocol", "tcp"], ["action", "deny"], ["user", "alice"],
    ["application", "acme-sso"], ["hostname", "sso-01"],
  ];
  for (const [k, v] of want) {
    ok(r[k] === v, `5: a salvaged record keeps ${k} = ${JSON.stringify(v)} (got ${JSON.stringify(r[k])})`);
  }
  ok(r.message !== JSON.stringify(obj).substring(0, 500),
    "5: …and its message is the product's sentence, not a JSON dump");
}

// ── 6. The last reader standing must not throw ───────────────────────────────
// Making the salvage door call the real reader exposed a latent hole in it:
// `typeof null === "object"`, so a nested peer-address read tested
// `typeof obj.user === "object"` and then dereferenced it. A record whose
// `user` arrived null therefore lost its vendor parser to one throw and the
// salvage to another, and landed on `raw` — source=unknown, category=raw, the
// JSON blob as the message. The type-fuzz in parser-universe (3ar) found it
// across ten parsers the moment the doors were unified.
//
// This reader is the last thing between a record and `raw`, so it is the one
// place where throwing is never acceptable, whatever the input. The three
// shapes below are the ones that broke it: null where an object was expected,
// and the two other ways a field can arrive with the wrong type.
{
  const shapes: Array<[string, unknown]> = [
    ["null", null], ["a number", 42], ["an array", ["a"]], ["a bare string", "alice"], ["true", true],
  ];
  for (const [name, v] of shapes) {
    const obj = { threat_model: "v1", risk_score: 7, user: v, message: "risk scored" };
    let threw = "";
    try { _buildGenericJsonResult(obj, JSON.stringify(obj)); } catch (e: any) { threw = String(e?.message).slice(0, 80); }
    ok(threw === "", `6: a record whose user is ${name} does not take the generic reader down (${threw})`);
  }
  // …and the record survives end to end rather than landing on `raw`.
  const line = JSON.stringify({ threat_model: "v1", risk_score: 7, user: null });
  const r: any = parseLogLine(line);
  ok(r && r.parserUsed !== "raw" && r.parserUsed !== "error",
    `6: …and such a record still reaches a reader rather than raw (parserUsed=${r?.parserUsed})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ one reader answers every door into the generic JSON fallback");
