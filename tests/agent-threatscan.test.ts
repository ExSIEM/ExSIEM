/**
 * Agent Threat-Scan Tests
 *
 * Exercises agent/exsiem-threatscan.js — the on-endpoint hash + YARA-subset
 * scanner that piggybacks FIM — with a fully injected readFile/clock so no real
 * filesystem is touched:
 *  - known-bad hash matching (SHA-256 hit/miss; MD5/SHA-1 computed ONLY when the
 *    loaded list contains entries of that algo — pure-SHA-256 lists never read)
 *  - the YARA-subset engine: text / hex (with ?? wildcard) / regex / nocase /
 *    wide strings; conditions "any" / "all" / "N of them" / boolean AND-OR-NOT;
 *    size-cap skip; malformed rule rejected (not thrown); multi-rule; no-match
 *  - event shape + severity mapping + who passthrough
 *  - per-cycle event-cap rate limiting
 *  - scan-failure isolation (a bad input logs once and yields no events)
 *
 * Same standalone style as tests/agent-actions.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const crypto = requireCjs("crypto");
const {
  createThreatScan,
  validateYaraRule,
  validateHashEntry,
  parseHexPattern,
  severityToLevel,
} = requireCjs("../agent/exsiem-threatscan.js");

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

function sha256(buf: Buffer) { return crypto.createHash("sha256").update(buf).digest("hex"); }
function md5(buf: Buffer) { return crypto.createHash("md5").update(buf).digest("hex"); }
function sha1(buf: Buffer) { return crypto.createHash("sha1").update(buf).digest("hex"); }

// A benign fixture containing an ascii text token, a regex-matchable token, an
// exact byte sequence (MZ 90 00) for hex, and a UTF-16LE "WIDE" for wide.
const CONTENT = Buffer.concat([
  Buffer.from("prefix malware EVIL42 "),
  Buffer.from([0x4d, 0x5a, 0x90, 0x00]),
  Buffer.from(" tail "),
  Buffer.from("W\x00I\x00D\x00E\x00", "binary"),
]);
const CONTENT_SHA256 = sha256(CONTENT);
const CONTENT_MD5 = md5(CONTENT);
const CONTENT_SHA1 = sha1(CONTENT);

function makeEngine(deps: any = {}) {
  const calls = { reads: 0 };
  const engine = createThreatScan({
    readFile: deps.readFile || (() => { calls.reads++; return CONTENT; }),
    statSize: deps.statSize || (() => CONTENT.length),
    now: deps.now,
    log: deps.log || (() => {}),
    ...(deps.maxEventsPerCycle ? { maxEventsPerCycle: deps.maxEventsPerCycle } : {}),
  });
  return { engine, calls };
}

// ── Pure helpers / validation ─────────────────────────────────────────────────
section("Hash-entry validation");
assert(validateHashEntry(CONTENT_SHA256).ok, "bare sha256 hex accepted (algo inferred)");
assert(validateHashEntry(CONTENT_MD5).normalized?.algo === "md5", "md5 algo inferred from length");
assert(!validateHashEntry("xyz").ok, "non-hex rejected");
assert(!validateHashEntry({ hash: CONTENT_MD5, algo: "sha256" }).ok, "algo/length mismatch rejected");
assert(validateHashEntry({ hash: CONTENT_SHA256, severity: "medium", name: "n" }).normalized?.severity === "medium", "severity preserved");

section("Hex-pattern parsing");
assert(parseHexPattern("4D 5A ?? 00").ok, "valid hex with wildcard parses");
assert(!parseHexPattern("4D 5").ok, "odd-nibble hex rejected");
assert(!parseHexPattern("ZZ").ok, "non-hex token rejected");
assert(severityToLevel("critical") === "error" && severityToLevel("low") === "info", "severity → level mapping");

section("YARA rule validation");
assert(validateYaraRule({ id: "a", name: "A", strings: [{ id: "$a", text: "x" }], condition: "any" }).ok, "minimal valid rule");
assert(!validateYaraRule({ id: "a", name: "A", strings: [], condition: "any" }).ok, "empty strings rejected");
assert(!validateYaraRule({ id: "a", name: "A", strings: [{ id: "bad", text: "x" }], condition: "any" }).ok, "string id must start with $");
assert(!validateYaraRule({ id: "a", name: "A", strings: [{ id: "$a", text: "x", hex: "41" }], condition: "any" }).ok, "two pattern kinds rejected");
assert(!validateYaraRule({ id: "a", name: "A", strings: [{ id: "$a", regex: "(" }], condition: "any" }).ok, "invalid regex rejected (not thrown)");
assert(!validateYaraRule({ id: "a", name: "A", strings: [{ id: "$a", text: "x" }], condition: "$a and $missing" }).ok, "unknown string id in condition rejected");
assert(!validateYaraRule({ id: "a", name: "A", strings: [{ id: "$a", text: "x" }], condition: "$a and (" }).ok, "unbalanced parens rejected");
assert(validateYaraRule({ id: "a", name: "A", strings: [{ id: "$a", text: "x" }, { id: "$b", text: "y" }], condition: "$a and not $b" }).ok, "boolean with not accepted");
assert(!validateYaraRule({ id: "a", name: "A", severity: "bogus", strings: [{ id: "$a", text: "x" }], condition: "any" }).ok, "invalid severity rejected");

// ── Hash matching ─────────────────────────────────────────────────────────────
section("Known-bad hash matching");
{
  const { engine, calls } = makeEngine();
  engine.load({ threatHashes: [{ hash: CONTENT_SHA256, name: "evil-sha", severity: "critical" }] });
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256, size: CONTENT.length });
  assert(ev.length === 1 && ev[0].metadata.matchType === "hash" && ev[0].metadata.algo === "sha256", "sha256 hit produces one hash event");
  assert(ev[0].level === "error" && ev[0].metadata.severity === "critical", "critical severity → error level");
  assert(calls.reads === 0, "pure-sha256 list does NOT read the file (no md5/sha1/yara)");
}
{
  const { engine } = makeEngine();
  engine.load({ threatHashes: [{ hash: CONTENT_SHA256, name: "evil" }] });
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/f", sha256: "00".repeat(32), size: CONTENT.length });
  assert(ev.length === 0, "sha256 miss produces no event");
}
{
  const { engine, calls } = makeEngine();
  engine.load({ threatHashes: [{ hash: CONTENT_MD5, algo: "md5", name: "evil-md5", severity: "high" }] });
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256, size: CONTENT.length });
  assert(calls.reads === 1, "md5 in list ⇒ file is read to compute md5");
  assert(ev.length === 1 && ev[0].metadata.algo === "md5", "md5 hit produces a hash event");
}
{
  const { engine } = makeEngine();
  engine.load({ threatHashes: [{ hash: CONTENT_SHA1, algo: "sha1", name: "evil-sha1" }] });
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256, size: CONTENT.length });
  assert(ev.length === 1 && ev[0].metadata.algo === "sha1", "sha1 hit produces a hash event");
}

// ── YARA engine ───────────────────────────────────────────────────────────────
section("YARA-subset engine");
{
  const { engine } = makeEngine();
  const summary = engine.load({
    threatYaraRules: [
      { id: "text", name: "text nocase", severity: "high", strings: [{ id: "$a", text: "MALWARE", nocase: true }], condition: "any" },
      { id: "regex", name: "regex", severity: "medium", strings: [{ id: "$r", regex: "EVIL[0-9]+" }], condition: "any" },
      { id: "hex", name: "hex wildcard", severity: "high", strings: [{ id: "$h", hex: "4D 5A ?? 00" }], condition: "all" },
      { id: "wide", name: "wide", severity: "low", strings: [{ id: "$w", text: "WIDE", wide: true }], condition: "any" },
      { id: "bool", name: "boolean", severity: "critical", strings: [{ id: "$a", text: "malware" }, { id: "$b", text: "absent" }], condition: "$a and not $b" },
      { id: "nof", name: "n of them", severity: "high", strings: [{ id: "$a", text: "prefix" }, { id: "$b", text: "tail" }, { id: "$c", text: "absent" }], condition: "2 of them" },
      { id: "none", name: "no match", severity: "low", strings: [{ id: "$x", text: "not-in-file" }], condition: "any" },
    ],
  });
  assert(summary.ruleCount === 7, "all 7 rules compiled");
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256, size: CONTENT.length });
  const ids = new Set(ev.map((e: any) => e.metadata.ruleId));
  assert(ids.has("text"), "text nocase matches");
  assert(ids.has("regex"), "regex matches");
  assert(ids.has("hex"), "hex with ?? wildcard matches exact bytes");
  assert(ids.has("wide"), "wide (UTF-16LE) string matches");
  assert(ids.has("bool"), "boolean AND-NOT condition matches");
  assert(ids.has("nof"), "'2 of them' matches");
  assert(!ids.has("none"), "non-present string does not match");
  const hexEv = ev.find((e: any) => e.metadata.ruleId === "hex");
  assert(hexEv?.metadata.matchType === "yara" && hexEv?.level === "error", "yara event shape + severity→level");
}
{
  // wide-only string must NOT match its ascii form.
  const { engine } = makeEngine({ readFile: () => Buffer.from("plain WIDE ascii") });
  engine.load({ threatYaraRules: [{ id: "w", name: "w", strings: [{ id: "$w", text: "WIDE", wide: true }], condition: "any" }] });
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256 });
  assert(ev.length === 0, "wide-only string does not match ascii bytes");
}
{
  // "all" fails when only some strings present.
  const { engine } = makeEngine();
  engine.load({ threatYaraRules: [{ id: "all", name: "all", strings: [{ id: "$a", text: "malware" }, { id: "$z", text: "absent" }], condition: "all" }] });
  engine.beginCycle();
  assert(engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256 }).length === 0, "'all' fails when a string is missing");
}

// ── Malformed rules skipped, not thrown ───────────────────────────────────────
section("Malformed rule handling");
{
  const warnings: string[] = [];
  const { engine } = makeEngine({ log: (m: string) => warnings.push(m) });
  const summary = engine.load({
    threatYaraRules: [
      { id: "good", name: "good", strings: [{ id: "$a", text: "malware" }], condition: "any" },
      { id: "bad", name: "bad", strings: [{ id: "$a", regex: "(" }], condition: "any" },
      { not: "a rule" },
    ],
  });
  assert(summary.ruleCount === 1, "only the valid rule is compiled");
  assert(summary.warnings.length >= 2, "malformed rules recorded as warnings (not thrown)");
  engine.beginCycle();
  assert(engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256 }).length === 1, "the good rule still fires");
}

// ── Size-cap skip ─────────────────────────────────────────────────────────────
section("Size cap");
{
  const reads = { n: 0 };
  const { engine } = makeEngine({ readFile: () => { reads.n++; return CONTENT; }, statSize: () => 20 * 1024 * 1024 });
  engine.load({ threatScanMaxBytes: 10 * 1024 * 1024, threatYaraRules: [{ id: "h", name: "h", strings: [{ id: "$a", text: "malware" }], condition: "any" }] });
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/big", sha256: CONTENT_SHA256, size: 20 * 1024 * 1024 });
  assert(ev.length === 0 && reads.n === 0, "file over the size cap is skipped for content matching (not read)");
}
{
  // A 20MB file with a matching SHA-256 STILL fires (hash lookup needs no read).
  const { engine } = makeEngine({ readFile: () => { throw new Error("should not read"); }, statSize: () => 20 * 1024 * 1024 });
  engine.load({ threatScanMaxBytes: 10 * 1024 * 1024, threatHashes: [{ hash: CONTENT_SHA256, name: "evil" }] });
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/big", sha256: CONTENT_SHA256, size: 20 * 1024 * 1024 });
  assert(ev.length === 1, "oversize file still gets its free SHA-256 hash lookup");
}

// ── Event shape + who passthrough ─────────────────────────────────────────────
section("Event metadata + who passthrough");
{
  const { engine } = makeEngine();
  engine.load({ threatHashes: [{ hash: CONTENT_SHA256, name: "evil", severity: "high" }] });
  engine.beginCycle();
  const [ev] = engine.scan({ filePath: "/etc/passwd", sha256: CONTENT_SHA256, size: CONTENT.length, who: { user: "root", pid: 42 } });
  assert(ev.source === "threat-scan" && ev.category === "malware", "source=threat-scan category=malware");
  assert(ev.metadata.path === "/etc/passwd" && ev.metadata.hash === CONTENT_SHA256, "path + hash in metadata");
  assert(ev.metadata.who && ev.metadata.who.user === "root", "who attribution passed through");
  assert(ev.metadata.hashName === "evil", "hash name surfaced");
}

// ── Rate-limit cap ────────────────────────────────────────────────────────────
section("Per-cycle event cap");
{
  const rules = [];
  for (let i = 0; i < 10; i++) rules.push({ id: `r${i}`, name: `r${i}`, strings: [{ id: "$a", text: "malware" }], condition: "any" });
  const { engine } = makeEngine({ maxEventsPerCycle: 3 });
  engine.load({ threatYaraRules: rules });
  engine.beginCycle();
  const ev = engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256, size: CONTENT.length });
  const capNote = ev.filter((e: any) => e.metadata.capped);
  assert(ev.length - capNote.length <= 3, "no more than maxEventsPerCycle match events emitted");
  assert(capNote.length === 1, "exactly one cap-reached note event");
  // Next cycle resets the cap.
  engine.beginCycle();
  assert(engine.scan({ filePath: "/tmp/f", sha256: CONTENT_SHA256, size: CONTENT.length }).length > 0, "beginCycle resets the cap");
}

// ── Scan-failure isolation ────────────────────────────────────────────────────
section("Scan-failure isolation");
{
  const logs: string[] = [];
  const { engine } = makeEngine({ log: (m: string) => logs.push(m) });
  engine.load({ threatHashes: [{ hash: CONTENT_SHA256, name: "evil" }] });
  engine.beginCycle();
  let threw = false;
  let out: any[] = [];
  try { out = engine.scan({ filePath: "/tmp/f", sha256: 12345 as any }); } catch { threw = true; }
  assert(!threw && Array.isArray(out) && out.length === 0, "a bad input never throws and yields no events");
  assert(logs.some((m) => /failure/i.test(m)), "the failure is logged once");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log("\n═══════════════════════════════════════════════════");
console.log(`  Threat-scan agent tests: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
  process.exit(1);
}
console.log("✅ All threat-scan agent tests passed!");
