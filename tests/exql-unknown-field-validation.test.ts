/**
 * SOC acceptance audit (2.323.0) F-09 (Medium) — ExQL where-field validation alignment.
 *
 * A query using `rp.raw` returned a warning that the field was "unknown" and the
 * "filter was ignored (returns unfiltered results)", while still returning rows —
 * even though `rp.*` / `np.*` are computed JSONB paths (rawPayload / normalizedPayload)
 * the engine actually applies as real filters (see safeField/normalizeField). So the
 * validator's field list, the engine's DB mapping, and the computed-path syntax were
 * not aligned, and the warning was both wrong (the filter ran) and misleading about
 * fail-open ("unfiltered") when a genuinely-unknown positive filter actually fails
 * CLOSED (matches nothing) in the engine's in-memory path.
 *
 * Fix: validateExQL now (1) recognizes well-formed rp./np. JSONB paths as valid — no
 * false "unknown/ignored" warning for a filter that runs — and (2) tells the truth for
 * a genuinely unknown field: it maps to no column, so a positive filter matches nothing
 * (fails closed), not "returns unfiltered results."
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

// Dynamic import AFTER the env assignment (ESM hoists static imports, which would
// evaluate the db module before DATABASE_URL is set).
const { validateExQL } = await import("../server/exqlEngine.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== rp./np. computed JSONB paths are NOT flagged as unknown (they are applied) ===");
{
  const a = validateExQL('firewall last 24h | where rp.raw contains "foo"');
  ok(a.unknownFields.indexOf("rp.raw") === -1, "`rp.raw` is not reported as an unknown field");
  ok(!a.warnings.some(w => /rp\.raw/.test(w) && /ignored|unfiltered/i.test(w)), "no misleading 'ignored/unfiltered' warning for rp.raw");

  const b = validateExQL('logs last 1h | where np.some_field = "x"');
  ok(b.unknownFields.indexOf("np.some_field") === -1, "`np.some_field` is not reported as unknown");

  const c = validateExQL('logs last 1h | where rp.a.b.c = "x"');
  ok(c.unknownFields.indexOf("rp.a.b.c") === -1, "a nested rp. JSONB path is accepted");
}

console.log("\n=== a genuinely unknown field is still flagged — truthfully (fails closed) ===");
{
  const d = validateExQL('logs last 1h | where foobar = "x"');
  ok(d.unknownFields.indexOf("foobar") !== -1, "`foobar` is reported as an unknown field");
  ok(d.valid === false, "a query with an unknown field is not `valid`");
  const w = d.warnings.find(x => /foobar/.test(x)) || "";
  ok(/fails closed|matches nothing/i.test(w), "the warning says the filter fails closed / matches nothing (truthful)");
  ok(!/returns unfiltered results/i.test(w), "the old misleading 'returns unfiltered results' wording is gone");
}

console.log("\n=== known fields validate clean (no regression) ===");
{
  const e = validateExQL('logs last 1h | where sourceIp = "1.2.3.4"');
  ok(e.valid === true && e.unknownFields.length === 0, "a known field (sourceIp) validates clean");
  const f = validateExQL('firewall last 24h | where src = "10.0.0.1"');
  ok(f.unknownFields.length === 0, "a normalizable alias (src → sourceIp) validates clean");
}

console.log("\n=== source invariant: validateExQL accepts rp./np. and states fail-closed ===");
{
  const src = read("server/exqlEngine.ts");
  ok(/raw\.startsWith\("rp\."\) \|\| raw\.startsWith\("np\."\)\) && JSONB_PATH_RE\.test\(raw\.slice\(3\)\)/.test(src),
    "validateExQL treats a well-formed rp./np. path as a computed (known) path");
  ok(/fails closed/.test(src) && !/the filter was ignored \(returns unfiltered results\)/.test(src),
    "the unknown-field warning states fail-closed, not the old 'unfiltered results' wording");
}

console.log(`\n=== exql-unknown-field-validation: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ rp./np. computed paths validate as known; unknown fields are flagged truthfully as fail-closed.");
process.exit(0);
