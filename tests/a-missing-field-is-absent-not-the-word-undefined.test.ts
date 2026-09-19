/**
 * A field the record does not carry is absent. It is not the word "undefined".
 *
 * `message` is the column an analyst actually reads, and five composers built
 * it by interpolating a field with no guard, so a record missing that field
 * said so in JavaScript:
 *
 *   CISCO-undefined-undefined: Gi7/7 …           (cisco-catalyst)
 *   SaltStack … result=undefined jid=…           (saltstack-json)
 *   [Sev-0] undefined — 203.0.113.5:             (tenable)
 *   KICS: [undefined] IaC finding in ?:?         (parseKICSJson)
 *   FLOW … proto=0 bytes=NaN                     (netflow-json)
 *
 * Every one of them is a PARTIAL guard rather than an absent one, which is what
 * made them survive review: KICS guards four fields with `?? "?"` and misses
 * `severity`; cisco-catalyst guards `mod` with `|| "CISCO"` and misses the two
 * beside it; SaltStack drops `error` and `jid` when absent and interpolates
 * `result` regardless; netflow writes `|| 0`, which guards a falsy input and
 * not an unparseable one.
 *
 * The cisco-catalyst case is not a corner. A well-formed Catalyst line routes
 * to `cisco`; what reaches THAT parser is the degraded shape a relay left
 * behind — which is exactly the case with no `%MOD-SEV-ID:` triple to read.
 * The parser that exists to handle malformed input was the one that composed
 * badly on it.
 *
 * Where a value is missing the clause is dropped rather than defaulted, except
 * where the composer already had its own marker (`"?"`) and consistency with
 * its neighbours was worth more. `bytes=0` would be a claim about the flow;
 * "we could not read it" is a different claim.
 *
 * Usage: npx tsx tests/a-missing-field-is-absent-not-the-word-undefined.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const P = (l: string): any => { try { return parseLogLine(l); } catch { return null; } };

console.log("\na missing field is absent, not the word undefined\n");

// ── 1. Across the corpus, no message carries a language artifact ─────────────
//
// Ground truth from every sample the repo has, so a composer added tomorrow is
// covered. The exclusion below is not a loophole: a PHP fatal error legitimately
// contains the words "undefined function", and that is the vendor's own prose
// being carried faithfully — which is the opposite of the defect.
{
  const dir = join(ROOT, "tests/fixtures/parser-corpus");
  const lines: string[] = [];
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim()) lines.push(l);
    }
  }

  const VENDOR_PROSE = /undefined (?:function|variable|index|method|offset|constant)/i;
  const ARTIFACT = /\bundefined\b|\[object Object\]|\bNaN\b/;
  let probed = 0;
  const offenders = new Map<string, string>();
  for (const l of lines) {
    const r = P(l);
    const m = r?.message;
    if (typeof m !== "string") continue;
    probed++;
    if (!ARTIFACT.test(m) || VENDOR_PROSE.test(m)) continue;
    const pu = String(r?.parserUsed ?? "?");
    if (!offenders.has(pu)) offenders.set(pu, m.slice(0, 90));
  }

  ok(probed >= 2000, `1: the scan actually ran (probed ${probed} composed messages)`);
  ok(offenders.size === 0,
    `1: no composed message carries undefined / NaN / [object Object] ` +
    `(${[...offenders.entries()].slice(0, 6).map(([k, v]) => `${k} — ${v}`).join(" | ")})`);
  console.log(`  composed messages: ${probed} probed, ${offenders.size} leaking`);
}

// ── 2. The five, each on the shape that produced the leak ────────────────────
{
  // A relayed Catalyst record: module named, no %MOD-SEV-ID: triple.
  const cat = P(`<189>Aug 18 02:14:33 sw-core-01 STORM_CONTROL alert: %STORM_CONTROL reached threshold on Gi7/7`);
  ok(cat?.parserUsed === "cisco-catalyst",
    `2: the degraded Catalyst line still reaches cisco-catalyst (got ${JSON.stringify(cat?.parserUsed)})`);
  ok(!/undefined/.test(String(cat?.message)),
    `2: …and states no tag rather than a fabricated one (got ${JSON.stringify(cat?.message)})`);

  // A Tenable finding with neither spelling of the name.
  const ten = P(`{"pluginID":"19506","severity":{"id":0},"host":{"ip":"10.20.8.44"},"port":{"port":443},"scan":{"uuid":"a1"}}`);
  ok(!/undefined/.test(String(ten?.message ?? "")),
    `2: a Tenable finding with no plugin name does not say undefined (got ${JSON.stringify(ten?.message)})`);
}

// ── 3. The guards did not swallow real values ────────────────────────────────
//
// The failure mode of this kind of fix is a clause that now drops out when the
// value IS present — particularly a falsy one, which is why SaltStack's guard
// is `!= null` and not a truthiness test.
{
  const src = readFileSync(join(ROOT, "server/parsers/pack11-batch-105-json-parsers.ts"), "utf8");
  ok(/result != null \? ` result=\$\{result\}`/.test(src),
    `3: SaltStack's result clause is guarded on null, not on truthiness — ` +
    `\`success: false\` is a real result and must still print`);

  const nf = readFileSync(join(ROOT, "server/parsers/pack18-pingone.ts"), "utf8");
  ok(/Number\.isFinite\(bytes\)/.test(nf),
    `3: netflow guards the parsed RESULT, not just a falsy input — ` +
    `\`|| 0\` never fired for a present-but-unparseable count`);
  ok(!/bytes=\$\{bytes\}`,/.test(nf),
    `3: …and the unguarded interpolation is gone`);
}

// ── 4. Vendor prose containing the word is carried, not scrubbed ─────────────
//
// Without this, "strip the word undefined" would look like a fix and would be
// censorship of the log: PHP says "Call to undefined function" and that text is
// the entire content of the record.
{
  const php = P(`[Wed Jul 02 14:23:11.123456 2026] [php7:error] [pid 2345] [client 10.0.0.5:44231] PHP Fatal error:  Uncaught Error: Call to undefined function foo() in /var/www/html/index.php:15`);
  ok(/undefined function/.test(String(php?.message ?? "")),
    `4: a PHP fatal error keeps the vendor's own words (got ${JSON.stringify(String(php?.message).slice(0, 80))})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ what the record did not say, the message does not say either");
