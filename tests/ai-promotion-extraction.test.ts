/**
 * AI auto-promotion: field rules must be EXTRACTION regexes, never static values.
 *
 * The old promoteToCustomParser stored `{field, value: <sample's value>}` — so a
 * parser promoted from one sample stamped EVERY subsequent matching line with
 * the sample's sourceIp/user, corrupting attribution across the whole source.
 * _aiExtractionRule now generalizes the sample: literal escaped prefix context +
 * a type-appropriate capture class, self-verified against the sample line, and
 * rejected when the derived pattern is unsafe or fails to re-extract the value.
 *
 * Run: npx tsx tests/ai-promotion-extraction.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://postgres@127.0.0.1:5433/exsiem_test_unused";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; console.log("  ❌ " + m); } };

async function main() {
  const { _aiExtractionRule } = await import("../server/logGate");

  const RAW = 'ACME-FW|7.2|deny session from 198.51.100.7 to 10.0.0.5 user jdoe reason policy-check';

  console.log("\n── 1. IP fields generalize to an IP capture class ──");
  {
    const rule = _aiExtractionRule("sourceIp", "198.51.100.7", RAW);
    ok(!!rule && rule.field === "sourceIp", "rule generated for the sample's sourceIp");
    ok(!!rule && !rule.regex.includes("198.51.100.7"), "regex does NOT hard-code the sample's IP");
    // The generalized rule extracts a DIFFERENT ip from the same-shaped line.
    const other = 'ACME-FW|7.2|deny session from 203.0.113.99 to 10.0.0.5 user asmith reason policy-check';
    const m = other.match(new RegExp(rule!.regex));
    ok(!!m && m[1] === "203.0.113.99", "generalized regex extracts a different line's IP (not the sample's)");
  }

  console.log("\n── 2. String fields generalize with prefix context ──");
  {
    const rule = _aiExtractionRule("user", "jdoe", RAW);
    ok(!!rule, "rule generated for user");
    const other = 'ACME-FW|7.2|deny session from 203.0.113.99 to 10.0.0.5 user mallory reason policy-check';
    const m = other.match(new RegExp(rule!.regex));
    ok(!!m && m[1] === "mallory", "generalized regex extracts a different user");
  }

  console.log("\n── 3. Refusals: value absent, or rule fails self-verification ──");
  {
    ok(_aiExtractionRule("sourceIp", "1.2.3.4", RAW) === null, "value not present in the sample → no rule");
    ok(_aiExtractionRule("user", "", RAW) === null, "empty value → no rule");
    // 'session' appears mid-word context; rule must still self-verify or refuse —
    // either outcome is fine, but a WRONG extraction is not.
    const r = _aiExtractionRule("action", "deny", RAW);
    if (r) {
      const m = RAW.match(new RegExp(r.regex));
      ok(!!m && m[1] === "deny", "generated action rule re-extracts the sample's own value");
    } else {
      ok(true, "action rule refused (acceptable — no rule beats a wrong rule)");
    }
  }

  console.log("\n═══════════════════════════════════════════");
  console.log(`  ai-promotion-extraction: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════");
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
