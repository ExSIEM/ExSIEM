/**
 * Custom-parser CUSTOM FIELD extraction — executeParser fields map
 *
 * Before this feature, executeParser built a fixed 13-member return object, so
 * any extraction rule whose `field` was not a core name (sourceIp, user, …)
 * was extracted and then silently DROPPED — "define your own fields" did not
 * actually work for custom parsers. Rules with non-core names must now land in
 * NormalizedLog.fields (the same map built-in parsers use), bounded and
 * guarded against prototype-pollution / structural-member collisions.
 *
 * Run:  npx tsx tests/custom-parser-custom-fields.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { testParser, isValidCustomFieldName } = await import("../server/customParserEngine");

  console.log("\n── custom fields are extracted into result.fields ──");
  const line = 'ts=2026-08-18T10:00:00Z level=warn src=10.1.2.3 user=alice txn=abc-123 bytes_out=4096 rule="Block Outbound Telnet"';
  const { results, errors } = testParser({
    detectRegex: "^ts=\\S+ level=",
    fieldRules: [
      { field: "sourceIp", regex: "src=([\\d.]+)" },
      { field: "user", regex: "user=(\\w+)" },
      { field: "level", regex: "level=(\\w+)" },
      { field: "transactionId", regex: "txn=([\\w-]+)" },
      { field: "bytesOut", regex: "bytes_out=(\\d+)", type: "number" },
      { field: "ruleName", regex: 'rule="([^"]+)"' },
      { field: "channel", value: "telnet-guard" },              // static custom field
    ],
  }, [line]);

  ok(errors.length === 0, `no compile errors (got: ${errors.join("; ")})`);
  const r = results[0];
  ok(r != null, "sample line matched");
  if (r) {
    ok(r.sourceIp === "10.1.2.3", `core field sourceIp stays flat (got ${r.sourceIp})`);
    ok(r.user === "alice", `core field user stays flat (got ${r.user})`);
    ok(r.level === "warn", `core field level stays flat (got ${r.level})`);
    ok(r.fields != null, "fields map is present");
    ok(r.fields?.transactionId === "abc-123", `custom string field extracted (got ${r.fields?.transactionId})`);
    ok(r.fields?.bytesOut === 4096, `custom number field extracted with type coercion (got ${r.fields?.bytesOut})`);
    ok(r.fields?.ruleName === "Block Outbound Telnet", `quoted custom field extracted (got ${r.fields?.ruleName})`);
    ok(r.fields?.channel === "telnet-guard", `static-value custom field set (got ${r.fields?.channel})`);
    ok(!("transactionId" in r), "custom field does not leak onto the flat result object");
  }

  console.log("\n── reserved / malformed field names are dropped, not stored ──");
  const evilRes = testParser({
    detectRegex: "^evil ",
    fieldRules: [
      { field: "message", regex: "evil (.+)$" },
      { field: "__proto__", value: "polluted" },
      { field: "constructor", value: "polluted" },
      { field: "rawLine", value: "clobbered" },
      { field: "parserUsed", value: "clobbered" },
      { field: "fields", value: "clobbered" },
      { field: "0badname", value: "x" },
      { field: "has space", value: "x" },
    ],
  }, ["evil payload here"]);
  const er = evilRes.results[0];
  ok(er != null, "evil-rules line still parses");
  if (er) {
    ok(er.fields === undefined || Object.keys(er.fields).length === 0, `no reserved/malformed names stored (got ${JSON.stringify(er.fields)})`);
    ok(er.rawLine === "evil payload here", "rawLine not clobbered by a rule");
    ok(({} as any).polluted === undefined, "Object.prototype not polluted");
  }

  console.log("\n── name validator ──");
  ok(isValidCustomFieldName("transactionId"), "camelCase allowed");
  ok(isValidCustomFieldName("event.outcome"), "ECS dotted path allowed");
  ok(isValidCustomFieldName("bytes_out-2"), "underscore/dash/digit allowed");
  ok(!isValidCustomFieldName("__proto__"), "__proto__ rejected");
  ok(!isValidCustomFieldName("9lives"), "leading digit rejected");
  ok(!isValidCustomFieldName("a".repeat(65)), ">64 chars rejected");

  console.log("\n── bounds: value length capped, field count capped ──");
  const longLine = "cap " + "v".repeat(2000);
  const capRes = testParser({
    detectRegex: "^cap ",
    fieldRules: [
      { field: "bigValue", regex: "cap (v+)" },
      ...Array.from({ length: 40 }, (_, i) => ({ field: `extra${i}`, value: `x${i}` })),
    ],
  }, [longLine]);
  const cr = capRes.results[0];
  ok(cr != null, "cap line parses");
  if (cr) {
    ok(typeof cr.fields?.bigValue === "string" && (cr.fields.bigValue as string).length <= 512,
      `custom field value capped at 512 chars (got ${(cr.fields?.bigValue as string)?.length})`);
    ok(Object.keys(cr.fields || {}).length <= 32, `custom field count capped at 32 (got ${Object.keys(cr.fields || {}).length})`);
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Custom-parser custom fields: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ All custom-parser custom-field tests passed!");
}

main().catch(e => { console.error("crash:", e); process.exit(2); });
