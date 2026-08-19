/**
 * Custom fields → detection rules, end to end (no DB, no AI)
 *
 * The chain that makes AI-generated custom parsers actually DETECT things:
 *   1. a custom parser extracts a field with an arbitrary name (sensorId)
 *   2. normalizeParsedLine lands it in normalizedPayload.labels under the
 *      parser's own field name (the label backstop — before it, JSON events
 *      lost every unrecognized field: flat[] feeds only the ECS pick lists and
 *      the k=v residual harvest never matches JSON)
 *   3. compileRule conditions and resolveGroupKey resolve the field through
 *      the labels tier, so rules can match on it and offenses can group by it
 *
 * Run:  npx tsx tests/custom-field-rule-matching.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { testParser } = await import("../server/customParserEngine");
  const { normalizeParsedLine } = await import("../server/logNormalizer");
  const { compileRule, resolveGroupKey } = await import("../server/realtimePipeline");

  console.log("\n── 1. custom parser extracts custom fields from a JSON event ──");
  const rawLine = '{"vendor":"acmeedr","SensorId":"SEN-42","DetectName":"CredentialTheft","Sev":"high","ComputerName":"WS01"}';
  const { results } = testParser({
    detectRegex: '"vendor":"acmeedr"',
    detectContains: "acmeedr",
    fieldRules: [
      { field: "sensorId", regex: '"SensorId":"([^"]+)"' },
      { field: "detectName", regex: '"DetectName":"([^"]+)"' },
      { field: "hostname", regex: '"ComputerName":"([^"]+)"' },
      { field: "level", regex: '"Sev":"(\\w+)"', map: { high: "warn", critical: "error" } },
      { field: "message", regex: '"DetectName":"([^"]+)"' },
    ],
    defaultSource: "acmeedr",
    defaultCategory: "edr",
  }, [rawLine]);
  const parsed = results[0];
  ok(parsed != null, "parser matched the JSON event");
  ok(parsed?.fields?.sensorId === "SEN-42", `sensorId extracted (got ${parsed?.fields?.sensorId})`);
  ok(parsed?.fields?.detectName === "CredentialTheft", `detectName extracted (got ${parsed?.fields?.detectName})`);

  console.log("\n── 2. normalizer lands custom fields in normalizedPayload.labels ──");
  const np = normalizeParsedLine(parsed as any, undefined, rawLine);
  ok(np != null, "normalizedPayload produced for a custom-fields-only JSON event");
  ok((np as any)?.labels?.sensorId === "SEN-42", `labels.sensorId present (got ${JSON.stringify((np as any)?.labels)})`);
  ok((np as any)?.labels?.detectName === "CredentialTheft", "labels.detectName present");

  console.log("\n── 3. rule conditions + grouping resolve the custom field ──");
  const entry: any = {
    id: "t1", tenantId: "tenant-a",
    timestamp: new Date(), source: "acmeedr", level: "warn", category: "edr",
    message: "CredentialTheft", hostname: "WS01",
    normalizedPayload: np, rawPayload: undefined,
  };
  const mkRule = (conditions: any[]) => ({ id: "r1", name: "r", severity: "high", conditions } as any);

  const eq = compileRule(mkRule([{ field: "detectName", operator: "equals", value: "CredentialTheft" }]));
  ok(eq(entry, {}), "equals on a custom field matches through labels");

  const contains = compileRule(mkRule([{ field: "sensorId", operator: "contains", value: "sen-4" }]));
  ok(contains(entry, {}), "contains on a custom field matches (case-folded)");

  const miss = compileRule(mkRule([{ field: "sensorId", operator: "equals", value: "SEN-99" }]));
  ok(!miss(entry, {}), "non-matching value does not fire");

  const absent = compileRule(mkRule([{ field: "noSuchField", operator: "equals", value: "x" }]));
  ok(!absent(entry, {}), "condition on an absent field does not fire");

  ok(resolveGroupKey(entry, "sensorId") === "sen-42", `groupBy custom field resolves (got ${resolveGroupKey(entry, "sensorId")})`);
  ok(resolveGroupKey(entry, "sensor_id") === "sen-42", "groupBy resolves the snake_case spelling via key folding");
  ok(resolveGroupKey(entry, "noSuchField") === "", "absent group field resolves empty (fail closed)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Custom field → rule matching: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ Custom fields are rule-addressable end to end!");
}

main().catch(e => { console.error("crash:", e); process.exit(2); });
