/**
 * AI custom-parser feature — end-to-end acceptance on a CrowdStrike-shaped event
 *
 * Walks ONE realistic CrowdStrike Falcon DetectionSummaryEvent through every
 * stage of the documented flow (no AI call, no DB — the AI's OUTPUT is
 * simulated as the parser config it would draft, which is exactly what the
 * generator's validation rails accept or reject):
 *
 *   1. the draft passes validateGeneratedParser with full sample coverage
 *   2. the custom parser engine executes it — core + custom fields extract
 *   3. the normalizer lands custom fields in normalizedPayload.labels
 *   4. a detection rule keyed on a custom field matches; offense grouping
 *      resolves it (both spellings)
 *   5. the ClickHouse row carries the custom_fields map
 *   6. the ExQL CH tier can push the field down and residual-filter on it
 *
 * Run:  npx tsx tests/ai-parser-acceptance.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// A realistic Falcon event-stream detection event, single line as ingested.
const CS_LINE = JSON.stringify({
  metadata: { customerIDString: "abcd1234", offset: 14872, eventType: "DetectionSummaryEvent", eventCreationTime: 1765112401000, version: "1.0" },
  event: {
    ProcessStartTime: 1765112400, ComputerName: "WS-042", DetectName: "Credential Theft",
    DetectDescription: "A process attempted to dump credentials from LSASS", SeverityName: "Critical",
    Severity: 5, FileName: "mimikatz.exe", UserName: "alice", MachineDomain: "CORP",
    SensorId: "0123456789abcdef", LocalIP: "10.1.2.3", Tactic: "Credential Access",
    Technique: "OS Credential Dumping", DetectId: "ldt:0123456789abcdef:38655034604",
  },
});

// The parser config the AI generator would draft for this format — the shape
// POST /api/custom-parsers/ai-generate returns and the analyst saves.
const CS_PARSER = {
  name: "CrowdStrike Falcon DetectionSummaryEvent",
  detectRegex: '"eventType":"DetectionSummaryEvent"',
  detectContains: "DetectionSummaryEvent",
  fieldRules: [
    { field: "user", regex: '"UserName":"([^"]+)"' },
    { field: "sourceIp", regex: '"LocalIP":"([\\d.]+)"' },
    { field: "hostname", regex: '"ComputerName":"([^"]+)"' },
    { field: "level", regex: '"SeverityName":"(\\w+)"', map: { critical: "error", high: "warn", medium: "warn", low: "info" } },
    { field: "message", regex: '"DetectDescription":"([^"]+)"' },
    { field: "detectName", regex: '"DetectName":"([^"]+)"' },
    { field: "sensorId", regex: '"SensorId":"([0-9a-f]+)"' },
    { field: "tactic", regex: '"Tactic":"([^"]+)"' },
    { field: "technique", regex: '"Technique":"([^"]+)"' },
    { field: "detectId", regex: '"DetectId":"([^"]+)"' },
    { field: "fileName", regex: '"FileName":"([^"]+)"' },
  ],
  defaultSource: "crowdstrike-falcon",
  defaultCategory: "edr",
  defaultLevel: "warn",
};

async function main() {
  const { validateGeneratedParser } = await import("../server/customParserGenerator");
  const { testParser } = await import("../server/customParserEngine");
  const { normalizeParsedLine } = await import("../server/logNormalizer");
  const { compileRule, resolveGroupKey } = await import("../server/realtimePipeline");
  const { toClickHouseRow } = await import("../server/batchLogWriter");
  const { extractPushableCountFilters, filterTierRows } = await import("../server/exqlEngine");

  console.log("\n── 1. the generator's rails accept the draft with full coverage ──");
  const validation = validateGeneratedParser(CS_PARSER as any, [CS_LINE]);
  ok(validation.errors.length === 0, `no validation errors (got: ${validation.errors.join("; ")})`);
  ok(validation.matchedLines === 1, "detect regex claims the sample");
  ok(validation.fieldCoverage.sensorId === 1 && validation.fieldCoverage.detectName === 1,
    `custom fields covered (got ${JSON.stringify(validation.fieldCoverage)})`);

  console.log("\n── 2. the engine executes it — core + custom fields ──");
  const { results } = testParser(CS_PARSER as any, [CS_LINE]);
  const parsed = results[0];
  ok(parsed != null, "line parsed");
  ok(parsed?.user === "alice" && parsed?.sourceIp === "10.1.2.3" && parsed?.hostname === "WS-042", "core fields extracted");
  ok(parsed?.level === "error", `SeverityName Critical mapped to error (got ${parsed?.level})`);
  ok(parsed?.fields?.detectName === "Credential Theft", "custom field detectName");
  ok(parsed?.fields?.technique === "OS Credential Dumping", "custom field technique");
  ok(parsed?.fields?.sensorId === "0123456789abcdef", "custom field sensorId");

  console.log("\n── 3. normalizer lands custom fields in labels ──");
  const np = normalizeParsedLine(parsed as any, undefined, CS_LINE);
  ok((np as any)?.labels?.detectName === "Credential Theft", `labels carry the custom fields (got ${JSON.stringify((np as any)?.labels)})`);

  console.log("\n── 4. a rule keyed on the custom field matches and groups ──");
  const entry: any = {
    id: "e1", tenantId: "t1", timestamp: new Date(), source: "crowdstrike-falcon",
    level: "error", category: "edr", message: parsed!.message, hostname: "WS-042", user: "alice",
    normalizedPayload: np, rawPayload: undefined,
  };
  const rule = compileRule({ id: "r1", name: "CS credential theft", severity: "critical", conditions: [
    { field: "detectName", operator: "contains", value: "credential" },
    { field: "tactic", operator: "equals", value: "Credential Access" },
  ] } as any);
  ok(rule(entry, {}), "rule with two custom-field conditions fires");
  ok(resolveGroupKey(entry, "sensorId") === "0123456789abcdef", "offense grouping resolves the custom field");
  ok(resolveGroupKey(entry, "sensor_id") === "0123456789abcdef", "snake_case spelling folds to the same key");

  console.log("\n── 5. the ClickHouse row carries the map ──");
  const row = toClickHouseRow(entry);
  ok(row.custom_fields?.detectId === "ldt:0123456789abcdef:38655034604", `CH custom_fields populated (got ${JSON.stringify(row.custom_fields).slice(0, 120)})`);

  console.log("\n── 6. the ExQL CH tier can search it ──");
  const push = extractPushableCountFilters({ filters: [{ field: "np.labels.detectName", operator: "=", value: "Credential Theft" }], pipes: [] } as any);
  ok(push.ok && push.customFields?.detectName === "Credential Theft", "count fan-out pushes the label equality");
  const kept = filterTierRows(
    [{ id: "x", customFields: row.custom_fields }, { id: "y", customFields: { detectName: "Benign" } }],
    [{ field: "np.labels.detectName", operator: "=", value: "credential theft" } as any],
  );
  ok(kept.length === 1 && kept[0].id === "x", "residual tier filtering keeps only the match (case-folded)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  AI-parser feature acceptance (CrowdStrike event): ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ Paste-a-CrowdStrike-event → parser → fields → rules → storage → search: the whole chain holds!");
  process.exit(0); // engine imports may hold timers open
}

main().catch(e => { console.error("crash:", e); process.exit(2); });
