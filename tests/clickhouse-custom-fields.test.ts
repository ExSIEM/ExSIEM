/**
 * ClickHouse custom_fields mapping — toCustomFieldsMap / toClickHouseRow
 *
 * Custom fields extracted by tenant custom parsers land in
 * normalizedPayload.labels; the ClickHouse row now persists them in the
 * custom_fields Map column so the at-scale tier can filter with
 * custom_fields['key'] = 'value'. These tests pin the mapping: sourced from
 * labels, scalars only, bounded (32 keys / 512-char values), empty map when
 * nothing applies.
 *
 * Run:  npx tsx tests/clickhouse-custom-fields.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { toCustomFieldsMap, toClickHouseRow } = await import("../server/batchLogWriter");

  console.log("\n── labels become the custom_fields map ──");
  const log: any = {
    id: "x", tenantId: "t", timestamp: new Date(), source: "acmeedr", level: "warn",
    category: "edr", message: "m",
    normalizedPayload: { labels: { sensorId: "SEN-42", detectName: "CredentialTheft", bytesOut: 4096 } },
    rawPayload: { parserUsed: "custom:AcmeEDR" },
  };
  const cf = toCustomFieldsMap(log);
  ok(cf.sensorId === "SEN-42", `sensorId mapped (got ${cf.sensorId})`);
  ok(cf.bytesOut === "4096", `numeric label stringified (got ${cf.bytesOut})`);

  console.log("\n── non-scalars dropped, values capped, keys bounded ──");
  const many: Record<string, any> = { obj: { a: 1 }, arr: [1], nul: null, empty: "", big: "v".repeat(2000) };
  for (let i = 0; i < 50; i++) many[`k${i}`] = `v${i}`;
  const bounded = toCustomFieldsMap({ normalizedPayload: { labels: many } });
  ok(!("obj" in bounded) && !("arr" in bounded) && !("nul" in bounded) && !("empty" in bounded), "non-scalar/empty labels dropped");
  ok((bounded.big ?? "").length <= 512, `value capped (got ${bounded.big?.length})`);
  ok(Object.keys(bounded).length <= 32, `key count capped (got ${Object.keys(bounded).length})`);

  console.log("\n── no labels → empty map, never undefined ──");
  ok(JSON.stringify(toCustomFieldsMap({})) === "{}", "no payload → {}");
  ok(JSON.stringify(toCustomFieldsMap({ normalizedPayload: {} })) === "{}", "no labels → {}");
  ok(JSON.stringify(toCustomFieldsMap({ normalizedPayload: { labels: "bogus" } })) === "{}", "non-object labels → {}");

  console.log("\n── toClickHouseRow carries the map ──");
  const row = toClickHouseRow(log);
  ok(row.custom_fields?.sensorId === "SEN-42", "row.custom_fields populated from labels");
  const emptyRow = toClickHouseRow({ id: "y", tenantId: "t", timestamp: new Date(), source: "s", level: "info", category: "c", message: "m" });
  ok(JSON.stringify(emptyRow.custom_fields) === "{}", "row without labels gets an empty map");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ClickHouse custom_fields mapping: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ All ClickHouse custom-fields mapping tests passed!");
  process.exit(0); // batchLogWriter import may hold timers open
}

main().catch(e => { console.error("crash:", e); process.exit(2); });
