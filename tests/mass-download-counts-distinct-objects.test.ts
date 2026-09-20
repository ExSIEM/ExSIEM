// ── The mass-download rule must count OBJECTS, and the object must survive ──
//
// `Cloud Storage Mass File Download` claims "one user pulled a hundred or more
// DIFFERENT objects out of cloud storage inside ten minutes". That claim rests
// on two things that can each fail in complete silence:
//
//   · `uniqueField: "object_key"` resolves only through PAYLOAD_FIELD_PATHS'
//     `file.path` / `file.name`, and a uniqueField that resolves to "" on every
//     candidate counts ZERO forever — the rule never fires however much is
//     taken;
//   · if the uniqueField were dropped or misspelled, the rule degrades to a
//     plain EVENT count, and a hundred reads of ONE object — an application
//     polling a config file — would alert as mass exfiltration.
//
// The first failure was live until this test was written. The CloudTrail
// composer put the S3 object into the MESSAGE (`bucket=… objectKey=…`) and into
// no field, so the normalized record had `file: null` and the pivot resolved to
// "" on every S3 data event. The rule could match the condition — the probe said
// HIT — and still never fire, because matching and counting are different
// questions and only this test asks the second one.
//
// Run: tsx tests/mass-download-counts-distinct-objects.test.ts   (needs DATABASE_URL)

import { randomUUID } from "crypto";
import { Client } from "pg";
import * as rp from "../server/realtimePipeline";
import { parseLogLine } from "../server/logParsers";
import { normalizeParsedLine } from "../server/logNormalizer";

const RULE = "Cloud Storage Mass File Download";
const TENANT = "massdl-test";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, what: string) {
  if (cond) { passed++; console.log(`  ✓ ${what}`); }
  else { failed++; fails.push(what); console.log(`  ✗ FAIL: ${what}`); }
}

/** A real CloudTrail S3 data event, as AWS delivers one. */
const line = (user: string, key: string) => JSON.stringify({
  eventVersion: "1.08",
  eventTime: "2026-09-19T14:22:10Z",
  eventSource: "s3.amazonaws.com",
  eventName: "GetObject",
  userIdentity: { type: "IAMUser", userName: user },
  requestParameters: { bucketName: "contoso-finance", key },
  sourceIPAddress: "203.0.113.7",
  recipientAccountId: "123456789012",
});

/** The event ingest would produce for a raw line: parsed, then NORMALISED. */
function build(raw: string) {
  const p: any = parseLogLine(raw);
  let np: any;
  try { np = normalizeParsedLine(p as any, undefined, raw); } catch { np = undefined; }
  return {
    tenantId: TENANT, source: p?.source ?? "unknown", level: p?.level ?? "info",
    category: p?.category ?? "general", message: p?.message ?? "",
    sourceIp: p?.sourceIp ?? null, destinationIp: p?.destinationIp ?? null,
    user: p?.user ?? null, port: p?.port ?? null, protocol: p?.protocol ?? null,
    action: p?.action ?? null,
    normalizedPayload: np, rawPayload: { raw }, timestamp: new Date(),
  } as any;
}

async function main() {
  const url = process.env.DATABASE_URL;
  if (!url) { console.error("DATABASE_URL is required"); process.exit(2); }
  const c = new Client({ connectionString: url });
  await c.connect();

  await c.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "Mass Download Test", "massdl@local"]);
  await c.query(
    `INSERT INTO users (id, email, first_name, last_name, is_active)
     VALUES ('system','system@exsiem.local','ExSIEM','System',false) ON CONFLICT (id) DO NOTHING`);

  await rp.ensureRulesLoaded(60_000);
  const all = (rp as any)._compiledRulesSnapshot() as any[];
  // A near-empty library would make every assertion below pass for the wrong
  // reason — the trap tools/rule-firing-probe.ts refuses on.
  ok(all.length >= 200, `the rule library loaded  [${all.length} compiled rules]`);

  const def = all.find((r) => r.name === RULE && (r.tenantId || "") === "default");
  ok(!!def, `"${RULE}" is in the library`);
  if (!def) { await c.end(); return report(); }

  ok(def.uniqueField === "object_key",
    `…and counts DISTINCT objects, not reads  [uniqueField=${JSON.stringify(def.uniqueField)}]`);
  ok(def.groupByField === "user",
    `…per user, which is who an exfiltration is attributed to  [groupBy=${JSON.stringify(def.groupByField)}]`);
  ok((def.threshold ?? 1) >= 50,
    `…and needs a mass of them  [threshold=${def.threshold}]`);

  // The pivot, on the record the rule is about. This is the assertion the
  // parser fix exists for: before it, `file` normalized to null on every S3
  // data event and this resolved to "".
  {
    const ev = build(line("jdoe", "exports/customers.csv"));
    ok(rp.resolveGroupKey(ev as any, "object_key") === "exports/customers.csv",
      "the uniqueField pivot resolves to the S3 OBJECT KEY on a real CloudTrail data event");
    ok(rp.resolveGroupKey(ev as any, "user") === "jdoe",
      "…and the groupBy pivot resolves to the IAM user who read it");

    // The other object store, whose identity lives in the request URI and
    // nowhere else. Asserted here rather than in a source-text check, because
    // "the parser reads the URI" is a claim about behaviour.
    const az = build(JSON.stringify({
      category: "StorageRead", operationName: "GetBlob",
      uri: "https://contosostore.blob.core.windows.net/backups/db.bak",
      callerIpAddress: "203.0.113.7", identity: { type: "OAuth", tokenHash: "a1" },
    }));
    ok(rp.resolveGroupKey(az as any, "object_key") === "db.bak",
      "…and an Azure blob read resolves to the BLOB, which Azure states only in the request URI");
  }

  const rule = { ...def, tenantId: TENANT };
  const wipe = async () => {
    await c.query(`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id=$1)`, [TENANT]);
    await c.query(`DELETE FROM alerts WHERE tenant_id=$1`, [TENANT]);
    await c.query(`DELETE FROM offenses WHERE tenant_id=$1`, [TENANT]);
    await c.query(`DELETE FROM security_logs WHERE tenant_id=$1`, [TENANT]);
  };

  /** Ingest one GetObject per key, then ask the engine whether the window fired. */
  async function run(keys: string[], user: string): Promise<boolean> {
    await wipe();
    let last: any = null;
    const now = Date.now();
    for (let i = 0; i < keys.length; i++) {
      const raw = line(user, keys[i]);
      const ev = build(raw);
      // Inside the rule's ten-minute window, oldest first.
      ev.timestamp = new Date(now - (keys.length - i) * 3_000);
      await c.query(
        `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message,
           source_ip, destination_ip, "user", raw_payload, normalized_payload)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
        [randomUUID(), TENANT, ev.timestamp, ev.source, ev.level, ev.category, ev.message,
         ev.sourceIp, ev.destinationIp, ev.user, JSON.stringify({ raw }),
         ev.normalizedPayload ? JSON.stringify(ev.normalizedPayload) : null]);
      last = ev;
    }
    const before = Number((await c.query(
      `SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1 AND correlation_rule_id=$2`,
      [TENANT, rule.id])).rows[0].n);
    try { await (rp as any).fireIfThresholdMet(rule, last); } catch (e) { console.log("    (fire threw:", String(e).slice(0, 120), ")"); }
    const after = Number((await c.query(
      `SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1 AND correlation_rule_id=$2`,
      [TENANT, rule.id])).rows[0].n);
    return after > before;
  }

  const n = Number(def.threshold ?? 100);
  const distinct = (count: number, prefix: string) =>
    Array.from({ length: count }, (_, i) => `${prefix}/record-${i}.csv`);

  // ── The claim.
  ok(await run(distinct(n, "exports"), "jdoe"),
    `${n} DIFFERENT objects read by one user raises the alert — the mass itself`);

  // ── The discrimination, and the reason this file exists. An application
  // polling one object all day is not an exfiltration, and a plain event count
  // would call it one.
  ok(!(await run(Array.from({ length: n }, () => "config/app-settings.json"), "svc_app")),
    `…and ${n} reads of the SAME object does NOT, because the count is over distinct keys`);

  // ── Below the threshold, so the number is doing work rather than decorating.
  ok(!(await run(distinct(n - 1, "exports"), "jdoe")),
    `…and ${n - 1} objects stays quiet, so the threshold is not ornamental`);

  await wipe();
  await c.end();
  return report();
}

function report() {
  console.log(`\nmass download: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("The mass is counted in objects, not in reads.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
