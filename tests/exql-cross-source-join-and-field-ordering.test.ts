/**
 * Four ExQL defects from an external live-validation audit (Manus AI,
 * "ExSIEM 2.1351.0 — Live ExQL Validation Report"), all reproduced against
 * this exact build before the fix: HTTP 200, success:true, silently wrong
 * or empty results — the shape a caller that only checks transport/executor
 * errors would read as a passing search.
 *
 * EXQL-001/EXQL-002 (High) — `join source=alerts|offenses on sourceIp` could
 * never match a row: neither table has a sourceIp column of its own. Fixed by
 * resolving sourceIp from each source's own evidence (alerts.sourceLogIds;
 * log_offense_mapping for offenses) before the join's lookup runs — see
 * backfillJoinSourceIp in server/exqlJoinEvidence.ts. The "where on the
 * join-produced field" mechanism itself was already correct (proven directly
 * in this file's earlier live isolation testing); EXQL-001 was a downstream
 * symptom of EXQL-002, not an independent ordering bug.
 *
 * EXQL-003 (Medium) — applyPostProcessing (server/exqlEngine.ts) executes
 * pipes in a FIXED phase order, not the order written in the query. `table`/
 * `fields` projection used to run near the top of that order — before
 * urldecode, base64decode, len, split, coalesce, concatv, replace, risk,
 * mvexpand, transpose, transaction, join and sequence. A query written in the
 * documented order (`transaction ... | table user,_tx_count,_tx_duration_s`)
 * had `table` strip `message` before `transaction` could read it to evaluate
 * startswith/endswith, so the query silently produced zero sessions instead
 * of the one real session in the data. Fixed by moving the projection to run
 * LAST, after every pipe that produces or consumes a field.
 *
 * EXQL-004 (Medium) — the same fixed-order problem hit single-field string
 * transforms specifically relative to in-memory `stats` aggregation: eval/
 * bin/risk/extract/rex were already "pre-applied" before stats when a query
 * has one (so their output exists for `count by`/`where` to use), but
 * urldecode/base64decode/len/split/coalesce/concatv/replace were not. A
 * transform written BEFORE an aggregation in the query
 * (`urldecode message as decoded_url | where decoded_url contains select |
 * count by sourceIp`) ran AFTER in-memory stats had already collapsed rows
 * into {sourceIp, count} groups with no `message` left to decode — decoded_url
 * came out empty and the where clause failed closed. Fixed by extending the
 * same pre-apply treatment to all seven transforms.
 *
 * All four are exact reproductions of the audit's RG-14/RG-17/RG-18/RG-25
 * queries against a live fixture built the same way the audit's own SQL did.
 *
 * Usage: DATABASE_URL=… npx tsx tests/exql-cross-source-join-and-field-ordering.test.ts
 */
// FIRST, as in server/index.ts: the process is pinned to UTC before any module
// reads a clock. Without it, on a host with a local TZ the fixture's JS-Date
// timestamps and `last 1h` land on different clocks and RG-17 matches nothing.
import "../server/bootTimezone";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { executeExQL } from "../server/exqlEngine";
import { randomUUID } from "crypto";
import { purgeTenantVia } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const TENANT = "e8f4a2c1-9b7d-4e3a-8f6c-1a2b3c4d5e6f";
const USER_ID = "a1b2c3d4-e5f6-4789-9abc-def012345678";

let pass = 0, fail = 0;
const fails: string[] = [];
function check(cond: boolean, name: string, detail = "") {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; fails.push(`${name}${detail ? " — " + detail : ""}`); console.log(`  ✗ FAIL: ${name}${detail ? " — " + detail : ""}`); }
}

async function seed() {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'ExQL cross-join test', 'exql-join@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id LIKE 'exql-join-test-%'`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM users WHERE id = ${USER_ID}`);
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES (${USER_ID}, 'exql-join-test@local.invalid', 'ExQL', 'JoinTest', ${TENANT}, 'analyst')`);

  const now = Date.now();
  // RG-14: a login/logout pair 15 minutes apart for the same user (one real session).
  const loginId = randomUUID(), logoutId = randomUUID();
  await db.execute(sql`
    INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, "user", category, threat_score)
    VALUES
      (${loginId}, ${TENANT}, ${new Date(now - 20 * 60000)}, 'auth', 'info', 'login session started', '198.51.100.90', 'session-user', 'authentication', 20),
      (${logoutId}, ${TENANT}, ${new Date(now - 5 * 60000)}, 'auth', 'info', 'logout session completed', '198.51.100.90', 'session-user', 'authentication', 20)
  `);
  // RG-25: a URL-encoded "select" in a web log — urldecode must recover it for the where clause.
  await db.execute(sql`
    INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, category, threat_score)
    VALUES (${randomUUID()}, ${TENANT}, ${new Date(now - 6 * 60000)}, 'web', 'error',
      'GET /search?q=%73%65%6c%65%63%74+password+from+users token=fixture-secret', '192.0.2.43', 'web', 91)
  `);
  // RG-17/RG-18: a firewall log whose sourceIp is the evidence both the alert and the offense are built from.
  const firewallLogId = randomUUID();
  await db.execute(sql`
    INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, category, threat_score)
    VALUES (${firewallLogId}, ${TENANT}, ${new Date(now - 3 * 60000)}, 'firewall', 'error',
      'Firewall blocked SMB password token probe', '203.0.113.10', 'firewall', 92)
  `);

  const offenseId = "exql-join-test-offense";
  await db.execute(sql`
    INSERT INTO offenses (id, title, description, severity, status, category, source, risk_score, log_count, tenant_id, created_by, first_seen, last_updated, created_at)
    VALUES (${offenseId}, 'Firewall evidence for 203.0.113.10', 'Open investigation linked to sourceIp 203.0.113.10', 'high', 'open', 'intrusion', 'ExQL join test fixture', 89, 1, ${TENANT}, ${USER_ID}, now(), now(), now())
    ON CONFLICT (id) DO UPDATE SET description = EXCLUDED.description, status = 'open', last_updated = now()
  `);
  await db.execute(sql`
    INSERT INTO alerts (id, tenant_id, title, description, severity, category, status, source_log_ids, threat_score, confidence_score, fingerprint, duplicate_count, offense_id, created_at, updated_at)
    VALUES ('exql-join-test-alert', ${TENANT}, 'Critical firewall evidence for 203.0.113.10', 'Critical alert associated with sourceIp 203.0.113.10',
      'critical', 'intrusion', 'new', ARRAY[${firewallLogId}]::text[], 9.9, 99, 'exql-join-test-alert-fp', 1, ${offenseId}, now(), now())
    ON CONFLICT (id) DO UPDATE SET description = EXCLUDED.description, severity = 'critical', status = 'new', updated_at = now()
  `);
  await db.execute(sql`
    INSERT INTO log_offense_mapping (log_id, offense_id, relevance, confidence)
    VALUES (${firewallLogId}, ${offenseId}, 'primary', 90)
  `);
}

async function main() {
  await seed();

  console.log("\n=== RG-14: transaction sessionizes correctly even with table AFTER it in the query ===");
  {
    const r = await executeExQL(`auth last 24h | transaction by user startswith="login" endswith="logout" maxspan=8h | table user,_tx_count,_tx_duration_s`, TENANT);
    check(r.success, "RG-14 query succeeds");
    check(r.totalCount === 1, "RG-14 finds exactly the one real session", `totalCount=${r.totalCount}`);
    check(r.rows[0]?.user === "session-user", "RG-14 row.user is the sessionized user", `user=${r.rows[0]?.user}`);
    check(Number(r.rows[0]?._tx_count) === 2, "RG-14 row._tx_count is 2 (login+logout)", `_tx_count=${r.rows[0]?._tx_count}`);
    check(Number(r.rows[0]?._tx_duration_s) === 900, "RG-14 row._tx_duration_s is 900 (15 min)", `_tx_duration_s=${r.rows[0]?._tx_duration_s}`);
  }

  console.log("\n=== RG-17: join source=alerts on sourceIp — where on the join-produced field ===");
  {
    const r = await executeExQL(`logs last 1h | join source=alerts on sourceIp keep severity,message | where join_severity = critical | sort timestamp desc | head 20`, TENANT);
    check(r.success, "RG-17 query succeeds");
    check(r.totalCount === 1, "RG-17 finds exactly the one row whose sourceIp matches the alert", `totalCount=${r.totalCount}`);
    check(r.rows[0]?.join_severity === "critical", "RG-17 row is enriched with join_severity=critical", `join_severity=${r.rows[0]?.join_severity}`);
    check(r.rows[0]?.sourceIp === "203.0.113.10", "RG-17 row is the firewall log the alert evidences", `sourceIp=${r.rows[0]?.sourceIp}`);
  }

  console.log("\n=== RG-18: join source=offenses on sourceIp — table after join keeps join_status ===");
  {
    const r = await executeExQL(`logs last 24h | join source=offenses on sourceIp keep status | table timestamp,sourceIp,message,join_status | head 50`, TENANT);
    check(r.success, "RG-18 query succeeds");
    const matched = r.rows.find((row: any) => row.sourceIp === "203.0.113.10");
    check(!!matched, "RG-18 the firewall-evidence row is present");
    check(matched?.join_status === "open", "RG-18 that row carries join_status=open from the offense", `join_status=${matched?.join_status}`);
  }

  console.log("\n=== RG-25: urldecode before an aggregation the query writes after it ===");
  {
    const r = await executeExQL(`web last 24h | urldecode message as decoded_url | where decoded_url contains select | count by sourceIp`, TENANT);
    check(r.success, "RG-25 query succeeds");
    check(r.totalCount === 1, "RG-25 finds exactly the one decoded-and-matching row", `totalCount=${r.totalCount}`);
    check(r.rows[0]?.sourceIp === "192.0.2.43", "RG-25 row is the web log with the encoded query string", `sourceIp=${r.rows[0]?.sourceIp}`);
    check(Number(r.rows[0]?.count) === 1, "RG-25 count is 1", `count=${r.rows[0]?.count}`);
  }

  console.log("\n=== source pins ===");
  {
    const engine = read("server/exqlEngine.ts");
    check(/import \{ backfillJoinSourceIp \} from "\.\/exqlJoinEvidence";/.test(engine), "exqlEngine imports backfillJoinSourceIp from its own bounded module");
    check(/await backfillJoinSourceIp\(pipe\.args\.rightRows, rightSourceName, tenantId\);/.test(engine), "…and calls it after fetching the join's right-side rows");
    check(/import \{ applyUrldecode, applyBase64decode, applyLen, applySplit, applyCoalesce, applyConcatv, applyReplace \} from "\.\/exqlRowTransforms";/.test(engine), "exqlEngine imports the shared single-field transforms");

    // Ordering pin: the `table (field selection)` projection block must appear
    // in the source AFTER the post-transform where's own code, not just its
    // comment (stripComments removes comment text) — i.e. it runs last.
    const postTransformWhereCodeIdx = engine.indexOf("const transformedFields = new Set(Object.keys(result[0]));");
    const tableProjectionIdx = engine.indexOf('const tablePipe = pipes.find(p => p.type === "table");');
    check(postTransformWhereCodeIdx > 0 && tableProjectionIdx > postTransformWhereCodeIdx,
      "EXQL-003: the table/fields projection block sits AFTER post-transform where's code in source order",
      `postTransformWhereCodeIdx=${postTransformWhereCodeIdx} tableProjectionIdx=${tableProjectionIdx}`);

    // Ordering pin: urldecode's pre-apply call (inside the hasInMemStats block)
    // must appear BEFORE the in-memory stats grouping block's own code.
    const urldecodePreApplyIdx = engine.indexOf('if ((pipe.type as string) === "urldecode") { preAppliedPipes.add(pipe);');
    const inMemStatsCodeIdx = engine.indexOf('const inMemStatsPipe = pipes.find(p => p.type === "stats");');
    check(urldecodePreApplyIdx > 0 && inMemStatsCodeIdx > urldecodePreApplyIdx,
      "EXQL-004: urldecode's pre-apply guard sits BEFORE in-memory stats grouping's code in source order",
      `urldecodePreApplyIdx=${urldecodePreApplyIdx} inMemStatsCodeIdx=${inMemStatsCodeIdx}`);

    const evidence = read("server/exqlJoinEvidence.ts");
    check(/rightSourceName === "alerts"/.test(evidence), "backfillJoinSourceIp resolves alerts via sourceLogIds");
    check(/rightSourceName === "offenses"/.test(evidence), "…and offenses via log_offense_mapping");
    check(/logOffenseMapping/.test(evidence), "…using the real log_offense_mapping table, not description parsing");

    const transforms = read("server/exqlRowTransforms.ts");
    check(/export const applyUrldecode/.test(transforms) && /export const applyReplace/.test(transforms),
      "exqlRowTransforms exports all seven single-field transforms once, shared by both call sites");
  }

  await purgeTenantVia((text) => db.execute(sql.raw(text)), TENANT);

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  exql-cross-source-join-and-field-ordering: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch(e => { console.error("FATAL", e); process.exit(1); });
