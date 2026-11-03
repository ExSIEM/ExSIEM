/** ExSIEM — release regression test. */
/**
 * OPS-22 — a legal hold must stop the raw-log TTL from deleting the held
 * tenant's only raw copy, not merely warn that it will.
 *
 * After the warm window ClickHouse holds the only raw log line. The retention
 * engine detected held tenants, logged an ERROR and wrote an audit event — and
 * left the table TTL deleting their rows on schedule. The TTL's DELETE now
 * carries `WHERE tenant_id NOT IN (<held>)` (or `WHERE 0` for a platform-wide
 * hold), pushed to the live table whenever the held set changes.
 *
 * Not exercised against a live ClickHouse (none in this environment): the
 * clause and the ALTER sent are asserted against a recording client.
 *
 * Run: npx tsx tests/ops-legal-hold-raw-ttl.test.ts
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
delete process.env.CLICKHOUSE_URL;
const ch: any = await import("../server/clickhouseClient");

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

console.log("\n── the TTL clause exempts held tenants ──");
ok(ch._chHoldWhere([]) === "", "no hold → plain TTL");
ok(ch._chHoldWhere(["t-b", "t-a", "t-a"]) === " WHERE tenant_id NOT IN ('t-a', 't-b')", "held tenants are excluded from DELETE (deduplicated, stable order)");
ok(ch._chHoldWhere(["x"]).includes("'x'") && ch._chHoldWhere(["o'brien"]).includes("'o\\'brien'"), "tenant ids are quoted and escaped");
ok(ch._chHoldWhere(["t-a", "*"]) === " WHERE 0", "a platform-wide hold suspends TTL deletion entirely");

console.log("\n── setRawRetentionHolds pushes the hold to the live table ──");
const sent: string[] = [];
const client = ch.clickhouse;
client.client = { command: async ({ query }: { query: string }) => { sent.push(query); } };
ok(await client.setRawRetentionHolds(["tenant-held"]) === true, "the hold is applied");
ok(sent.length === 1 && /ALTER TABLE security_logs MODIFY TTL .* DELETE WHERE tenant_id NOT IN \('tenant-held'\)/.test(sent[0]),
  `the ALTER carries the exemption (${sent[0]?.replace(/\s+/g, " ").slice(0, 140)})`);
ok(/DELETE WHERE tenant_id NOT IN \('tenant-held'\)/.test(ch._chTtlClauseForTests()), "…and so does every later TTL (raise, reconcile, create)");
await client.setRawRetentionHolds(["tenant-held"]);
ok(sent.length === 1, "an unchanged hold set is not re-sent");
client.client = { command: async () => { throw new Error("ch down"); } };
ok(await client.setRawRetentionHolds(["tenant-held", "t2"]) === false, "a failed ALTER is reported, so the engine keeps the at-risk alarm");
client.client = { command: async ({ query }: { query: string }) => { sent.push(query); } };
await client.setRawRetentionHolds([]);
ok(sent.length === 2 && !/WHERE/.test(sent[1]), "releasing every hold restores the plain TTL");
client.client = null;

console.log("\n── the retention engine enforces instead of only warning ──");
const re = readFileSync(join(process.cwd(), "server", "retentionEngine.ts"), "utf8");
ok(/const holdsApplied = await clickhouse\.setRawRetentionHolds\(heldTenantIds\);/.test(re), "reconcileClickHouseHorizon applies the hold set");
ok(/if \(result\.holds\.length && !holdsApplied\)/.test(re), "the ERROR + audit event remain for a hold that could not be applied");

console.log(`\nOPS legal hold raw TTL: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
