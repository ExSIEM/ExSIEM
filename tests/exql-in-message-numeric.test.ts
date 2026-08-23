/**
 * ExQL `in` on the free-text `message` column must substring-match numeric terms,
 * not compile to exact string-equality (server/exqlEngine.ts buildCondition).
 *
 * `message` holds whole log lines. The `in` operator had an all-numeric short-circuit
 * (inArray(col, [4624,...])) that ran BEFORE the message substring branch, so
 * `message in 4624,4625` compiled to `message IN ('4624','4625')` — exact equality on
 * a full log line — and silently returned 0 rows: a detection-evasion false negative
 * for a realistic hunt (Windows Event IDs, ports named in raw text). The fix guards the
 * numeric short-circuit with `validField !== "message"` so message routes to the
 * substring branch regardless of term shape; real numeric columns (port) still use the
 * exact integer IN list.
 *
 * Drives the REAL executeExQL against REAL security_logs.
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/exql-in-message-numeric.test.ts
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { executeExQL } from "../server/exqlEngine";
import { randomUUID } from "crypto";
import { purgeTenantVia } from "./_tenant-cleanup";

const TENANT = "9a9a9a9a-1b1b-2c2c-3d3d-4e4e4e4e4e4e";
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; fails.push(m); console.log("  ❌", m); } };

async function seed(): Promise<void> {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'ExQL IN Test', 'exqlin@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
  const now = new Date();
  const add = async (o: any) => {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, destination_ip, port, action, "user", category)
      VALUES (${randomUUID()}, ${TENANT}, ${now}, ${o.source ?? "win"}, ${o.level ?? "info"}, ${o.message ?? ""}, ${null}, ${null}, ${o.port ?? null}, ${null}, ${null}, ${o.category ?? "general"})`);
  };
  // Windows security log lines mentioning Event IDs in the free-text message.
  await add({ message: "An account was successfully logged on. EventID 4624 user=alice" });
  await add({ message: "An account failed to log on. EventID 4625 user=bob" });
  await add({ message: "An account was logged off. EventID 4634 user=carol" });
  await add({ message: "Windows Firewall dropped a packet. EventID 5152" }); // not in the hunt list
  // Rows with a real numeric `port` column for the port-IN control.
  await add({ message: "ssh connection", port: 22 });
  await add({ message: "rdp connection", port: 3389 });
  await add({ message: "https connection", port: 443 });
}

async function count(query: string): Promise<number> {
  const r: any = await executeExQL(query, TENANT);
  // executeExQL returns rows + totalCount; use the row set length as the ground truth.
  const rows = r?.results ?? r?.rows ?? r?.logs ?? [];
  return Array.isArray(rows) ? rows.length : Number(r?.totalCount ?? 0);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping (runs in the db-simulation CI job)."); process.exit(0); }
  await seed();

  // The headline: message IN <numeric list> must substring-match the 3 lines that
  // mention those Event IDs (pre-fix this returned 0).
  const n1 = await count("message in 4624,4625,4634");
  ok(n1 === 3, `message in 4624,4625,4634 matches the 3 lines mentioning those Event IDs (got ${n1})`);

  // A single numeric term against message also substring-matches (not exact-equality).
  const n2 = await count("message in 4625");
  ok(n2 === 1, `message in 4625 matches the one line mentioning 4625 (got ${n2})`);

  // An Event ID present in NO line returns 0 — the operator still discriminates.
  const n3 = await count("message in 9999");
  ok(n3 === 0, `message in 9999 (absent) correctly matches nothing (got ${n3})`);

  // Control: a real numeric column (port) still uses the exact integer IN list.
  const n4 = await count("port in 22,3389");
  ok(n4 === 2, `port in 22,3389 still exact-matches the 2 numeric-port rows (got ${n4})`);

  // Control: mixed/keyword message IN was already correct and stays correct.
  const n5 = await count("message in 4624,firewall");
  ok(n5 >= 1, `message in 4624,firewall (mixed) substring-matches as before (got ${n5})`);

  // A test that creates a tenant owns removing it (B52-TEST-001): a leaked
  // tenant carries a full out-of-box rule library and skews every later test
  // that shares this database.
  await purgeTenantVia((text) => db.execute(sql.raw(text)), TENANT);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ExQL IN on message (numeric terms): ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ message IN with numeric terms substring-matches log lines; real numeric columns still use exact IN.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
