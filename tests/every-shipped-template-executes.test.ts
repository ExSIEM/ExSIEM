/** ExSIEM — release regression test. */
/**
 * Every query the ExQL Explorer's template picker offers RUNS.
 *
 * tests/exql-help-examples-validate.test.ts proves the 352 shipped examples
 * pass the engine's own validator. Validation is a parse: it cannot see a
 * pattern Postgres rejects, a cast that fails, or a column that does not exist
 * on the source. Executed against a live database, one of them did not run:
 *
 *     windows last 24h | where message regex 'run(once)?\\key' | timeline | head 30
 *       → Query failed: invalid regular expression: invalid escape \ sequence
 *
 * The template means `RunOnce\Key`, a registry Run-key persistence write. A
 * quoted value unescapes `\\` to one backslash before the pattern reaches
 * Postgres, so a regex that must match a literal backslash needs FOUR in the
 * query text — the template had two, and the picker handed analysts a query
 * that refuses. (Measured: two → refused, four → matches.)
 *
 * This gate executes all of them. It also requires that none carries a REFUSED
 * -pattern warning (server/exqlPatternRefusals.ts), which catches the subtler
 * sibling: a pattern the engine's own ReDoS guard rejects still "runs" and
 * answers zero, so executability alone would not have caught it.
 *
 * Run: DATABASE_URL=… npx tsx tests/every-shipped-template-executes.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the shipped-template execution sweep")) process.exit(0);
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-tmpl-${randomUUID().slice(0, 8)}`;

/** A handful of rows, so the sweep runs over a populated table rather than an empty one. */
async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "shipped-template sweep", `${TENANT}@example.test`]);
  const np = {
    event: { code: "4688", action: "process-start" },
    winlog: { event_id: "4688", event_data: { NewProcessName: "C:\\Windows\\System32\\cmd.exe", SubjectUserName: "jdoe" } },
    host: { name: "dc-01" }, process: { name: "cmd.exe", command_line: "cmd /c whoami" },
    source: { ip: "10.0.0.5", geo: { country_iso_code: "US" } }, dns: { question: { name: "a.example.test" } },
  };
  for (let i = 0; i < 8; i++) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message,
         source_ip, destination_ip, port, protocol, action, "user", threat_score, normalized_payload)
       VALUES ($1,$2,now() - ($3 * interval '7 minutes'),$4,$5,'process',$6,'10.0.0.5','10.0.0.1',445,'tcp','allow','jdoe',$7,$8)`,
      [`${TENANT}-${i}`, TENANT, i, i % 2 ? "windows" : "sysmon", i % 3 ? "info" : "warn",
       String.raw`Registry value set: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\Key = evil.exe`,
       i, JSON.stringify(np)],
    );
  }
}

async function main(): Promise<void> {
  const { executeExQL } = await import("../server/exqlEngine");
  const { EXQL_SYNTAX_HELP } = await import("../server/exqlSyntaxHelp");

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    const examples: any[] = (EXQL_SYNTAX_HELP as any).examples ?? [];
    ok(examples.length > 300, `the sweep reads the real catalogue  [${examples.length} examples]`);

    console.log("\n=== every shipped template executes ===");
    const refused: string[] = [];
    const warned: string[] = [];
    let ran = 0;
    for (const e of examples) {
      const q = typeof e === "string" ? e : (e?.query ?? "");
      if (!q) continue;
      ran++;
      let r: any;
      try { r = await executeExQL(q, TENANT); }
      catch (err: any) { refused.push(`${q.slice(0, 70)} → THREW ${String(err?.message).slice(0, 60)}`); continue; }
      if (!r?.success) refused.push(`${q.slice(0, 70)} → ${String(r?.error).slice(0, 70)}`);
      const pat = (r?.warnings ?? []).find((w: string) => w.startsWith("The pattern "));
      if (pat) warned.push(`${q.slice(0, 60)} → ${pat.slice(0, 60)}`);
    }
    ok(ran === examples.length, `all ${examples.length} carried a query  [${ran}]`);
    ok(refused.length === 0,
      `none is refused at execution  [${refused.length}${refused.length ? ": " + refused.slice(0, 3).join(" | ") : ""}]`);
    ok(warned.length === 0,
      `and none carries a pattern the engine refuses  [${warned.length}${warned.length ? ": " + warned.slice(0, 2).join(" | ") : ""}]`);

    console.log("\n=== the template that could not run, specifically ===");
    {
      // Two backslashes in the query text reach Postgres as one and are an
      // invalid escape; four reach it as two, which is one literal backslash.
      const two = await executeExQL(String.raw`windows last 24h | where message regex 'run(once)?\\key' | count`, TENANT) as any;
      ok(two.success === false && /invalid regular expression|invalid escape/i.test(String(two.error)),
        `two backslashes is still refused, and says so  [${String(two.error).slice(0, 70)}]`);
      const four = await executeExQL(String.raw`windows last 24h | where message regex 'run(once)?\\\\key' | count`, TENANT) as any;
      ok(four.success === true && Number(four.rows?.[0]?.count) > 0,
        `four matches the RunOnce\\Key records  [${JSON.stringify(four.rows?.[0])}]`);
    }

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, TENANT);
    const residue = await tenantResidue(pool as any, TENANT);
    ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n=== every-shipped-template-executes: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
