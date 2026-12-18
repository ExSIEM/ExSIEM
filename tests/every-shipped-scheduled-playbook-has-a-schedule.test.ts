/** ExSIEM — release regression test. */
/**
 * Every shipped scheduled playbook has a schedule, on old installs too.
 *
 * Three of the four shipped `scheduled` playbooks — the weekly executive
 * report, the daily threat-feed health check, the monthly metrics report —
 * were shipped with no schedule. The scheduler skipped them on every tenant,
 * forever, and nothing said the reports were not coming.
 *
 * Section 1 reads the shipped definitions themselves, so a fifth scheduled
 * playbook added without a schedule fails here. Section 2, on a real database,
 * is the upgrade: a seeded copy with no schedule is given the shipped one; a
 * copy with a schedule of its own, and an operator's own playbook, are not
 * touched.
 *
 *   npx tsx tests/every-shipped-scheduled-playbook-has-a-schedule.test.ts   (section 2 needs DATABASE_URL)
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
import cron from "node-cron";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

async function main(): Promise<void> {
  const { OUT_OF_BOX_PLAYBOOKS, fillMissingShippedSchedules } = await import("../server/outOfBoxPlaybooks") as any;
  const { scheduleCadenceOk } = await import("../server/soarScheduler");

  console.log("\n── 1. the shipped definitions ──");
  const scheduled = (OUT_OF_BOX_PLAYBOOKS as any[]).filter((p) => p.triggerType === "scheduled");
  ok(scheduled.length >= 4, `there are shipped scheduled playbooks to check  [${scheduled.length}]`);
  for (const p of scheduled) {
    const s = p.triggerConditions?.schedule;
    ok(typeof s === "string" && cron.validate(s) && scheduleCadenceOk(s), `"${p.name}" has a schedule the scheduler accepts  [${s ?? "none"}]`);
  }
  const by = (n: string) => scheduled.find((p) => p.name === n)?.triggerConditions?.schedule;
  ok(by("Weekly Executive Security Report") === "0 8 * * 1", "the weekly report runs on Mondays, as its description says");
  ok(by("Daily Threat Feed Health Check") === "0 6 * * *", "the daily feed check runs daily");
  ok(by("Monthly Security Metrics Report") === "0 8 1 * *", "the monthly report runs on the 1st");

  console.log("\n── 2. the upgrade, on a real database ──");
  if (!process.env.DATABASE_URL) {
    ok(false, "DATABASE_URL is set (this section updates real playbook rows; without a database nothing here was checked)");
  } else {
    const { db, pool } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    const { purgeTenantVia } = await import("./_tenant-cleanup");
    const T = `sched-gate-${process.pid}`;
    const rows = (r: any) => (Array.isArray(r) ? r : r.rows) as any[];
    const put = async (name: string, o: { template?: boolean; cond?: any } = {}) =>
      rows(await db.execute(sql`INSERT INTO soar_playbooks (tenant_id, name, category, trigger_type, is_template, trigger_conditions)
        VALUES (${T}, ${name}, 'reporting', 'scheduled', ${o.template ?? true}, ${o.cond === undefined ? null : JSON.stringify(o.cond)}::jsonb) RETURNING id`))[0].id as string;
    const cond = async (id: string) => rows(await db.execute(sql`SELECT trigger_conditions AS c FROM soar_playbooks WHERE id = ${id}`))[0].c;
    try {
      await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'Sched Gate', 'sched@local') ON CONFLICT (id) DO NOTHING`);
      const none = await put("Weekly Executive Security Report");
      const empty = await put("Monthly Security Metrics Report", { cond: { timezone: "Europe/Berlin", schedule: "  " } });
      const own = await put("Daily Threat Feed Health Check", { cond: { schedule: "30 2 * * *", timezone: "America/New_York" } });
      const mine = await put("Weekly Executive Security Report", { template: false });
      const other = await put("An operator's own report");
      const n = await fillMissingShippedSchedules();
      ok(n >= 2, `the upgrade filled the copies that had none  [${n}]`);
      ok((await cond(none))?.schedule === "0 8 * * 1" && (await cond(none))?.timezone === "UTC", "a seeded copy with no trigger conditions at all now has the shipped schedule");
      ok((await cond(empty))?.schedule === "0 8 1 * *", "…as does one whose schedule was blank");
      const o = await cond(own);
      ok(o.schedule === "30 2 * * *" && o.timezone === "America/New_York", "a copy an operator gave its own schedule keeps it, time zone and all");
      ok((await cond(mine)) === null, "a playbook of the same name that is not a seeded copy is not touched");
      ok((await cond(other)) === null, "an operator's own scheduled playbook is not touched");
      const again = rows(await db.execute(sql`SELECT count(*)::int AS n FROM soar_playbooks WHERE tenant_id = ${T} AND trigger_conditions->>'schedule' IS NOT NULL`))[0].n;
      await fillMissingShippedSchedules();
      ok(rows(await db.execute(sql`SELECT count(*)::int AS n FROM soar_playbooks WHERE tenant_id = ${T} AND trigger_conditions->>'schedule' IS NOT NULL`))[0].n === again, "a second start changes nothing");
    } finally {
      await purgeTenantVia((q: string, p?: any[]) => pool.query(q, p), T).catch((e: any) => console.log(`  - cleanup: ${e?.message}`));
      await db.execute(sql`DELETE FROM soar_playbooks WHERE tenant_id = ${T}`).catch(() => {});
      await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`).catch(() => {});
    }
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} every shipped scheduled playbook has a schedule: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
