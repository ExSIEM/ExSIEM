/**
 * A scheduled report's run records how it really went, Run now delivers the
 * same way the cron does, and the row says when the next run is.
 *
 * WHAT WAS WRONG. server/reportScheduler.ts:287-301 e-mailed, logged any
 * failure, and then recorded "ok" — a run whose mail never left (no
 * SENDGRID_API_KEY: emailService.ts:481-484 returned false) looked delivered.
 * runReportNow (:448-484) never e-mailed, so it proved nothing. next_run_at
 * existed in the DDL (:116) and was written only by server/demoSeeder.ts; the
 * page declared the field (scheduled-reports.tsx:41) and had no column for
 * it. The Run-now download link lived only in a toast; every row's Play spun
 * while any one ran; Last Run rendered with no zone beside presets labelled
 * UTC.
 *
 * WHAT THIS PINS. Sections 1–3 drive executeSchedule() and runReportNow()
 * against a real database with a STUBBED renderer, artifact store and mailer:
 * a mailer that does not send → last_status "failed" with the reason, the
 * artifact still stored and the next run stamped; a mailer that sends → "ok";
 * no recipients → "ok" and said so; Run now goes through the same step and
 * answers with the delivery. Section 4 drives the REAL POST /api/scheduled-
 * reports and checks next_run_at is set on save. Section 5 pins nextCronRun()
 * and the page.
 *
 * Run: DATABASE_URL=… npx tsx tests/scheduled-report-run-tells-the-truth.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real scheduler against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const tenant = randomUUID();
const admin = randomUUID();

async function cleanup() {
  await pool.query(`DELETE FROM scheduled_reports WHERE tenant_id = $1`, [tenant]).catch(() => {});
  await purgeTenant(pool, tenant).catch(() => {});
}

async function main() {
  const { executeSchedule, runReportNow, initReportScheduler, nextCronRun, stopReportScheduler } = await import("../server/reportScheduler");
  await initReportScheduler();
  stopReportScheduler();

  const stub = (mail: { sent: boolean; reason: string | null }) => ({
    render: async () => Buffer.from("%PDF-1.4 stub"),
    persist: async () => `https://exsiem.example/api/reports/${S}/download.pdf`,
    mail: async () => mail,
  });
  const row = async (id: string) => (await pool.query(
    `SELECT last_status, last_error, last_artifact_url, next_run_at::text AS next_run_at, last_run_at::text AS last_run_at FROM scheduled_reports WHERE id = $1`, [id])).rows[0];
  const seedSchedule = async (name: string, recipients: string[], schedule = "0 8 * * *") => {
    const id = randomUUID();
    const pg = `{${recipients.map((r) => `"${r}"`).join(",")}}`;
    await pool.query(
      `INSERT INTO scheduled_reports (id, tenant_id, name, report_type, framework, schedule, recipients, format) VALUES ($1,$2,$3,'executive',NULL,$4,$5::text[],'pdf')`,
      [id, tenant, name, schedule, pg]);
    return (await pool.query(`SELECT * FROM scheduled_reports WHERE id = $1`, [id])).rows[0];
  };

  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  stopReportScheduler();
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `sched-${S}`, `sched-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'admin')`,
      [admin, `ada-sched-${S}@example.test`, tenant]);

    console.log("\n=== 1. the mailer does not send → the run is FAILED with the reason, the artifact kept, the next run stamped ===");
    const withRecipients = await seedSchedule(`weekly ${S}`, ["soc@example.test", "ciso@example.test"]);
    const before = Date.now();
    const r1 = await executeSchedule(withRecipients, "cron", stub({ sent: false, reason: "SENDGRID_API_KEY is not set, so no e-mail can be sent from this install" }));
    const a1 = await row(withRecipients.id);
    ok(r1.success === false, `the run reports not delivered  [${r1.success}]`);
    ok(a1.last_status === "failed", `last_status is "failed"  [${a1.last_status}]`);
    ok(/NOT emailed to 2 recipient\(s\): SENDGRID_API_KEY is not set/.test(String(a1.last_error)), `last_error names the recipients and the reason  [${a1.last_error}]`);
    ok(a1.last_artifact_url === r1.downloadUrl && /download\.pdf$/.test(String(a1.last_artifact_url)), `the artifact is still linked on the row  [${a1.last_artifact_url}]`);
    const expectedNext = nextCronRun("0 8 * * *", new Date(before));
    ok(a1.next_run_at !== null && Math.abs(new Date(a1.next_run_at).getTime() - (expectedNext?.getTime() ?? 0)) < 60_000,
      `next_run_at is the next 08:00 UTC  [${a1.next_run_at}]`);
    ok(r1.delivery.recipients === 2 && r1.delivery.emailed === false && /SENDGRID_API_KEY/.test(String(r1.delivery.reason)), "…and the result carries the delivery outcome");

    console.log("\n=== 2. the mailer sends → ok; a schedule without recipients → ok and says so ===");
    const r2 = await executeSchedule(withRecipients, "cron", stub({ sent: true, reason: null }));
    const a2 = await row(withRecipients.id);
    ok(r2.success === true && a2.last_status === "ok" && a2.last_error === null, `delivered → "ok", error cleared  [${a2.last_status}]`);
    ok(/emailed to 2 recipient/.test(r2.message), `…message says so  [${r2.message}]`);
    const noRecipients = await seedSchedule(`silent ${S}`, []);
    let mailerCalled = false;
    const r3 = await executeSchedule(noRecipients, "cron", { ...stub({ sent: true, reason: null }), mail: async () => { mailerCalled = true; return { sent: true, reason: null }; } });
    ok(r3.success === true && !mailerCalled && /no recipients configured/.test(r3.message), `no recipients: ok, mailer not called, said so  [${r3.message}]`);
    ok((await row(noRecipients.id)).last_status === "ok", "…and recorded as ok");

    console.log("\n=== 3. Run now takes the same step: it e-mails, and a failed e-mail is on the row ===");
    const r4 = await runReportNow(withRecipients.id, tenant, stub({ sent: false, reason: "SMTP 550 mailbox unavailable" }));
    const a4 = await row(withRecipients.id);
    ok(r4.found === true && r4.success === false && /SMTP 550/.test(String(r4.delivery?.reason)), `Run now answers with the delivery failure  [${r4.message}]`);
    ok(a4.last_status === "failed" && /SMTP 550/.test(String(a4.last_error)), `…and the row records it  [${a4.last_error}]`);
    ok(typeof r4.downloadUrl === "string" && a4.last_run_at !== null, "…with the artifact and the run time");
    const r5 = await runReportNow(randomUUID(), tenant, stub({ sent: true, reason: null }));
    ok(r5.found === false && r5.success === false, "an unknown schedule is not found — the only 404");

    console.log("\n=== 4. saving a schedule through the real route sets next_run_at ===");
    SESSION = { nativeUserId: admin, loginAt: Date.now() };
    const res = await fetch(`http://127.0.0.1:${port}/api/scheduled-reports`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: `created ${S}`, reportType: "executive", schedule: "0 8 * * 1", recipients: [], format: "json" }),
    });
    const created: any = await res.json().catch(() => ({}));
    ok(res.status === 201 && created?.id, `POST creates  [${res.status}]`);
    const monday = nextCronRun("0 8 * * 1", new Date());
    ok(created?.next_run_at && Math.abs(new Date(created.next_run_at).getTime() - (monday?.getTime() ?? 0)) < 60_000,
      `…with next_run_at = next Monday 08:00 UTC  [${created?.next_run_at}]`);
    const put = await fetch(`http://127.0.0.1:${port}/api/scheduled-reports/${created.id}`, {
      method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ schedule: "0 8 1 * *" }),
    });
    const updated: any = await put.json().catch(() => ({}));
    const firstOfMonth = nextCronRun("0 8 1 * *", new Date());
    ok(put.status === 200 && updated?.next_run_at && Math.abs(new Date(updated.next_run_at).getTime() - (firstOfMonth?.getTime() ?? 0)) < 60_000,
      `PUT with a new schedule recomputes it  [${updated?.next_run_at}]`);
    stopReportScheduler();
  } finally {
    server.close();
    stopReportScheduler();
    await cleanup();
  }

  console.log("\n=== 5. nextCronRun and the page ===");
  {
    const from = new Date("2026-10-06T09:00:00Z"); // a Tuesday
    const iso = (d: Date | null) => d?.toISOString() ?? null;
    ok(iso(nextCronRun("0 8 * * *", from)) === "2026-10-07T08:00:00.000Z", "daily 08:00 after 09:00 → tomorrow 08:00");
    ok(iso(nextCronRun("0 8 * * *", new Date("2026-10-06T07:59:00Z"))) === "2026-10-06T08:00:00.000Z", "…and today when still ahead");
    ok(iso(nextCronRun("0 8 * * 1", from)) === "2026-10-12T08:00:00.000Z", "weekly Monday → next Monday");
    ok(iso(nextCronRun("0 8 1 * *", from)) === "2026-11-01T08:00:00.000Z", "monthly 1st → November 1st");
    ok(iso(nextCronRun("0,30 * * * *", from)) === "2026-10-06T09:30:00.000Z", "a minute list");
    ok(iso(nextCronRun("0 6 * jan mon", from)) === "2027-01-04T06:00:00.000Z", "month and weekday names");
    ok(iso(nextCronRun("0 0 29 2 *", from)) === "2028-02-29T00:00:00.000Z", "Feb 29 → the next leap year");
    ok(iso(nextCronRun("0 0 1 * 0", new Date("2026-10-06T00:00:00Z"))) === "2026-10-11T00:00:00.000Z", "both day fields restricted → either matches (Sunday the 11th before the 1st)");
    ok(nextCronRun("* * * *", from) === null && nextCronRun("99 8 * * *", from) === null && nextCronRun(undefined, from) === null, "malformed → null");

    const sched = stripComments(read("server/reportScheduler.ts"));
    ok(/await executeSchedule\(sched, "cron"\);/.test(sched) && /const run = await executeSchedule\(sched, "on-demand", deps\);/.test(sched),
      "the cron task and Run now call the one executeSchedule");
    ok(/if \(recipients\.length > 0 && !emailed\) \{\s*const message = `Report generated but NOT emailed to \$\{recipients\.length\} recipient\(s\): \$\{reason\}`;\s*await recordRunOutcome\(id, "failed", message\.slice\(0, 500\), \{ downloadUrl, nextRunAt \}\);/.test(sched),
      "…which records a run whose e-mail did not go out as failed, with the reason and the artifact");
    ok(!/await recordRunOutcome\(id, "ok"\);\s*log\.info\("Scheduled report completed"/.test(sched), "the unconditional \"ok\" is gone");
    ok(/next_run_at = COALESCE\(\$\{extra\.nextRunAt \?\? null\}, next_run_at\)/.test(sched) && /ADD COLUMN IF NOT EXISTS last_artifact_url TEXT/.test(sched),
      "every outcome stamps next_run_at and the artifact column exists");
    const routes = stripComments(read("server/routes/scheduledReports.ts"));
    ok(/format, next_run_at\)\s*VALUES \([\s\S]{0,200}?\$\{nextCronRun\(schedule\)\}\)/.test(routes) && /next_run_at = COALESCE\(\$\{schedule !== undefined \? nextCronRun\(schedule\) : null\}, next_run_at\)/.test(routes),
      "POST and PUT compute next_run_at on save");
    ok(/if \(!result\.found\) return res\.status\(404\)\.json\(result\);/.test(routes), "run-now 404s only for a schedule that is not there");

    const page = stripComments(read("client/src/pages/scheduled-reports.tsx"));
    ok(/\["Name", "Type", "Schedule", "Recipients", "Last Run", "Next Run", "Status", "Actions"\]/.test(page), "the table has a Next Run column");
    ok(/data-testid="schedule-next-run">\s*\{sched\.is_active \? formatDate\(sched\.next_run_at\) : "— \(paused\)"\}/.test(page), "…showing next_run_at, or paused");
    ok(/const formatDate = \(iso: string \| null \| undefined\): string => formatDateTime\(iso\);/.test(page) && /import \{ formatDateTime \} from "@\/lib\/clock";/.test(page), "run times carry their zone (the shared formatter names it on every value)");
    ok(/href=\{sched\.last_artifact_url\}[\s\S]{0,300}?data-testid="schedule-last-artifact"/.test(page), "Last Run links the artifact");
    ok(/\{runNowMutation\.isPending && runNowMutation\.variables === sched\.id \? \(\s*<Loader2/.test(page), "only the row that is running spins");
    ok(/data\?\.downloadUrl \? "Report generated — not emailed" : "Report did not run"/.test(page), "the toast tells a failed e-mail from a failed run");

    const readme = read("README.md");
    ok(/\*\*Run now and the cron path are one deliver step\*\*/.test(readme) && /\*\*Next Run\*\* is computed on save and after every run/.test(readme), "README says both");
  }

  const residue = await tenantResidue(pool, tenant);
  ok(residue.total === 0, `no residue  ${JSON.stringify(residue.byTable)}`);
  await pool.end();

  console.log(`\n=== scheduled-report-run-tells-the-truth: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
