/**
 * Regression: every scheduled report covered 30 days whatever its cadence, and a
 * PDF-format schedule emailed a download link that 404s.
 *
 * DEFECT 1 (server/reportScheduler.ts) — the report period came from
 *
 *     const periodDays = sched.report_type === "weekly" ? 7 : 30;
 *
 * but `report_type` is the KIND of report, and the scheduled-reports UI offers
 * only `compliance` / `executive` / `threat` (client/src/pages/scheduled-reports.tsx).
 * It is never "weekly", so the comparison was dead code and the period was always
 * 30. Cadence lives in a separate field — the UI's SCHEDULE_PRESETS write
 * `0 8 * * *` (daily), `0 8 * * 1` (weekly), `0 8 1 * *` (monthly) — and nothing
 * read it. Measured against the live API, three schedules and three cadences:
 *
 *     RPT-probe-DAILY     0 8 * * *   executive    period_days = 30
 *     RPT-probe-WEEKLY    0 8 * * 1   executive    period_days = 30
 *     RPT-probe-MONTHLY   0 8 1 * *   compliance   period_days = 30
 *
 * A customer promised a daily briefing got a 30-day one every morning, each
 * overlapping the last by 29 days: one incident reappeared in thirty consecutive
 * reports, and a genuinely quiet day was indistinguishable from a busy one.
 *
 * `runReportNow` compounded it by not even SELECTing `schedule`, so once the
 * period was derived from the cadence the on-demand path still saw `undefined`
 * and fell back to 30 — an on-demand run disagreeing with the cron run of the
 * same schedule. (Caught mid-fix: the first corrected build still printed 30 for
 * all four probes.)
 *
 * DEFECT 2 (server/routes.ts) — `persistReportArtifact` stores, and
 * `sendScheduledReportEmail` mails, `/api/reports/:id/download.${fmt}` where fmt
 * may be `pdf`. But the route pattern was `download:ext(.csv|.json)?`, so that URL
 * matched no route:
 *
 *     stored downloadUrl: /api/reports/242974e7-…/download.pdf
 *       GET that URL          -> 404   {"error":"Not Found"}
 *       GET ?format=pdf       -> 200   9997 bytes
 *
 * The handler could render the PDF the whole time; only the extension was missing
 * from the pattern. Every recipient of a PDF-format scheduled report got a dead
 * link.
 *
 * FIX: derive the period from the cron cadence (periodDaysForSchedule), select
 * `schedule` in the on-demand path, widen ReportConfig.periodDays from the `7 | 30`
 * union that made a correct daily period unrepresentable, stop bucketing an
 * archived report's span to 7-or-30 on download, and add `.pdf` to the route
 * pattern.
 *
 * Verified after the fix, same probes:
 *     RPT-probe-DAILY     0 8 * * *    period_days = 1
 *     RPT-probe-WEEKLY    0 8 * * 1    period_days = 7
 *     RPT-probe-MONTHLY   0 8 1 * *    period_days = 30
 *     .pdf  -> 200 application/pdf     .csv -> 200 text/csv     .json -> 200 application/json
 *
 * Run:
 *   npx tsx tests/scheduled-report-period-and-pdf-url.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { periodDaysForSchedule, validateCronExpression } from "../server/reportScheduler";
import { periodLabel } from "../server/reportGenerator";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. The UI's own presets are what make the defect reachable ──────────────
{
  const ui = read("client/src/pages/scheduled-reports.tsx");
  // Cadence and kind are separate fields; the old code read the wrong one.
  for (const [cadence, cronExpr] of [["daily", "0 8 * * *"], ["weekly", "0 8 * * 1"], ["monthly", "0 8 1 * *"]] as const) {
    ok(ui.includes(`cron: "${cronExpr}"`), `the UI's ${cadence} preset really writes \`${cronExpr}\``);
  }
  for (const t of ["compliance", "executive", "threat"]) {
    ok(ui.includes(`<SelectItem value="${t}">`), `the Type dropdown offers "${t}"`);
  }
  // The crux of the confusion: "weekly" IS a value in this file — as a SCHEDULE
  // preset key, never as a report_type. The old code compared report_type against
  // it, so the branch could never be true.
  ok(/^\s*weekly:\s*\{ label: "Weekly/m.test(ui),
    "'weekly' exists in the UI as a SCHEDULE preset key");
  const typeSelectBlock = (ui.match(/<SelectItem value="compliance">[\s\S]{0,400}?<SelectItem value="threat">[^<]*<\/SelectItem>/) ?? [""])[0];
  ok(typeSelectBlock.length > 0, "the report-Type dropdown is present");
  ok(!/value="weekly"/.test(typeSelectBlock),
    "…but NOT as a report_type option — which is why `report_type === \"weekly\"` could never be true");
}

// ── 2. Source invariants ────────────────────────────────────────────────────
{
  const sched = strip(read("server/reportScheduler.ts"));
  const routes = strip(readRouteSource());
  const gen = strip(read("server/reportGenerator.ts"));

  ok(!/report_type === "weekly" \? 7 : 30/.test(sched),
    "the dead `report_type === \"weekly\"` period comparison is gone");
  ok(/export function periodDaysForSchedule\(/.test(sched),
    "the period is derived from the schedule cadence");
  // The two paths share ONE executeSchedule now (tests/scheduled-report-run-tells-the-truth.test.ts),
  // so the cadence is read once, where both go through.
  ok((sched.match(/periodDaysForSchedule\(sched\.schedule\)/g) ?? []).length === 1
     && /await executeSchedule\(sched, "cron"\)/.test(sched) && /await executeSchedule\(sched, "on-demand", deps\)/.test(sched),
    "…on BOTH the cron path and the on-demand path, which share the one run step");
  ok(/SELECT id, name, report_type, framework, format, recipients, tenant_id, schedule FROM scheduled_reports/.test(sched),
    "the on-demand path SELECTs `schedule`, or the helper would see undefined and fall back to 30");

  ok(/download:ext\(\.csv\|\.json\|\.pdf\)\?/.test(routes),
    "the download route pattern accepts .pdf — the extension the scheduler stores and emails");
  ok(/\["csv", "json", "pdf"\]\.includes/.test(sched),
    "…matching the formats persistReportArtifact is willing to store");
  ok(!/const periodDays: 7 \| 30 =/.test(routes),
    "the archived-report download no longer buckets a real span to 7-or-30");

  ok(/periodDays: number;/.test(gen), "ReportConfig.periodDays is widened — `7 | 30` made a daily period unrepresentable");
  ok(/export function periodLabel\(/.test(gen) && /periodLabel\(periodDays\)/.test(gen),
    "the narrative uses a period label, so a 1-day report does not read 'the past 1 days'");
}

// ── 3. The cadence→period mapping ───────────────────────────────────────────
{
  // The three UI presets, which are the whole point.
  ok(periodDaysForSchedule("0 8 * * *") === 1, "daily `0 8 * * *` covers 1 day (it covered 30)");
  ok(periodDaysForSchedule("0 8 * * 1") === 7, "weekly `0 8 * * 1` covers 7 days (it covered 30)");
  ok(periodDaysForSchedule("0 8 1 * *") === 30, "monthly `0 8 1 * *` covers 30 days");

  // Consecutive runs must TILE the timeline, not overlap it — that was the defect.
  for (const [expr, days] of [["0 8 * * *", 1], ["0 8 * * 1", 7], ["0 8 1 * *", 30]] as const) {
    ok(periodDaysForSchedule(expr) === days,
      `\`${expr}\` tiles rather than overlaps: one run covers exactly its own interval`);
  }

  // Custom expressions degrade by the same rule.
  ok(periodDaysForSchedule("30 6 * * *") === 1, "a custom daily time is still daily");
  ok(periodDaysForSchedule("0 0 * * 5") === 7, "a custom weekday is weekly");
  ok(periodDaysForSchedule("0 0 15 * *") === 30, "a custom day-of-month is monthly");
  ok(periodDaysForSchedule("0 8 1 * 1") === 30, "day-of-month wins over day-of-week (the longer interval)");
  ok(periodDaysForSchedule("0 8 * * ?") === 1, "`?` counts as unpinned, like `*`");

  // Degenerate input must not produce a nonsense window.
  for (const bad of ["", "   ", "not a cron", "0 8 * *", null, undefined, 42]) {
    ok(periodDaysForSchedule(bad as any) === 30,
      `unparseable schedule ${JSON.stringify(bad)} falls back to the 30-day default, not 0 or NaN`);
  }

  // Every period must be a usable positive integer — it divides into epsAverage.
  for (const expr of ["0 8 * * *", "0 8 * * 1", "0 8 1 * *", "garbage"]) {
    const d = periodDaysForSchedule(expr);
    ok(Number.isInteger(d) && d >= 1, `\`${expr}\` yields a positive integer period (${d})`);
  }
}

// ── 4. The period label ─────────────────────────────────────────────────────
{
  ok(periodLabel(1) === "24 hours", "a 1-day period reads as '24 hours', not 'the past 1 days'");
  ok(periodLabel(7) === "7 days", "7 days reads normally");
  ok(periodLabel(30) === "30 days", "30 days reads normally");
  ok(periodLabel(45) === "45 days", "an unusual period still reads sensibly");
  ok(!/\b1 days\b/.test(periodLabel(1)), "…and never emits the '1 days' plural");
}

// ── 5. The cadence floor still holds ────────────────────────────────────────
// Deriving the period from cron must not have loosened what cron is accepted:
// the sub-hourly floor (mail-bomb / DB-load guard) is independent and stays.
{
  for (const good of ["0 8 * * *", "0 8 * * 1", "0 8 1 * *", "0,30 8 * * *"]) {
    ok(validateCronExpression(good) === true, `\`${good}\` is still an accepted schedule`);
  }
  for (const bad of ["* * * * *", "*/5 * * * *", "0-59 8 * * *", "* * * * * *"]) {
    ok(validateCronExpression(bad) === false, `\`${bad}\` is still rejected by the cadence floor`);
  }
  // A schedule the floor rejects never reaches the period helper, but it must
  // still answer safely if asked.
  ok(periodDaysForSchedule("* * * * *") === 1, "an every-minute expression would be daily, not zero-length");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
