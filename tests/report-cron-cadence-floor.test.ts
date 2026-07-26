/**
 * Scheduled-report cron must enforce a cadence floor (server/reportScheduler.ts
 * validateCronExpression).
 *
 * A scheduled report runs a full tenant scan + PDF + a retained artifact + an email to
 * up to 50 recipients on every fire. validateCronExpression checked cron SYNTAX only,
 * so an analyst could set "* * * * *" (every minute) or the 6-field "* * * * * *"
 * (every second) - a mail-bomb / DB-load DoS that also defeats the 50s cross-replica
 * dedup CAS (built on "reports are never sub-minute"). The floor now rejects the
 * 6-field form and any every-minute / every-N-minute (star or step) minute field,
 * requiring a fixed minute so a report fires at most a few times an hour.
 *
 * A follow-up closed two further bypasses that the star/step-only check missed: a
 * minute RANGE ("0-59") and a long comma LIST ("0,1,2,...,59"), both of which pass
 * cron.validate and expand to every-minute under node-cron. Each minute token must now
 * be a bare 0-59 literal and the list is capped (a fixed set like "0,30" stays valid;
 * "0-59" and a 60-entry list do not).
 *
 * Pure/exported - no DB. Run: npx tsx tests/report-cron-cadence-floor.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

async function main() {
  const { validateCronExpression } = await import("../server/reportScheduler");

  const rejected: string[][] = [
    ["* * * * *", "every minute"],
    ["* * * * * *", "every second (6-field)"],
    ["*/1 * * * *", "every minute step"],
    ["*/5 * * * *", "every 5 minutes"],
    ["*/30 * * * *", "every 30 minutes (step)"],
    ["*/10 * * * * *", "6-field step"],
    ["0-59 * * * *", "minute RANGE that expands to every-minute"],
    ["0,1,2,3,4,5,6,7,8,9 * * * *", "long minute LIST that emulates every-minute"],
    ["30-45 9 * * *", "minute range inside a fixed hour"],
    ["0-30/2 * * * *", "range+step combo in the minute field"],
  ];
  for (const pair of rejected) {
    ok(validateCronExpression(pair[0]) === false, "rejects " + pair[0] + " (" + pair[1] + ")");
  }

  const accepted: string[][] = [
    ["0 * * * *", "hourly"],
    ["0 9 * * *", "daily at 09:00"],
    ["30 8 * * 1", "weekly Monday 08:30"],
    ["0 0 1 * *", "monthly"],
    ["0,30 * * * *", "twice hourly (fixed minutes)"],
    ["0,15,30,45 * * * *", "quarter-hourly fixed-minute list (at the cap)"],
    ["15 */6 * * *", "every 6 hours at :15"],
  ];
  for (const pair of accepted) {
    ok(validateCronExpression(pair[0]) === true, "accepts " + pair[0] + " (" + pair[1] + ")");
  }

  ok(validateCronExpression("not a cron") === false, "rejects non-cron garbage");
  ok(validateCronExpression("") === false, "rejects empty string");

  // Source-invariant: scheduleReport registers via the floored validator.
  const src = readFileSync(join(process.cwd(), "server/reportScheduler.ts"), "utf8");
  ok(/if \(!validateCronExpression\(sched\.schedule\)\)/.test(src),
    "scheduleReport gates registration on validateCronExpression (not raw cron.validate)");

  console.log("");
  console.log("  Report cron cadence floor: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - scheduled-report cron is floored at a fixed-minute cadence; no sub-minute mail-bomb.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
