/** ExSIEM — release regression test. */
/**
 * A scheduled playbook says when it runs — in the form, in the list, from an
 * AI prompt — and one that does not is refused instead of saved.
 *
 * The playbook form offered a "Scheduled" trigger and no field for the time.
 * The AI generator was told how to write alert and offense triggers and
 * nothing about schedules. The API took `triggerConditions` of any shape. So a
 * scheduled playbook made by any of the three saved cleanly and was skipped by
 * the scheduler forever, and the README said the time could be changed "under
 * the playbook's trigger", where there was nothing.
 *
 *   1. the schedule rules (shared/playbookSchedule.ts): the plain choices and
 *      cron are the same thing both ways; what the rules accept is exactly what
 *      the scheduler will run (read from the scheduler, not a copy); next runs
 *      are right across both daylight-saving changes.
 *   2. the AI generator: a scheduled draft with no usable schedule is blocked,
 *      one with a schedule is not, and the model is told the format.
 *   3. the routes and the screens use those same rules.
 *
 *   npx tsx tests/a-scheduled-playbook-says-when-it-runs.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://unused:unused@127.0.0.1:1/unused";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  specToCron, cronToSpec, scheduleProblem, triggerProblem, describeSchedule, nextRuns, withSchedule, formatInZone,
  DEFAULT_SCHEDULE, type ScheduleSpec,
} from "../shared/playbookSchedule";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const read = (p: string) => readFileSync(join(import.meta.dirname, "..", p), "utf8");
const iso = (d: Date | undefined) => d?.toISOString().slice(0, 16) ?? "none";

async function main(): Promise<void> {
  console.log("\n── 1. the schedule rules ──");
  const specs: ScheduleSpec[] = [
    { ...DEFAULT_SCHEDULE, kind: "daily", hour: 6, minute: 30 },
    { ...DEFAULT_SCHEDULE, kind: "weekdays", hour: 18, minute: 5 },
    { ...DEFAULT_SCHEDULE, kind: "weekly", hour: 8, minute: 0, dayOfWeek: 1 },
    { ...DEFAULT_SCHEDULE, kind: "weekly", hour: 23, minute: 59, dayOfWeek: 0 },
    { ...DEFAULT_SCHEDULE, kind: "monthly", hour: 0, minute: 0, dayOfMonth: 28 },
  ];
  for (const s of specs) {
    const back = cronToSpec(specToCron(s));
    ok(back.kind === s.kind && back.hour === s.hour && back.minute === s.minute && (s.kind !== "weekly" || back.dayOfWeek === s.dayOfWeek) && (s.kind !== "monthly" || back.dayOfMonth === s.dayOfMonth),
      `${s.kind} → "${specToCron(s)}" → the same choice again`);
  }
  ok(specToCron(specs[2]) === "0 8 * * 1" && specToCron(specs[1]) === "5 18 * * 1-5" && specToCron(specs[4]) === "0 0 28 * *", "the plain choices write the expressions the scheduler expects");
  ok(cronToSpec("*/15 * * * *").kind === "custom" && cronToSpec("0 8 * * 1,3").kind === "custom", "an expression outside the plain choices is kept as custom, not forced into one");
  ok(cronToSpec("0 8 * * 7").kind === "weekly" && cronToSpec("0 8 * * 7").dayOfWeek === 0, "day 7 is read as Sunday");

  // Ground truth: the scheduler. Whatever the rules accept, it must run; whatever it would skip, they must refuse.
  const { scheduleCadenceOk } = await import("../server/soarScheduler");
  const minutes = ["0", "30", "*/5", "*/4", "*", "0,15,30,45", "5-10", "0-59/5", "61", "x", "0/15"];
  const hours = ["8", "*", "*/6", "0-23", "24", "8,20"];
  const doms = ["*", "1", "28", "31", "32", "1-15", "*/2", "0"];
  const months = ["*", "1", "12", "13", "jan", "1-6", "feb,aug"];
  const dows = ["*", "1", "1-5", "7", "8", "mon", "mon-fri", "sun,sat"];
  const corpus: string[] = ["", "   ", "0 8 * *", "0 0 8 * * *", "@daily", "every monday", "0 8 * * 1 extra"];
  for (const m of minutes) for (const h of hours) corpus.push(`${m} ${h} * * *`);
  for (const d of doms) for (const mo of months) corpus.push(`0 8 ${d} ${mo} *`);
  for (const w of dows) for (const d of ["*", "1"]) corpus.push(`15 6 ${d} * ${w}`);
  const disagree = corpus.filter((e) => (scheduleProblem(e) === null) !== scheduleCadenceOk(e));
  ok(disagree.length === 0, `the rules and the scheduler agree on all ${corpus.length} expressions  [differ: ${disagree.slice(0, 6).map((e) => JSON.stringify(e)).join(", ") || "none"}]`);
  ok(corpus.filter((e) => scheduleProblem(e) === null).length > 50 && corpus.filter((e) => scheduleProblem(e) !== null).length > 30, "the corpus has plenty of both kinds");
  ok(scheduleProblem("* * * * *") !== null && /every five minutes/.test(scheduleProblem("* * * * *")!), "every minute is refused, and the reason says the limit");
  ok(scheduleProblem("0 8 * * 1", "America/New_York") === null && scheduleProblem("0 8 * * 1", "Mars/Olympus") !== null, "a time zone the runtime does not know is refused");
  ok(triggerProblem("manual", null) === null && triggerProblem("alert_based", { schedule: "nonsense" }) === null, "only a scheduled trigger needs a schedule");
  ok(triggerProblem("scheduled", null) !== null && triggerProblem("scheduled", {}) !== null && triggerProblem("scheduled", { schedule: "" }) !== null && triggerProblem("scheduled", []) !== null,
    "a scheduled trigger with no schedule is a problem");
  ok(triggerProblem("scheduled", { schedule: "0 8 * * 1" }) === null && triggerProblem("scheduled", { schedule: "0 8 * * 1", timezone: "Europe/London" }) === null, "…and with one, it is not");

  ok(describeSchedule("0 8 * * 1", "UTC") === "Mondays at 08:00 UTC", `weekly in words  [${describeSchedule("0 8 * * 1", "UTC")}]`);
  ok(describeSchedule("30 18 * * 1-5", "America/New_York") === "Weekdays at 18:30 America/New_York", "weekdays in words, with the zone");
  ok(describeSchedule("0 8 1 * *") === "The 1st of each month at 08:00 UTC" && describeSchedule("0 8 22 * *") === "The 22nd of each month at 08:00 UTC" && describeSchedule("0 8 13 * *") === "The 13th of each month at 08:00 UTC", "monthly in words");
  ok(describeSchedule("", "UTC") === "No schedule set" && describeSchedule(undefined) === "No schedule set", "no schedule says so");
  ok(/Custom schedule \(\*\/15 \* \* \* \*\)/.test(describeSchedule("*/15 * * * *")), "a custom expression is shown as itself");

  const from = new Date("2026-12-18T22:50:00Z");
  const ny = nextRuns("0 8 * * 1", "America/New_York", 3, from).map(iso);
  ok(ny.join() === "2026-12-21T13:00,2026-12-28T13:00,2027-01-04T13:00", `Mondays 08:00 New York from a Friday evening  [${ny.join(" ")}]`);
  const utc = nextRuns("0 6 * * *", "UTC", 2, from).map(iso);
  ok(utc.join() === "2026-12-19T06:00,2026-12-20T06:00", `daily 06:00 UTC  [${utc.join(" ")}]`);
  // Spring forward, New York, 14 March 2027: 02:30 does not exist that day.
  const spring = nextRuns("30 2 * * *", "America/New_York", 3, new Date("2027-03-13T00:00:00Z")).map(iso);
  ok(spring.join() === "2027-03-13T07:30,2027-03-15T06:30,2027-03-16T06:30", `a time that does not exist on the spring-forward day is skipped, not moved  [${spring.join(" ")}]`);
  // Across the change the wall-clock time holds and the instant moves by an hour.
  const across = nextRuns("0 8 * * *", "America/New_York", 2, new Date("2027-03-13T20:00:00Z")).map(iso);
  ok(across.join() === "2027-03-14T12:00,2027-03-15T12:00", `08:00 stays 08:00 across the change  [${across.join(" ")}]`);
  const fall = nextRuns("0 8 * * *", "America/New_York", 2, new Date("2027-11-06T20:00:00Z")).map(iso);
  ok(fall.join() === "2027-11-07T13:00,2027-11-08T13:00", `…and across the autumn one  [${fall.join(" ")}]`);
  const either = nextRuns("0 8 13 * 5", "UTC", 3, new Date("2027-01-01T00:00:00Z")).map(iso);
  ok(either.join() === "2027-01-01T08:00,2027-01-08T08:00,2027-01-13T08:00", `both day fields set: either matches, as cron does  [${either.join(" ")}]`);
  ok(nextRuns("0 8 29 2 *", "UTC", 1, from).map(iso).join() === "2028-02-29T08:00", "29 February is found");
  ok(nextRuns("nonsense", "UTC").length === 0 && nextRuns("* * * * *", "UTC").length === 0, "an unusable schedule has no next runs");
  ok(formatInZone(new Date("2026-12-21T13:00:00Z"), "America/New_York") === "Mon 21 Dec 2026, 08:00", `a run is shown in the schedule's zone  [${formatInZone(new Date("2026-12-21T13:00:00Z"), "America/New_York")}]`);
  const kept = withSchedule({ note: "keep", schedule: "old" }, " 0 9 * * * ", "Europe/Paris");
  ok(kept.note === "keep" && kept.schedule === "0 9 * * *" && kept.timezone === "Europe/Paris", "setting a schedule keeps the other trigger conditions");

  console.log("\n── 2. the AI generator ──");
  const G = await import("../server/soarPlaybookGenerator") as any;
  const base = { name: "Weekly report", description: "x", category: "incident_response", requiresApproval: false,
    steps: [{ name: "Tell", actionType: "send_notification", actionConfig: { channel: "slack", message: "weekly report" } }] };
  const none = G.validateDraft({ ...base, triggerType: "scheduled" });
  ok((none.blockingErrors ?? []).some((e: string) => /needs a schedule/.test(e)) && none.isValid === false, `a scheduled draft with no schedule is blocked  [${(none.blockingErrors ?? []).join(" | ").slice(0, 110)}]`);
  const bad = G.validateDraft({ ...base, triggerType: "scheduled", triggerConditions: { schedule: "every monday at 8" } });
  ok((bad.blockingErrors ?? []).some((e: string) => /five fields|cannot read|not a schedule/.test(e)), "…and so is one whose schedule is words, not an expression");
  const fast = G.validateDraft({ ...base, triggerType: "scheduled", triggerConditions: { schedule: "* * * * *" } });
  ok((fast.blockingErrors ?? []).some((e: string) => /times an hour/.test(e)), "…and one that would run every minute");
  const good = G.validateDraft({ ...base, triggerType: "scheduled", triggerConditions: { schedule: "0 8 * * 1-5", timezone: "America/New_York" } });
  ok(!(good.blockingErrors ?? []).some((e: string) => /schedule|time zone/i.test(e)), `a draft with a schedule is not blocked for it  [${(good.blockingErrors ?? []).join(" | ") || "no blocking errors"}]`);
  ok(good.playbook.triggerConditions?.schedule === "0 8 * * 1-5" && good.playbook.triggerConditions?.timezone === "America/New_York", "the schedule and zone reach the draft unchanged");
  const manual = G.validateDraft({ ...base, triggerType: "manual" });
  ok(!(manual.blockingErrors ?? []).some((e: string) => /schedule/i.test(e)), "a manual draft is asked for no schedule");
  const gen = read("server/soarPlaybookGenerator.ts");
  ok(/For scheduled, triggerConditions MUST be \{ "schedule": "<five-field cron/.test(gen) && /"0 8 \* \* 1"/.test(gen) && /America\/New_York/.test(gen), "the model is told the schedule format, with examples and a time zone");

  console.log("\n── 3. the routes and the screens use the same rules ──");
  const routes = read("server/routes.ts");
  const createAt = routes.indexOf('app.post("/api/soar/playbooks"');
  const create = routes.slice(createAt, routes.indexOf("storage.createSoarPlaybook({", createAt));
  ok(create.length > 200 && /triggerProblem\(playbookData\.triggerType, playbookData\.triggerConditions\)/.test(create) && /status\(400\)/.test(create.slice(create.indexOf("triggerProblem("))), "creating a playbook checks its trigger before anything is stored");
  const patchAt = routes.indexOf('app.patch("/api/soar/playbooks/:id"');
  const patch = routes.slice(patchAt, patchAt + 6000);
  ok(/triggerType !== undefined \|\| triggerConditions !== undefined/.test(patch) && /triggerProblem\(triggerType \?\? existing\.triggerType, triggerConditions !== undefined \? triggerConditions : existing\.triggerConditions\)/.test(patch),
    "updating checks the result when the trigger or its conditions change — and only then, so an old playbook can still be disabled");
  ok(patch.indexOf("triggerProblem(") < patch.indexOf("const updateData"), "…before the update is built");
  ok(/triggerProblem\(draft\.playbook\.triggerType, draft\.playbook\.triggerConditions\)/.test(routes), "saving an AI draft straight from the prompt checks it too");
  ok(/triggerProblem\(pbData\.triggerType, pbData\.triggerConditions\)/.test(routes) && routes.indexOf("triggerProblem(pbData") < routes.indexOf("const newPlaybook = await storage.createSoarPlaybook"), "…and so does importing a playbook");
  const page = read("client/src/pages/soar-playbooks.tsx");
  ok((page.match(/<PlaybookScheduleEditor /g) ?? []).length === 2 && /newPlaybook\.triggerType === "scheduled" && \(\s*<PlaybookScheduleEditor/.test(page) && /editPlaybook\.triggerType === "scheduled" && \(\s*<PlaybookScheduleEditor/.test(page),
    "the create form and the edit form both show the schedule picker for a scheduled trigger");
  ok(/"POST", withTrigger\(data\)/.test(page) && /"PATCH", withTrigger\(data\)/.test(page) && /withSchedule\(form\.triggerConditions, schedule\.schedule, schedule\.timezone\)/.test(page), "both forms send the schedule in the trigger conditions");
  ok(/schedule: scheduleOf\(playbook\.triggerConditions\)/.test(page) && /schedule: scheduleOf\(template\.triggerConditions\)/.test(page), "editing a playbook, and copying a template, start from the schedule it has");
  ok(/No schedule — will not run/.test(page) && /describeSchedule\(c\.schedule, c\.timezone\)/.test(page), "the list says when each scheduled playbook runs, or that it will not");
  const editor = read("client/src/components/PlaybookScheduleEditor.tsx");
  ok(!/<Select\b/.test(editor) && /KINDS\.map/.test(editor) && /DAY_NAMES\.map/.test(editor), "how often and which day are buttons, not dropdowns");
  ok(/nextRuns\(value\.schedule, value\.timezone, 3\)/.test(editor) && /scheduleProblem\(value\.schedule, value\.timezone\)/.test(editor), "the picker shows the next three runs, or why the schedule cannot be used");
  ok(/describeSchedule\(/.test(read("client/src/components/AiPlaybookGenerateDialog.tsx")), "an AI draft shows its schedule in words before it is saved");
  const readme = read("README.md");
  ok(!/under the playbook's trigger/.test(readme) && /A schedule is picked, not typed/.test(readme), "README describes the schedule picker (and no longer points at a field that did not exist)");

  console.log(`\n${failed === 0 ? "✅" : "❌"} a-scheduled-playbook-says-when-it-runs: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
