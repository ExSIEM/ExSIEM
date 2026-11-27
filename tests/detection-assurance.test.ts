/** ExSIEM — release regression test. */
/**
 * Four questions a detection engineer could not get answered:
 *
 *   A. "Why didn't this rule fire on this event?"            (server/whyNot.ts)
 *   B. "Has this new rule already happened?"                 (server/ruleRetro.ts)
 *   C. "Is this source's clock right?"                       (server/sourceClock.ts)
 *   D. "Is this alert what it was when it was raised?"       (server/alertSeal.ts)
 *
 * WHY, in one line each: the rule tester said only whether the conditions
 * match a pasted line; a rule written today said nothing about the weeks before
 * it existed; a source stamping local time as UTC still parses and silently
 * falls out of every time-window join; and an alert was an ordinary row that
 * anything with an UPDATE could rewrite without a trace.
 *
 * WHAT IS PINNED, on a real database with rows this test writes:
 *   A. one event against one rule, stopped at each gate in turn — disabled,
 *      written after the event, a condition (with the value the event carries),
 *      no group value, below the threshold (and by how many), already fired
 *      inside the window — and the case where it did fire.
 *   B. which recorded changes call for a replay and which do not; a rule
 *      created through the version record is replayed without being asked, the
 *      result is stored, and one alert says it would have fired; a rule that
 *      matches nothing raises none.
 *   C. the reading of a set of time differences — on time, ahead, a timezone,
 *      steadily behind, merely late — and that readings written by one process
 *      are read back for the right tenant only.
 *   D. an alert inserted by plain SQL has a creation record at once; the sealer
 *      signs and chains it; an honest change of severity is reported as a
 *      change, not a forgery; an edited creation record, a forged seal, a
 *      removed seal and a re-pointed seal are each reported as tampering.
 *
 * Not covered: B's queue under load and its 20-second replay budget; C's
 * alert from the health sweep; D's ten-second window between the insert and
 * the signature, which the module documents as unprotected.
 *
 * Run: npx tsx --env-file=.env tests/detection-assurance.test.ts
 */
// First, as in the server: times are written and read as UTC. Without it a
// developer machine in another zone compares a rule's creation time and an
// event's time five hours apart.
import "../server/bootTimezone";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import { readClock, noteClockSample, flushSourceClocks, readSourceClocks, _resetSourceClockForTest, CLOCK_MIN_SAMPLES, clockCorrectionMs, setSourceClockCorrection, refreshClockCorrections } from "../server/sourceClock";
import { retroReasonFor } from "../server/ruleRetro";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const S = Date.now().toString(36);

console.log("\nC1. reading a clock");
{
  const jitter = (base: number, spread: number, n = 40) => Array.from({ length: n }, (_, i) => base + ((i * 7919) % 1000) / 1000 * spread - spread / 2);
  ok(readClock(jitter(2, 3)).kind === "ok", "events that arrive two seconds after they happened: nothing wrong");
  const few = readClock(jitter(-7200, 2, CLOCK_MIN_SAMPLES - 1));
  ok(few.kind === "ok" && /needed/.test(few.detail), "too few events to judge: not judged");
  const ahead = readClock(jitter(-400, 4));
  ok(ahead.kind === "ahead" && ahead.correctionSeconds === ahead.offsetSeconds && ahead.offsetSeconds < -390, `event times 400 s in the future → the clock is ahead  [${ahead.offsetSeconds} s]`);
  const tz = readClock(jitter(-5 * 3600 + 3, 4));
  ok(tz.kind === "timezone" && tz.correctionSeconds === -5 * 3600, `five hours in the future, steadily → a timezone, and the correction is exactly five hours  [${tz.correctionSeconds} s]`);
  const tz2 = readClock(jitter(5.5 * 3600 - 20, 6));
  ok(tz2.kind === "timezone" && tz2.correctionSeconds === 5.5 * 3600, "five and a half hours behind, steadily → a timezone too (half-hour zones exist)");
  const behind = readClock(jitter(1100, 6));
  ok(behind.kind === "behind", "eighteen minutes old on arrival, always by the same amount → a slow clock");
  const late = readClock(jitter(3000, 2400));
  ok(late.kind === "late" && late.correctionSeconds === 0, "old on arrival by amounts that vary by forty minutes → late delivery, not a clock fault, and no correction is offered");
  ok(readClock(jitter(7200, 2400)).kind !== "timezone", "…and a varying delay that happens to average two hours is not called a timezone");
}

console.log("\nB1. which changes call for a replay");
{
  ok(retroReasonFor("created", "user", [], true) === "created", "a person creates a rule → replayed");
  ok(retroReasonFor("enabled", "api_key", ["isEnabled"], true) === "enabled", "an API key enables one → replayed");
  ok(retroReasonFor("updated", "user", ["conditions"], true) === "updated" && retroReasonFor("updated", "user", ["ruleLogic"], true) === "updated", "what it matches or counts is changed → replayed");
  ok(retroReasonFor("updated", "user", ["name", "description"], true) === null, "only its name or description is changed → not replayed");
  ok(retroReasonFor("created", "user", [], false) === null, "it is created disabled → not replayed");
  ok(retroReasonFor("created", "system", [], true) === null && retroReasonFor("auto_disabled", "engine", [], true) === null, "the system or the engine did it → not replayed");
  ok(retroReasonFor("disabled", "user", ["isEnabled"], false) === null && retroReasonFor("deleted", "user", [], true) === null, "disabled or deleted → not replayed");
}

if (!requireLiveDb("detection assurance on a real database")) { console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed (database parts not run)`); process.exit(failed === 0 ? 0 : 1); }
process.env.RULE_RETRO_DELAY_MS = "0";
const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { explainWhyNot } = await import("../server/whyNot");
const { recordRuleVersion } = await import("../server/ruleVersioning");
const { settleRuleRetro, readRuleRetro } = await import("../server/ruleRetro");
const seal = await import("../server/alertSeal");
const rows = async (q: any): Promise<any[]> => { const r: any = await db.execute(q); return (r.rows ?? r) as any[]; };

const T = randomUUID(), T2 = randomUUID();
const cleanup = async () => {
  for (const t of [T, T2]) {
    for (const table of ["alert_seals", "alert_creation", "rule_retro", "source_clock", "correlation_rule_versions", "alerts", "security_logs", "correlation_rules"]) {
      await db.execute(sql.raw(`DELETE FROM ${table} WHERE tenant_id = '${t}'`)).catch(() => {});
    }
    await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => {});
  }
};
await cleanup();
for (const [t, n] of [[T, "a"], [T2, "b"]]) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${`assure-${n}-${S}`}, ${`${n}-${S}@example.test`})`);

const now = Date.now();
const addLog = async (o: { at: number; message: string; user?: string | null; ip?: string }) => {
  const id = randomUUID();
  await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, action, "user", source_ip)
    VALUES (${id}, ${T}, ${new Date(o.at)}, 'vpn-gw', 'warn', ${o.message}, 'authentication', 'login_failed', ${o.user ?? null}, ${o.ip ?? "45.83.64.77"})`);
  return id;
};
const addRule = async (o: { name: string; conditions: any[]; logic?: any; enabled?: boolean; createdAt?: number; window?: number }) => {
  const id = randomUUID();
  await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, rule_logic, time_window_minutes, output_severity, is_enabled, created_at)
    VALUES (${id}, ${T}, ${o.name}, 'threshold', ${JSON.stringify(o.conditions)}::jsonb, ${JSON.stringify(o.logic ?? {})}::jsonb, ${o.window ?? 5}, 'high', ${o.enabled ?? true}, ${new Date(o.createdAt ?? now - 30 * 86_400_000)})`);
  return id;
};

try {
  console.log("\nA. why didn't this rule fire on this event?");
  {
    const M = `assure-${S} failed login`;
    const cond = [{ field: "message", operator: "contains", value: `assure-${S}` }, { field: "action", operator: "equals", value: "login_failed" }];
    const t0 = now - 3_600_000;
    const event = await addLog({ at: t0, message: M, user: "alice" });

    const disabled = await explainWhyNot(T, await addRule({ name: `A disabled ${S}`, conditions: cond, enabled: false }), event);
    ok(disabled?.outcome === "did_not_fire" && disabled.blockedAt === "enabled", "a disabled rule: stopped at \"enabled\"");

    const young = await explainWhyNot(T, await addRule({ name: `A young ${S}`, conditions: cond, createdAt: now - 60_000 }), event);
    ok(young?.blockedAt === "existed" && /after this event/.test(young.because), `a rule written after the event: stopped at "existed", and says rules do not look back  [${young?.blockedAt}: ${young?.because.slice(0, 90)}]`);

    const wrong = await explainWhyNot(T, await addRule({ name: `A cond ${S}`, conditions: [cond[0], { field: "action", operator: "equals", value: "login_success" }] }), event);
    const failedStep = wrong?.steps.find((s) => s.step === "condition" && !s.pass);
    ok(wrong?.blockedAt === "condition" && failedStep?.field === "action" && failedStep?.expected === "login_success" && failedStep?.actual === "login_failed",
      `a condition that is not true of the event: names the field, what was asked and what the event has  [${failedStep?.field} wanted "${failedStep?.expected}", has "${failedStep?.actual}"]`);
    ok((wrong?.steps.filter((s) => s.step === "condition" && s.pass).length ?? 0) === 1, "…and shows the condition that did hold");

    const nogroup = await explainWhyNot(T, await addRule({ name: `A group ${S}`, conditions: cond, logic: { threshold: 3, groupBy: "user" } }), await addLog({ at: t0, message: M, user: null }));
    ok(nogroup?.blockedAt === "group", "an event with no value for the field the rule counts by: stopped at \"group\"");

    // Four matching events for alice in the window, one for bob; the rule needs six per user.
    for (let i = 1; i <= 3; i++) await addLog({ at: t0 - i * 30_000, message: M, user: "alice" });
    await addLog({ at: t0 - 20_000, message: M, user: "bob" });
    await addLog({ at: t0 - 20 * 60_000, message: M, user: "alice" });          // outside the 5-minute window
    const under = await explainWhyNot(T, await addRule({ name: `A under ${S}`, conditions: cond, logic: { threshold: 6, groupBy: "user" } }), event);
    const th = under?.steps.find((s) => s.step === "threshold");
    ok(under?.blockedAt === "threshold" && th?.counted === 4 && th?.needed === 6 && th?.missedBy === 2 && th?.groupValue === "alice",
      `below the threshold: counts this user's events inside the window only, and says by how many it missed  [${th?.counted} of ${th?.needed}, missed by ${th?.missedBy}]`);

    const met = await addRule({ name: `A met ${S}`, conditions: cond, logic: { threshold: 4, groupBy: "user" } });
    const would = await explainWhyNot(T, met, event);
    ok(would?.outcome === "would_fire" && would.blockedAt === null, "every gate passes and there is no alert: says so, and where else to look");
    await db.execute(sql`INSERT INTO alerts (id, tenant_id, title, description, severity, status, category, correlation_rule_id, created_at) VALUES (${randomUUID()}, ${T}, ${`A met ${S}`}, 'x', 'high', 'new', 'other', ${met}, ${new Date(t0 - 90_000)})`);
    const cooled = await explainWhyNot(T, met, event);
    ok(cooled?.blockedAt === "cooldown" && /already fired/.test(cooled.because), "the rule had already fired inside the window: stopped at \"cooldown\"");
    await db.execute(sql`INSERT INTO alerts (id, tenant_id, title, description, severity, status, category, correlation_rule_id, created_at) VALUES (${randomUUID()}, ${T}, ${`A met ${S}`}, 'x', 'high', 'new', 'other', ${met}, ${new Date(t0 + 1_000)})`);
    const fired = await explainWhyNot(T, met, event);
    ok(fired?.outcome === "fired" && !!fired.steps.find((s) => s.step === "fired")?.alertId, "it did fire: says so and gives the alert");
    ok((await explainWhyNot(T2, met, event)) === null, "another tenant asking about this rule and event gets nothing");
  }

  console.log("\nB2. a new rule is run over the past");
  {
    const M = `retro-${S} beacon`;
    for (let i = 0; i < 6; i++) await addLog({ at: now - 2 * 86_400_000 - i * 20_000, message: M, user: "svc-backup", ip: "91.92.109.9" });
    const hit = await addRule({ name: `B hit ${S}`, conditions: [{ field: "message", operator: "contains", value: `retro-${S}` }], logic: { threshold: 5, groupBy: "user" }, createdAt: now });
    const [hitRow] = await rows(sql`SELECT * FROM correlation_rules WHERE id = ${hit}`);
    const camel = (r: any) => ({ ...r, isEnabled: r.is_enabled, ruleLogic: r.rule_logic, timeWindowMinutes: r.time_window_minutes, tenantId: r.tenant_id });
    await recordRuleVersion({ tenantId: T, ruleId: hit, rule: camel(hitRow), action: "created", actor: { type: "user", id: "u1", label: "analyst" } });
    await settleRuleRetro(120_000);
    const r = await readRuleRetro(T, hit);
    ok(r.status === "done" && r.firings >= 1 && r.reason === "created", `recording its creation replays it over stored events, unasked  [${r.status === "done" ? `${r.firings} firing(s), ${r.matchingEvents} matching event(s)` : r.status}]`);
    ok(r.status === "done" && !!r.firstFiringAt && new Date(r.firstFiringAt).getTime() < now - 86_400_000 && r.topFirings[0]?.groupValue === "svc-backup", "the result says when it would first have fired, and for whom");
    const al = await rows(sql`SELECT title, description, correlation_rule_id FROM alerts WHERE tenant_id = ${T} AND title LIKE 'Rule matches past activity:%'`);
    ok(al.length === 1 && al[0].correlation_rule_id === hit && /would have fired/.test(al[0].description) && /not live alerts/.test(al[0].description), "one alert says it would have fired, and that these are not live alerts");

    const miss = await addRule({ name: `B miss ${S}`, conditions: [{ field: "message", operator: "contains", value: `nothing-${S}-matches-this` }], createdAt: now });
    const [missRow] = await rows(sql`SELECT * FROM correlation_rules WHERE id = ${miss}`);
    await recordRuleVersion({ tenantId: T, ruleId: miss, rule: camel(missRow), action: "created", actor: { type: "user", id: "u1" } });
    await recordRuleVersion({ tenantId: T, ruleId: hit, rule: { ...camel(hitRow), name: "renamed" }, previousRule: camel(hitRow), action: "updated", actor: { type: "user", id: "u1" } });
    await settleRuleRetro(120_000);
    const m = await readRuleRetro(T, miss);
    ok(m.status === "done" && m.firings === 0, "a rule that matches nothing in the past is replayed and stored too");
    ok((await rows(sql`SELECT 1 FROM alerts WHERE tenant_id = ${T} AND title LIKE 'Rule matches past activity:%'`)).length === 1, "…and raises no alert; nor does renaming the first rule");
    ok((await readRuleRetro(T2, hit)).status === "none", "another tenant sees no result for it");
  }

  console.log("\nC2. clocks, written and read back");
  {
    _resetSourceClockForTest();
    const t = Date.now();
    for (let i = 0; i < 40; i++) { noteClockSample(T, "fw-local-time", t + 5 * 3600_000 - i, t); noteClockSample(T, "fw-good", t - 1500 - i, t); noteClockSample(T2, "other-tenant-fw", t + 900_000, t); }
    for (let i = 0; i < 5; i++) noteClockSample(T, "fw-quiet", t + 7200_000, t);
    ok((await flushSourceClocks()) === 3, "readings with enough events are written; a source seen five times is not");
    const mine = await readSourceClocks([T]);
    ok(mine.length === 2 && mine[0].source === "fw-local-time" && mine[0].kind === "timezone" && mine[0].correctionSeconds === -5 * 3600, "the wrong one is listed first, with its correction");
    ok((await readSourceClocks([T], true)).length === 1, "asked for wrong clocks only, the good one is left out");
    ok(mine.every((c) => c.tenantId === T) && (await readSourceClocks([])).length === 0, "another tenant's sources are not returned");

    console.log("\nC3. a correction, applied on request");
    const H = 3600_000, now = Date.now();
    ok(clockCorrectionMs(T, "fw-local-time", now + 5 * H, now) === 0, "nothing is shifted until a correction is applied");
    const refused = await setSourceClockCorrection(T, "fw-good", true, "gate");
    ok(!refused.ok, `a source whose reading says its clock is right cannot be given one  [${refused.ok ? "applied" : refused.reason}]`);
    const applied = await setSourceClockCorrection(T, "fw-local-time", true, "gate@example.test");
    ok(applied.ok && applied.seconds === -5 * 3600, "applying takes the MEASURED amount — the caller does not supply one");
    ok(clockCorrectionMs(T, "fw-local-time", now + 5 * H, now) === -5 * H, "an event five hours ahead is brought back by five hours");
    ok(clockCorrectionMs(T, "fw-local-time", now + 5 * H - 20 * 60_000, now) === -5 * H, "…and so is one delivered twenty minutes late");
    ok(clockCorrectionMs(T, "fw-local-time", now - 2_000, now) === 0, "an event whose time is already right is left alone — the day the device is fixed, nothing good is moved");
    ok(clockCorrectionMs(T, "fw-local-time", now + 9 * H, now) === 0 && clockCorrectionMs(T, "fw-local-time", now + 5 * H - 2 * H, now) === 0, "…as is one that is off by some other amount");
    ok(clockCorrectionMs(T, "fw-good", now + 5 * H, now) === 0 && clockCorrectionMs(T2, "fw-local-time", now + 5 * H, now) === 0, "another source, and the same name in another tenant, are not touched");
    const listed = (await readSourceClocks([T])).find((c) => c.source === "fw-local-time");
    ok(!!listed && listed.applied === -5 * 3600 && listed.appliedBy === "gate@example.test" && !!listed.appliedAt, "the card is told what is applied, since when, and by whom");
    _resetSourceClockForTest();
    ok(clockCorrectionMs(T, "fw-local-time", now + 5 * H, now) === 0 && (await refreshClockCorrections()) >= 1 && clockCorrectionMs(T, "fw-local-time", now + 5 * H, now) === -5 * H, "another worker learns of it from the table");
    // Through the writer: the stored time is shifted and the source's own time is kept.
    {
      // normalize() is what every enqueue runs first; calling it alone queues and stores nothing.
      const { batchLogWriter } = await import("../server/batchLogWriter");
      const said = new Date(Date.now() + 5 * H);
      const kept: any[] = [{ tenantId: T, source: "fw-local-time", level: "info", category: "system", message: "corrected through the writer", timestamp: said, rawPayload: { raw: "x" } }];
      (batchLogWriter as any).normalize(kept[0]);
      const e = kept[0];
      ok(!!e && Math.abs((e.timestamp as Date).getTime() - Date.now()) < 5_000 && e.rawPayload?.originalTimestamp === said.toISOString() && e.rawPayload?.raw === "x" && e.rawPayload?.clockCorrectionSeconds === -5 * 3600,
        `through the writer the event is stored at the corrected time, with the time the source gave kept beside it  [${e ? `${Math.round(((e.timestamp as Date).getTime() - Date.now()) / 1000)} s from now, original ${e.rawPayload?.originalTimestamp}` : "not queued"}]`);
    }
    const stopped = await setSourceClockCorrection(T, "fw-local-time", false, "gate");
    ok(stopped.ok && clockCorrectionMs(T, "fw-local-time", Date.now() + 5 * H, Date.now()) === 0 && !(await readSourceClocks([T])).find((c) => c.source === "fw-local-time")?.applied, "stopped, nothing is shifted and the card says so");
  }

  console.log("\nD. an alert is sealed as it is written");
  if (!seal.alertSealEnabled()) { ok(false, "this environment has no FIELD_ENCRYPTION_KEY or SESSION_SECRET, so nothing can be signed — the seal cannot be tested"); }
  else {
    ok(await seal.ensureAlertSeal(), "the tables and the trigger are set up");
    // A server left running against this database signs each alert as it is
    // written, before the steps below can show it unsigned. Say that, rather
    // than fail five checks that look like a broken sealer.
    const others = (await rows(sql`SELECT count(*)::int AS n FROM pg_stat_activity WHERE application_name = 'exsiem-alert-seal-listen'`))[0].n;
    ok(others === 0, `no other ExSIEM process is signing alerts in this database while this runs  [${others} listening — stop it and run again]`);
    await seal.sealNewAlerts();
    const mk = async (title: string, tenant = T) => {
      const id = randomUUID();
      await db.execute(sql`INSERT INTO alerts (id, tenant_id, title, description, severity, status, category, source_log_ids, mitre_technique_ids) VALUES (${id}, ${tenant}, ${title}, 'seen on the wire', 'high', 'new', 'intrusion', ARRAY['log-1','log-2'], ARRAY['T1110'])`);
      return id;
    };
    const base = (await rows(sql`SELECT COALESCE(MAX(seq), 0)::int AS n FROM alert_seals WHERE tenant_id = ${T}`))[0].n;
    const a1 = await mk(`seal one ${S}`), a2 = await mk(`seal two ${S}`), a3 = await mk(`seal three ${S}`), a4 = await mk(`seal four ${S}`), other = await mk(`other tenant ${S}`, T2);
    const rec = (await rows(sql`SELECT created, hash FROM alert_creation WHERE alert_id = ${a1}`))[0];
    ok(!!rec && rec.created.title === `seal one ${S}` && rec.created.severity === "high" && Array.isArray(rec.created.sourceLogIds) && /^[0-9a-f]{64}$/.test(rec.hash), "an alert inserted by plain SQL has a creation record at once — no application code was involved");
    ok((await seal.verifyAlertSeal(T, a1))?.state === "pending", "before the sealer runs it is \"pending\", not verified");
    ok((await seal.sealNewAlerts()) >= 5, "the sealer signs what is new");
    const v1 = await seal.verifyAlertSeal(T, a1);
    ok(v1?.state === "sealed" && v1.seq === base + 1 && v1.changedSinceCreation.length === 0, `then it is "sealed", in sequence  [seq ${v1?.seq}]`);
    ok((await seal.sealNewAlerts()) === 0, "nothing is sealed twice");
    const chain = await seal.verifyAlertChain(T);
    ok(chain.ok && chain.checked >= 4 && chain.unsealed === 0, `the tenant's chain verifies end to end  [${chain.checked} seals]`);
    ok((await seal.verifyAlertSeal(T2, a1)) === null && (await seal.verifyAlertSeal(T, other)) === null, "one tenant cannot verify, or learn of, another's alert");

    await db.execute(sql`UPDATE alerts SET severity = 'critical', status = 'investigating' WHERE id = ${a1}`);
    const changed = await seal.verifyAlertSeal(T, a1);
    ok(changed?.state === "sealed" && changed.changedSinceCreation.length === 1 && changed.changedSinceCreation[0].field === "severity" && changed.changedSinceCreation[0].atCreation === "high" && changed.changedSinceCreation[0].now === "critical",
      "a triage that raises the severity: still sealed, and reported as a change — was high, now critical. Status is not evidence and is not reported");

    await db.execute(sql`UPDATE alert_creation SET created = jsonb_set(created, '{title}', '"nothing to see"') WHERE alert_id = ${a2}`);
    ok((await seal.verifyAlertSeal(T, a2))?.state === "tampered", "the creation record edited in the database → tampered");
    await db.execute(sql`UPDATE alert_creation SET hash = encode(sha256(convert_to(created::text, 'UTF8')), 'hex') WHERE alert_id = ${a2}`);
    const rehashed = await seal.verifyAlertSeal(T, a2);
    ok(rehashed?.state === "tampered" && /replaced after it was sealed/.test(rehashed.reason), "…and recomputing its hash to match does not help: the hash that was signed is the old one");
    await db.execute(sql`UPDATE alert_seals SET hash = (SELECT hash FROM alert_creation WHERE alert_id = ${a2}) WHERE alert_id = ${a2}`);
    const resigned = await seal.verifyAlertSeal(T, a2);
    ok(resigned?.state === "tampered" && /signature does not verify/.test(resigned.reason), "…nor does rewriting the seal to carry the new hash: the signature needs the key, which is not in the database");

    await db.execute(sql`DELETE FROM alert_seals WHERE alert_id = ${a3}`);
    const after = await seal.verifyAlertSeal(T, a4);
    ok(after?.state === "tampered" && /missing|removed/.test(after.reason), "a seal removed from the chain → the one after it no longer verifies");
    const broken = await seal.verifyAlertChain(T);
    ok(!broken.ok && broken.brokenAtSeq !== null, `and the chain reports where it breaks  [at seq ${broken.brokenAtSeq}: ${broken.reason}]`);

    await db.execute(sql`ALTER TABLE alerts DISABLE TRIGGER exsiem_alert_created`);
    const bare = await mk(`no trigger ${S}`);
    await db.execute(sql`ALTER TABLE alerts ENABLE TRIGGER exsiem_alert_created`);
    ok((await seal.verifyAlertSeal(T, bare))?.state === "not_sealed", "an alert written while the trigger was off is \"not sealed\" — never reported as verified");
    ok((await seal.verifyAlertChain(T)).alertsWithoutRecord >= 1, "…and the chain report counts it");

    console.log("\nD2. signed as it is written, not on the next tick");
    // Nothing here calls sealNewAlerts(): the insert trigger notifies, the
    // notification arrives when the insert commits, and the listener signs.
    ok(await seal.startAlertSealListener(), "a process listens for the trigger's notification");
    await new Promise((r) => setTimeout(r, 400));          // its catch-up run for what was written before it listened
    const waits: number[] = [];
    for (let k = 0; k < 5; k++) {
      const t0 = Date.now();
      const id = await mk(`signed at once ${k} ${S}`, T2);
      let state = "";
      while (Date.now() - t0 < 5_000) { state = (await seal.verifyAlertSeal(T2, id))?.state ?? ""; if (state === "sealed") break; await new Promise((r) => setTimeout(r, 10)); }
      waits.push(state === "sealed" ? Date.now() - t0 : -1);
    }
    ok(waits.every((w) => w >= 0), `five alerts written one after another are each signed without the timer  [${waits.join(", ")} ms]`);
    ok(waits.every((w) => w >= 0 && w < 1_000), `…each within a second of being written — it was up to ten  [slowest ${Math.max(...waits)} ms]`);
    const chain2 = await seal.verifyAlertChain(T2);
    ok(chain2.ok && chain2.checked >= 5, `and their chain verifies  [${chain2.checked} seals]`);
    await seal.stopAlertSealListener();
    const late = await mk(`after the listener stopped ${S}`, T2);
    await new Promise((r) => setTimeout(r, 600));
    ok((await seal.verifyAlertSeal(T2, late))?.state === "pending", "with nothing listening an alert waits, as before, for the timer — which is why the timer stays");
    ok((await seal.sealNewAlerts()) >= 1 && (await seal.verifyAlertSeal(T2, late))?.state === "sealed", "…and the timer's run signs it");
  }
} finally {
  await cleanup();
}
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
