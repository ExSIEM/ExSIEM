/**
 * Threshold-rule false positives — does a NORMAL day fill a threshold window?
 *
 * THE LAST UNMEASURED CORNER OF THE NOISE PICTURE. bench-false-positives
 * measures single-event rule precision and says so explicitly: "Threshold/
 * sequence rules are excluded from the rate by design: one benign event cannot
 * fire them." True, and honest — but it leaves the obvious follow-up unanswered.
 * A threshold rule does not need an attack to fire. It needs VOLUME. "10 failed
 * logins from one IP in 5 minutes" is a brute force; it is also a Monday morning
 * after a password policy change. Nothing in this repo has ever checked which
 * shipped threshold rules a quiet, attack-free week would set off.
 *
 * WHAT IS MEASURED. Benign templates are expanded into a stream at a STATED
 * rate, written to real security_logs rows with spread timestamps, and each
 * matching threshold rule is then evaluated through fireIfThresholdMet — the
 * actual production path, including the group resolution, the window count and
 * the per-group cooldown. An alert row that appears is a false positive: the
 * traffic contains no attack.
 *
 * KNOWN INTERMITTENCY — READ BEFORE BLAMING YOUR CHANGE. This bench sometimes
 * reports `current 1 @ 60/h` where the same tree reports 0 on a re-run. The one
 * alert is always `Database Bulk Data Export` on the "nightly-pg-dump" template,
 * which the summary otherwise classifies as POLICY traffic and excludes; the run
 * that fails counts it toward the defect total instead. A `cases` lookup error
 * (`autoCreateCaseForOffense`) is logged on the same runs, so the classification
 * appears to depend on state that is still settling rather than on the rule.
 *
 * It is NOT caused by a rule change. It was reproduced on the released 2.1263.0
 * tree with every rule edit stashed, at 1 failure in 3 runs, by running
 * bench-false-positives immediately before this bench — the closest thing to a
 * trigger that was found. Run in isolation it passed 5 times out of 5 both with
 * and without those edits, so isolated runs do not discriminate and a single
 * failure is not evidence of a regression.
 *
 * Re-run before acting on it. If you do act, fix the CLASSIFICATION rather than
 * the rule — `Database Bulk Data Export` firing on a nightly pg_dump is the
 * expected POLICY outcome, and the defect is that one run in three counts it as
 * something else. Root cause not diagnosed.
 *
 * THE RATE IS AN ASSUMPTION, AND IT IS STATED. There is no such thing as "the"
 * benign volume; a 20-person firm and a 2,000-person firm differ by two orders
 * of magnitude. The default models a small business: EVENTS_PER_HOUR events per
 * template per hour, spread evenly, over WINDOW_HOURS. Both are printed with the
 * result and settable from the environment, so the number can be reproduced or
 * re-derived for a different estate rather than taken on faith. A rule that
 * fires here fires for a business of THIS size — that is the claim, and it is
 * the whole claim.
 *
 * WHY THIS IS NOT JUST "TURN THE THRESHOLDS UP". A rule that fires on benign
 * volume is not automatically mis-thresholded: it may be grouped by the wrong
 * entity (counting tenant-wide what it should count per user), or matching far
 * more than it means to. The report prints the group field and the observed
 * count against the threshold so the actual cause is visible.
 *
 *   DATABASE_URL=…  npx tsx tools/bench-threshold-false-positives.ts [--json]
 *
 * #StumpIndustriesLLC;)
 */

import { randomBytes, randomUUID } from "crypto";
import { readFileSync, writeFileSync, existsSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const JSON_OUT = process.argv.includes("--json");
const UPDATE = process.argv.includes("--update-baseline");
const __dirname = dirname(fileURLToPath(import.meta.url));
const BASELINE_PATH = join(__dirname, "..", "tests", "fixtures", "threshold-fp-baseline.json");

/** A small business: each routine activity happens about this often, per hour. */
const EVENTS_PER_HOUR = Number(process.env.BENIGN_EVENTS_PER_HOUR ?? "60");
const WINDOW_HOURS = Number(process.env.BENIGN_WINDOW_HOURS ?? "1");
const TENANT = "threshold-fp-bench";

function expand(line: string, i: number): string {
  const ip = `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
  return line
    .replace(/\{i\}/g, String(i))
    .replace(/\{ip\}/g, ip)
    .replace(/\{user\}/g, `user${i % 250}`)
    .replace(/\{host\}/g, `HOST-${i % 120}`)
    .replace(/\{port\}/g, String(1024 + (i % 60000)));
}

async function main(): Promise<void> {
  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping threshold false-positive benchmark.");
    return;
  }

  const pg = (await import("pg")).default;
  const rp = await import("../server/realtimePipeline");
  const { parseLogLine } = await import("../server/logParsers");
  // ── The payload production stores, not a hand-made one ─────────────────────
  //
  // This bench built every event — benign templates and the positive control alike —
  // from `parseLogLine` output and stored `{ raw }` as the payload. Production does one
  // more step, `normalizeParsedLine`, which is where ECS-shaped fields such as
  // `event.outcome` come from; only tools/rule-firing-probe.ts did that, so any rule
  // reading a normalized field was invisible to this harness.
  //
  // It stopped being hypothetical in 2.1386.0, when `Brute Force - 5 Failed Logins in
  // 5 Minutes` was correctly moved onto `event.outcome equals failure`. Production and
  // the probe both fire on a textbook `Failed password for admin from <ip>`; this
  // bench's own POSITIVE CONTROL went silent — sixty failed logins from one address,
  // detected by nothing. The bench refused to report its zero, which is exactly right,
  // and that refusal is the only reason the harness defect was visible at all.
  const { normalizeParsedLine } = await import("../server/logNormalizer");
  // `resolveEntryField` reads entry.normalizedPayload, and fetchThresholdCandidates
  // selects the normalized_payload COLUMN — neither of which this bench ever filled, so
  // an ECS-shaped condition resolved to "" on both the live event and the hydrated row.
  const normOf = (p: any, raw: string): Record<string, unknown> | null => {
    try {
      const np = normalizeParsedLine(p as any, undefined, raw) as any;
      return np && typeof np === "object" ? np : null;
    } catch { return null; }
  };
  const { BENIGN_TEMPLATES } = await import("../tests/fixtures/benign-corpus");

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  ExSIEM threshold false positives — does a normal day fire them?");
  console.log("═══════════════════════════════════════════════════════════════");

  // Measure the SOURCE tree, not a stale database (see bench-false-positives).
  if (!/^(1|true|yes)$/i.test(process.env.BENCH_NO_RESEED ?? "")) {
    const { seedOutOfBoxRules } = await import("../server/outOfBoxRules");
    await seedOutOfBoxRules();
  }
  if (!(await rp.ensureRulesLoaded(60_000))) {
    console.log("  ❌ rules did not load — is the DB seeded?"); process.exit(1);
  }

  const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  await c.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "Threshold FP Bench", "threshold-fp@local"]);
  await c.query(
    `INSERT INTO users (id, email, first_name, last_name, is_active)
     VALUES ('system','system@exsiem.local','ExSIEM','System',false) ON CONFLICT (id) DO NOTHING`);
  const wipe = async () => {
    await c.query(`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id=$1)`, [TENANT]);
    await c.query(`DELETE FROM alerts WHERE tenant_id=$1`, [TENANT]);
    await c.query(`DELETE FROM offenses WHERE tenant_id=$1`, [TENANT]);
    await c.query(`DELETE FROM security_logs WHERE tenant_id=$1`, [TENANT]);
  };
  await wipe();

  // Threshold rules only. Evaluate them against the tenant we are filling.
  const rules = (rp._compiledRulesSnapshot() as any[])
    .filter((r) => (r.tenantId || "") === "default" && (r.threshold ?? 1) > 1)
    .map((r) => ({ ...r, tenantId: TENANT }));
  const total = EVENTS_PER_HOUR * WINDOW_HOURS;
  // BOTH buckets. An earlier draft used the clean bucket only, and measured
  // nothing: it had excluded exactly the traffic most likely to fill a threshold
  // window. One mistyped password is a policy-bucket line, and a busy Monday is
  // hundreds of them across hundreds of users — which is precisely the question
  // "does a normal day fire a brute-force rule?" is asking.
  const clean = BENIGN_TEMPLATES as any[];
  console.log(`  threshold rules : ${rules.length}`);
  console.log(`  benign templates: ${clean.length} (clean AND policy — see note in source)`);
  console.log(`  simulated load  : ${EVENTS_PER_HOUR}/hour/template over ${WINDOW_HOURS}h ` +
    `= ${(clean.length * total).toLocaleString()} events, timestamps spread evenly`);
  console.log("  (the rate is an ASSUMPTION — a small business. Re-run with " +
    "BENIGN_EVENTS_PER_HOUR to model a different estate.)");

  const now = Date.now();
  const spanMs = WINDOW_HOURS * 3600_000;
  const lastPerTemplate: any[] = [];

  for (const tpl of clean as any[]) {
    let last: any = null;
    // Batched multi-row INSERT: at a realistic busy rate this is tens of
    // thousands of rows, and one round-trip per row makes the benchmark too slow
    // to run, which in practice means it never gets run.
    const CHUNK = 500;
    let vals: any[] = [], ph: string[] = [], n = 0;
    const flush = async () => {
      if (!ph.length) return;
      await c.query(
        `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, destination_ip, "user", action, protocol, port, raw_payload, normalized_payload) VALUES ` + ph.join(","),
        vals);
      vals = []; ph = [];
    };
    for (let i = 0; i < total; i++) {
      const raw = expand(tpl.line, i);
      const p: any = parseLogLine(raw);
      const ts = new Date(now - spanMs + Math.floor((i / total) * spanMs));
      const id = randomUUID();
      const row = [id, TENANT, ts, p?.source ?? "unknown", p?.level ?? "info", p?.category ?? "general",
                   p?.message ?? "", p?.sourceIp ?? null, p?.destinationIp ?? null, p?.user ?? null,
                   p?.action ?? null, p?.protocol ?? null, p?.port ?? null, JSON.stringify({ raw }),
                   JSON.stringify(normOf(p, raw))];
      ph.push("(" + row.map((_, k) => `$${n * 15 + k + 1}`).join(",") + ")");
      vals.push(...row); n++;
      if (ph.length >= CHUNK) { await flush(); n = 0; }
      last = { id, tenantId: TENANT, timestamp: ts, source: p?.source ?? "unknown",
               level: p?.level ?? "info", category: p?.category ?? "general", message: p?.message ?? "",
               sourceIp: p?.sourceIp ?? null, destinationIp: p?.destinationIp ?? null,
               user: p?.user ?? null, action: p?.action ?? null, protocol: p?.protocol ?? null,
               port: p?.port ?? null, rawPayload: { raw }, normalizedPayload: normOf(p, raw) ?? undefined };
    }
    await flush();
    if (last) lastPerTemplate.push({ tpl, last });
  }

  // Evaluate every threshold rule whose conditions match the template's traffic,
  // through the REAL fire path — window count, group resolution, cooldown, insert.
  let evaluated = 0;
  const culprits: { rule: string; template: string; group: string; value: string }[] = [];
  for (const { tpl, last } of lastPerTemplate) {
    // _fullScanMatchIds returns default-tenant rule ids; the compiled rules were
    // re-pointed at the bench tenant but keep their ids, so this compares cleanly.
    //
    // The probe must carry the DEFAULT tenant. _fullScanMatchIds applies a
    // strict tenant filter — `(rule.tenantId||"") !== (log.tenantId||"")` skips
    // the rule — and every rule in the pipeline's compiled set is "default"
    // while `last` was built with the bench tenant. So this matched ZERO rules,
    // always: coverage 0/273, evaluations 0, and the positive control dead.
    // The bench was reporting "no threshold rule fires on a normal day" while
    // being structurally incapable of firing one. Its own positive control is
    // what surfaced that — without it the zero would have read as a pass.
    //
    // It measured correctly when written (the stored baseline records 15
    // exercised rules). The strict tenant filter landed later, in a per-tenant
    // prefilter fix that was correct on its own terms, and disarmed this bench
    // as a side effect — the failure mode of a measurement that lives outside
    // the gate suite and whose broken output looks exactly like its good one.
    //
    // Only the CONDITION test needs the default tenant; the fire path below
    // still runs against the bench tenant, whose rows are the ones inserted.
    const matching = [...(rp._fullScanMatchIds({ ...last, tenantId: "default" }) as Set<string>)];
    for (const r of rules) {
      if (!matching.includes(r.id)) continue;
      evaluated++;
      const beforeN = Number((await c.query(`SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1 AND correlation_rule_id=$2`, [TENANT, r.id])).rows[0].n);
      try { await rp.fireIfThresholdMet(r as any, last as any); } catch { /* keep going */ }
      const afterN = Number((await c.query(`SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1 AND correlation_rule_id=$2`, [TENANT, r.id])).rows[0].n);
      if (afterN > beforeN) {
        const gv = r.groupByField ? rp.resolveGroupKey(last, r.groupByField) : "(tenant-wide)";
        culprits.push({ rule: r.name, template: tpl.id, group: r.groupByField ?? "-", value: gv });
      }
    }
    (last as any).__tpl = tpl.id;
  }

  const fired = await c.query(
    `SELECT correlation_rule_id, COUNT(*)::int n FROM alerts WHERE tenant_id=$1 GROUP BY 1 ORDER BY 2 DESC`, [TENANT]);
  const byId = new Map(rules.map((r) => [r.id, r]));
  // Split the same way bench-false-positives does, and for the same reason. A
  // scheduled pg_dump IS a bulk data export; "Database Bulk Data Export" firing
  // on it is the rule working as designed. Whether an org wants to see that is a
  // tuning choice, and counting it as a defect would let this benchmark report
  // whatever number it liked by choosing the corpus. Policy-triggered fires are
  // measured and shown, never in the rate.
  const bucketOf = new Map<string, string>((clean as any[]).map((t: any) => [t.id, t.bucket]));
  const policyOnly = (ruleName: string) => {
    const cs = culprits.filter((c) => c.rule === ruleName);
    return cs.length > 0 && cs.every((c) => bucketOf.get(c.template) === "policy");
  };
  const rows = fired.rows.map((x: any) => {
    const r = byId.get(x.correlation_rule_id);
    return { rule: r?.name ?? x.correlation_rule_id, severity: r?.severity ?? "?",
             threshold: r?.threshold, groupBy: r?.groupByField ?? "(tenant-wide)",
             windowMin: r ? Math.round(r.timeWindowMs / 60000) : null, alerts: x.n };
  });

  // ── COVERAGE, stated up front ─────────────────────────────────────────────
  // A "0 false positives" headline is only as broad as the traffic that reached
  // the rules. Most threshold rules target surfaces this corpus does not contain
  // at all, so they were never given a chance to misbehave. Printing the fraction
  // keeps the result from being read as a clean bill of health for all 292.
  // Third instance of the same strict-tenant probe: the coverage figure was
  // computed from a bench-tenant log against default-tenant rules, so it read
  // 0/273 even in the run where 37 rules WERE evaluated. Coverage that always
  // reports zero is worse than no coverage line — it makes an honest caveat
  // look like a measured one.
  const exercised = new Set<string>();
  for (const { last } of lastPerTemplate)
    for (const id of (rp._fullScanMatchIds({ ...last, tenantId: "default" }) as Set<string>)) exercised.add(id);
  const covered = rules.filter((r) => exercised.has(r.id)).length;
  console.log("───────────────────────────────────────────────────────────────");
  console.log(`  COVERAGE: ${covered}/${rules.length} threshold rules ` +
    `(${((covered / rules.length) * 100).toFixed(1)}%) saw any matching traffic.`);
  console.log(`  The result below is a claim about THOSE — the rest were never exercised.`);
  console.log(`  rule evaluations: ${evaluated}`);
  const fpRows = rows.filter((r: any) => !policyOnly(r.rule));
  const policyRows = rows.filter((r: any) => policyOnly(r.rule));
  console.log(`  THRESHOLD RULES THAT FIRED ON ATTACK-FREE TRAFFIC: ${fpRows.length}`);
  for (const r of fpRows) {
    console.log(`    ${String(r.alerts).padStart(4)} alert(s)  [${r.severity}] ${r.rule}`);
    console.log(`           threshold ${r.threshold} / ${r.windowMin}min, grouped by ${r.groupBy}`);
    for (const cu of culprits.filter((x) => x.rule === r.rule))
      console.log(`           triggered by template "${cu.template}", ${cu.group}=${JSON.stringify(cu.value)}`);
  }
  if (!fpRows.length) console.log("    none — a normal day fills no threshold window");
  if (policyRows.length) {
    console.log(`  ── POLICY traffic (alerting here is a tuning choice, not a defect): ${policyRows.length}`);
    for (const r of policyRows) {
      console.log(`    ${String(r.alerts).padStart(4)} alert(s)  [${r.severity}] ${r.rule}`);
      for (const cu of culprits.filter((x) => x.rule === r.rule))
        console.log(`           on "${cu.template}", ${cu.group}=${JSON.stringify(cu.value)}`);
    }
  }

  // ── POSITIVE CONTROL — RUNS LAST, ON PURPOSE ──────────────────────────────
  // An earlier draft ran this BEFORE counting, and the benchmark then reported
  // its own control as a threshold false positive: "Brute Force - 20 Failed
  // Logins" with no culprit template, because there was none. Counting first and
  // controlling afterwards keeps the two populations from mixing at all, which
  // is safer than trying to subtract one from the other.
  // A benchmark that reports zero is worthless unless it can be shown to report
  // non-zero when it should. Drive a known brute force — one source IP, enough
  // failed logins to clear any shipped threshold — through the SAME path and
  // require an alert. If this does not fire, the zero above means the harness is
  // broken, not that the library is quiet, and the run is failed rather than
  // reported as a clean bill of health.
  let controlFired = false;
  {
    const CTL = "198.51.100.66";
    const rows2: any[] = [];
    let ctlLast: any = null;
    for (let i = 0; i < 60; i++) {
      const raw = `<38>Aug  3 12:00:00 app01 sshd[${1000 + i}]: Failed password for admin from ${CTL} port ${40000 + i} ssh2`;
      const p: any = parseLogLine(raw);
      const id = randomUUID();
      const ts = new Date(now - 120_000 + i * 1000);
      rows2.push([id, TENANT, ts, p?.source ?? "sshd", p?.level ?? "info", p?.category ?? "auth",
                  p?.message ?? raw, CTL, null, p?.user ?? null, p?.action ?? null, null, null,
                  JSON.stringify({ raw }), JSON.stringify(normOf(p, raw))]);
      ctlLast = { id, tenantId: TENANT, timestamp: ts, source: p?.source ?? "sshd",
                  level: p?.level ?? "info", category: p?.category ?? "auth",
                  message: p?.message ?? raw, sourceIp: CTL, destinationIp: null,
                  user: p?.user ?? null, action: p?.action ?? null, protocol: null, port: null,
                  rawPayload: { raw }, normalizedPayload: normOf(p, raw) ?? undefined };
    }
    const ph2 = rows2.map((r, k) => "(" + r.map((_: any, j: number) => `$${k * 15 + j + 1}`).join(",") + ")");
    await c.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, destination_ip, "user", action, protocol, port, raw_payload, normalized_payload) VALUES ` + ph2.join(","),
      rows2.flat());
    const before = Number((await c.query(`SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1`, [TENANT])).rows[0].n);
    for (const r of rules) {
      // Same strict-tenant probe as above — this is the line that made the
      // control itself unable to fire.
      if (!(rp._fullScanMatchIds({ ...ctlLast, tenantId: "default" }) as Set<string>).has(r.id)) continue;
      try { await rp.fireIfThresholdMet(r as any, ctlLast as any); } catch { /* keep going */ }
    }
    const after = Number((await c.query(`SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1`, [TENANT])).rows[0].n);
    controlFired = after > before;
  }

  console.log(`  positive control (60 failed logins from one IP): ${controlFired ? "FIRED ✅ instrument works" : "DID NOT FIRE ❌"}`);
  if (!controlFired) {
    console.log("  ❌ the harness could not detect a textbook brute force, so the zero");
    console.log("     above proves nothing. Failing rather than reporting a clean result.");
    await c.end(); process.exit(2);
  }

  await wipe();
  await c.end();

  const report = { eventsPerHour: EVENTS_PER_HOUR, windowHours: WINDOW_HOURS,
                   thresholdRules: rules.length, exercisedRules: covered,
                   firedRules: fpRows.length, policyFiredRules: policyRows.length,
                   rules: fpRows.map((r: any) => r.rule).sort() };
  if (JSON_OUT) { console.log(JSON.stringify(report, null, 2)); return; }

  const baseline = existsSync(BASELINE_PATH) ? JSON.parse(readFileSync(BASELINE_PATH, "utf8")) : null;
  if (UPDATE || !baseline) {
    writeFileSync(BASELINE_PATH, JSON.stringify(report, null, 2) + "\n");
    console.log(`\n  baseline ${baseline ? "UPDATED" : "written"}: ${fpRows.length} rule(s) fire at ${EVENTS_PER_HOUR}/h`);
    return;
  }
  console.log(`\n  baseline ${baseline.firedRules} rule(s) @ ${baseline.eventsPerHour}/h   current ${fpRows.length} @ ${EVENTS_PER_HOUR}/h`);
  if (EVENTS_PER_HOUR !== baseline.eventsPerHour || WINDOW_HOURS !== baseline.windowHours) {
    console.log("  ⚠️  rate differs from the baseline — not comparable, not gating."); return;
  }
  if (fpRows.length > baseline.firedRules) {
    console.log("  ❌ MORE THRESHOLD RULES FIRE ON BENIGN VOLUME than the baseline.");
    console.log("     Fix the threshold, the grouping, or the match — or re-run with");
    console.log("     --update-baseline if the new alert is genuinely wanted.");
    process.exit(1);
  }
  console.log("  ✅ benign volume sets off no more threshold rules than before.");
}

main().then(() => process.exit(0)).catch((e) => { console.error("crash:", e); process.exit(2); });
