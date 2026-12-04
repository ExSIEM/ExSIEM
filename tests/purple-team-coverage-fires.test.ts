/**
 * Purple-team coverage FIRES (review round sixteen).
 *
 * Round eight of docs/audits/REVIEW_2026-09_FULL_CODEBASE.md recorded: "`purple-team-coverage`
 * reports zero firing rules for its ransomware scenario while 2,376 ransomware
 * rules are seeded, so it is a defect in the coverage simulation rather than a
 * content gap." Running it down found three things, and this gate pins the one
 * that was still true:
 *
 *   1. The zero itself no longer reproduced. 69f5c62d (after round eight) added
 *      "Ransomware Mass Encryption Reported", a threshold-1 rule for the
 *      scenario's aggregate line. 2,376 was 36 ransomware rules × 66 leaked test
 *      tenants in a 97,608-rule database — copies, not detections.
 *   2. The library's ransomware detections are VOLUME rules — "Ransomware File
 *      Extension Mass Rename" is threshold 20 grouped by HOST — and the injected
 *      rows carried no host. purpleTeamEngine ran each template through the real
 *      parser (c0f99006) but adopted only sourceIp/destinationIp/user/action from
 *      it, so `resolveGroupKey(entry, "host")` was "" on every drill row and the
 *      engine FAILED CLOSED, correctly, for every host-grouped rule (12 in the
 *      library) and every process-grouped one (3). Real ingestion of the same
 *      line carries hostname in rawPayload and host.name/process.name/file.path
 *      in normalizedPayload (logGate → normalizeParsedLine), so a drill and
 *      production evaluated the same event on different data. That is the
 *      simulation defect, and it was invisible only because no scenario yet
 *      supplied a volume-rule's worth of events.
 *   3. impact-001 described "thousands of files" renamed and emitted two.
 *
 * The fix makes injected rows what ingestion would have produced for the same
 * line (buildInjectedEntry: raw line, hostname/application, port/protocol/iocs,
 * normalizedPayload) and gives impact-001 the per-file rename feed its own
 * description promises. No rule was touched.
 *
 * PART A (no DB): source pins — the engine injects through batchLogWriter and
 *   scores from the alerts table (the REAL pipeline; it has no matcher of its
 *   own to drift), and its entry builder carries the fields the engine's group
 *   resolver reads.
 * PART B (needs DATABASE_URL, fails closed in CI): seeds the out-of-box library
 *   the way the server does (seedOutOfBoxRules), starts the real batch writer
 *   and realtime pipeline in-process, runs a real (non-dry) runSimulation over
 *   EVERY shipped scenario, and asserts from alert evidence (source_log_ids)
 *   that each scenario fired at least one enabled rule, and that impact-001
 *   reached its host-grouped volume rule.
 *
 * Red-proof (recorded in the round-sixteen entry): dropping `hostname` and
 * `normalizedPayload` from buildInjectedEntry turns impact-001 back to a single
 * firing rule and this gate red; restoring them turns it green.
 *
 * Run:  DATABASE_URL=postgresql://... npx tsx tests/purple-team-coverage-fires.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { requireLiveDb } from "./_require-live-db";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// Block comments and full-line // comments only, so a `https://` inside a
// scenario template string is left alone.
function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
}

// The scenario library WITHOUT importing purpleTeamEngine (which pulls in the DB
// module): the SCENARIOS array is pure data literals, so slice + eval it — the
// same loader tests/purple-team-coverage.test.ts uses.
function loadScenarios(): any[] {
  const src = read("server/purpleTeamEngine.ts");
  const start = src.indexOf("const SCENARIOS: PurpleTeamScenario[] = [");
  const arrStart = src.indexOf("= [", start) + 2;
  let depth = 0, i = arrStart, end = -1;
  for (; i < src.length; i++) {
    const ch = src[i];
    if (ch === "[") depth++;
    else if (ch === "]") { depth--; if (depth === 0) { end = i; break; } }
  }
  return (0, eval)("(" + src.slice(arrStart, end + 1) + ")");
}

// The volume rule the ransomware scenario must reach, and what it needs.
const VOLUME_RULE = "Ransomware File Extension Mass Rename";
const VOLUME_RULE_THRESHOLD = 20;

// ── PART A: the simulation is the real pipeline, fed realistic rows ─────────
console.log("\n── Part A: the simulator injects through the engine and shapes rows as ingestion does ──");
{
  const eng = stripComments(read("server/purpleTeamEngine.ts"));

  // The engine has no matcher of its own. Injection goes through the batch
  // writer (onPreWrite/onFlush are the correlation hooks) and scoring reads the
  // alerts the correlation engine wrote — so there is no second implementation
  // of rule matching here to fall behind compileRule/evaluateCondition.
  ok(/batchLogWriter\.enqueueMany\(entries\)/.test(eng),
    "purpleTeamEngine: scenario rows are injected through batchLogWriter.enqueueMany (the real pipeline)");
  ok(/\.from\(alerts\)/.test(eng) && /sourceLogIds: alerts\.sourceLogIds/.test(eng),
    "purpleTeamEngine: scoring reads the correlation engine's alerts (with source_log_ids evidence)");
  ok(!/case\s+"contains"\s*:/.test(eng) && !/\.operator\s*===/.test(eng) &&
     !/compileRule\(/.test(eng) && !/evaluateCondition\(/.test(eng) && !/new RegExp\(/.test(eng),
    "purpleTeamEngine: contains no private rule matcher (nothing to drift from the engine's compileRule)");

  // The rows carry what the engine's group/field resolver reads.
  ok(/^import \{ normalizeParsedLine \} from "\.\/logNormalizer";/m.test(eng),
    "purpleTeamEngine: imports the ingest normalizer (normalizeParsedLine)");
  ok(/export function buildInjectedEntry\(/.test(eng),
    "purpleTeamEngine: exports buildInjectedEntry (the one place a scenario line becomes a row)");
  const builderStart = eng.indexOf("export function buildInjectedEntry(");
  const builderEnd = eng.indexOf("\n}\n", builderStart);
  const builder = builderStart >= 0 && builderEnd > builderStart ? eng.slice(builderStart, builderEnd) : "";
  ok(/normalizedPayload,?\s*$/m.test(builder) && /normalizeParsedLine\(parsed/.test(builder),
    "buildInjectedEntry: sets normalizedPayload from normalizeParsedLine (host.name / process.name / file.path resolve)");
  ok(/hostname: parsed\?\.hostname/.test(builder),
    "buildInjectedEntry: carries the parser's hostname into rawPayload (the host group key, as routes.ts does)");
  ok(/raw: template/.test(builder),
    "buildInjectedEntry: keeps the original line in rawPayload.raw (the searchable surface real ingest keeps)");
  ok(/port: parsed\?\.port/.test(builder) && /protocol: parsed\?\.protocol/.test(builder) && /iocs: parsed\?\.iocs/.test(builder),
    "buildInjectedEntry: carries port/protocol/iocs like processIngestedLogs");
  ok(/source: "purple-team-simulator"/.test(builder) && /simulatedAttack: true/.test(builder) && /rawTemplate: template/.test(builder),
    "buildInjectedEntry: drill attribution markers are preserved (source, simulatedAttack, rawTemplate)");

  // …and runSingleScenario actually uses it.
  const rs = eng.indexOf("async function runSingleScenario(");
  const rsEnd = eng.indexOf("batchLogWriter.enqueueMany(entries)", rs);
  const injectBlock = rs >= 0 && rsEnd > rs ? eng.slice(rs, rsEnd) : "";
  ok(/buildInjectedEntry\(\{/.test(injectBlock),
    "runSingleScenario: every injected row is built by buildInjectedEntry");
  ok(/const id = randomUUID\(\);/.test(injectBlock) && /injectedLogIds\.add\(id\)/.test(injectBlock),
    "runSingleScenario: pre-minted ids still flow into injectedLogIds (attribution unchanged)");

  // The ransomware scenario supplies a volume rule's worth of per-file renames on
  // ONE host. Without this the host fix would be unobservable here and the
  // scenario would keep emitting two renames while describing thousands.
  const impact = loadScenarios().find((s) => s.id === "impact-001");
  ok(!!impact, "impact-001 (Ransomware File Encryption) exists");
  const renames = (impact?.logTemplates ?? []).filter((l: string) =>
    /FILE-SRV01 fsrm: .+ renamed to .+\.locked$/.test(l));
  ok(renames.length >= VOLUME_RULE_THRESHOLD,
    `impact-001 emits at least ${VOLUME_RULE_THRESHOLD} per-file renames on one host for "${VOLUME_RULE}" (got ${renames.length})`);
  ok(new Set(renames).size === renames.length, "impact-001 rename lines are distinct files, not one line repeated");

  // A drill neither consumes nor is gated by production cooldown state. Found
  // by Part B on the unfixed code: lat-002 scored MISSED because its only
  // detector (4648, threshold 1) had fired for cred-003 fifty seconds earlier
  // and the rule-level cooldown refused the second fire — and that drill fire
  // had stamped last_triggered, which would have silenced a REAL 4648 alert.
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/export function isSimulatedTrigger\(log: BatchLogEntry\): boolean \{\s*return log\.source === "purple-team-simulator"\s*\|\|\s*\(log\.rawPayload as any\)\?\.simulatedAttack === true;/.test(rp),
    "realtimePipeline: one exported drill predicate, the same shape createAlertFromRule trusts for paging/SOAR");
  const fitStart = rp.indexOf("export async function fireIfThresholdMet(");
  const fit = fitStart >= 0 ? rp.slice(fitStart, rp.indexOf("function evaluateCondition(", fitStart)) : "";
  ok(/const simulated = isSimulatedTrigger\(log\);/.test(fit),
    "fireIfThresholdMet: decides drill-ness with the shared predicate");
  // The cooldown key is `cooldownKeyOf(groupVal)` since the tenant hierarchy's
  // phase 2 (an inherited fire is keyed by the child it fires in); the drill
  // exemption in front of it is unchanged.
  ok(/if \(!simulated && isGroupOnCooldown\(rule\.id, cooldownKeyOf\(groupVal\), rule\.timeWindowMs, evtAnchorMs\)\) return;/.test(fit),
    "fireIfThresholdMet: the per-group cooldown does not gate a drill");
  ok(/const cooldownGate = simulated \? sql`TRUE` : sql`\(last_triggered IS NULL OR last_triggered < \$\{windowStart\}\)`;/.test(fit),
    "fireIfThresholdMet: the rule-level last_triggered cooldown does not gate a drill (and still gates production)");
  // `simulated || inherited`: an inherited fire (phase 2) never stamps the
  // owner's last_triggered either — the same gate, for the same reason.
  ok(/const stampTriggered = simulated \|\| inherited \? sql`` : sql`last_triggered = NOW\(\),`;/.test(fit) &&
     (fit.match(/SET \$\{stampTriggered\}/g) ?? []).length === 2 && !/SET last_triggered = NOW\(\)/.test(fit),
    "fireIfThresholdMet: a drill never stamps last_triggered (both branches), so it cannot silence a real alert");
  ok(/if \(usePerGroup && \(groupVal \|\| inherited\) && !simulated\) markGroupFired\(/.test(fit),
    "fireIfThresholdMet: a drill never marks its group fired");
  const fpStart = rp.indexOf("export function alertFingerprint(");
  const fp = fpStart >= 0 ? rp.slice(fpStart, rp.indexOf("async function createAlertFromRule(", fpStart)) : "";
  ok(/const drill = isSimulatedTrigger\(log\)/.test(fp) && /\$\{discriminator\}\$\{drill\}:\$\{bucket\}/.test(fp) &&
     /scenarioId \?\? \(log\.rawPayload as any\)\?\.purpleTeamRunId/.test(fp),
    "alertFingerprint: a drill alert dedups per scenario, so two scenarios exercising one rule each get their own alert");
}

// ── PART B: live proof through the real pipeline ─────────────────────────────
async function liveProof() {
  if (!requireLiveDb("the purple-team fires proof (Part B)")) return;
  console.log("\n── Part B: every shipped scenario fires through the real pipeline against seeded rules ──");

  const { randomUUID } = await import("crypto");
  const pg = (await import("pg")).default;
  const { seedOutOfBoxRules } = await import("../server/outOfBoxRules");
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const { startRealtimePipeline, ensureRulesLoaded, _compiledRulesSnapshot } = await import("../server/realtimePipeline");
  const { runSimulation, getAllScenarios } = await import("../server/purpleTeamEngine");
  const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");

  // Random id: this test may run beside other DB-backed tests on one database.
  const TENANT = `purple-fires-${randomUUID().slice(0, 8)}`;
  const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();

  try {
    await c.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, 'Purple fires gate', 'pf@local') ON CONFLICT (id) DO NOTHING`, [TENANT]);
    await c.query(`INSERT INTO users (id, email, first_name, last_name, is_active) VALUES ('system','system@exsiem.local','ExSIEM','System',false) ON CONFLICT (id) DO NOTHING`);

    // Seed the way the server does. seedOutOfBoxRules tops EVERY tenant up
    // under an advisory lock and SKIPS when another node holds it, so retry
    // until this tenant actually holds the library rather than trust one call.
    let enabled = 0;
    for (let attempt = 1; attempt <= 5 && enabled < 1000; attempt++) {
      const r = await seedOutOfBoxRules();
      enabled = Number((await c.query(
        `SELECT count(*)::int AS n FROM correlation_rules WHERE tenant_id = $1 AND is_enabled = true`, [TENANT])).rows[0].n);
      console.log(`  seed attempt ${attempt}: seeded=${r.seeded} skipped=${r.skipped} → ${enabled} enabled rules for ${TENANT}`);
      if (enabled < 1000) await new Promise((r) => setTimeout(r, 2000));
    }
    ok(enabled >= 1000, `the tenant holds the seeded out-of-box library (${enabled} enabled rules)`);

    // The real pipeline, in-process: the writer's lane timers, the correlation
    // hooks (onPreWrite → single-event rules, onFlush → every rule + threshold
    // recount from security_logs), and the rule cache loaded from THIS database.
    batchLogWriter.start();
    startRealtimePipeline();
    ok(await ensureRulesLoaded(120_000), "the correlation engine loaded its rule cache from the database");
    const loaded = _compiledRulesSnapshot().filter((r) => r.tenantId === TENANT).length;
    ok(loaded === enabled, `the engine compiled every enabled rule of the tenant (${loaded}/${enabled})`);

    const scenarios = getAllScenarios();
    const ids = scenarios.map((s) => s.id);
    // Per-scenario settle time: the lanes flush within 100 ms; the threshold
    // recount and alert insert are a few DB round-trips. 2.5 s is generous and
    // the scan window is injectedAt … injectedAt + 5 s + delayMs.
    const delayMs = Number(process.env.PURPLE_FIRES_DELAY_MS ?? "2500");
    const t0 = Date.now();
    const run = await runSimulation(TENANT, ids, { delayMs });
    console.log(`  run ${run.id}: status=${run.status} scenarios=${run.totalScenariosRun} injected=${run.logsInjected} ` +
      `detected=${run.detectedCount} partial=${run.partialCount} missed=${run.missedCount} coverage=${run.overallCoverageScore}% in ${Math.round((Date.now() - t0) / 1000)}s`);
    ok(run.status === "complete", `the simulation completed (status=${run.status}${run.error ? `, error=${run.error}` : ""})`);
    ok(run.results.length === scenarios.length, `every shipped scenario produced a result (${run.results.length}/${scenarios.length})`);
    await batchLogWriter.flushAll();

    // Which rules fired per scenario — from EVIDENCE: the alert's source_log_ids
    // point at rows whose raw_payload names the scenario and this run.
    const firedByScenario = new Map<string, Set<string>>();
    const rows = (await c.query(
      `SELECT DISTINCT l.raw_payload->>'scenarioId' AS scenario_id, r.name AS rule_name
         FROM alerts a
         JOIN security_logs l ON l.tenant_id = a.tenant_id AND l.id = ANY(a.source_log_ids)
         JOIN correlation_rules r ON r.id = a.correlation_rule_id
        WHERE a.tenant_id = $1 AND l.raw_payload->>'purpleTeamRunId' = $2`, [TENANT, run.id])).rows;
    for (const r of rows) {
      if (!firedByScenario.has(r.scenario_id)) firedByScenario.set(r.scenario_id, new Set());
      firedByScenario.get(r.scenario_id)!.add(r.rule_name);
    }

    let totalFired = 0;
    for (const res of run.results) {
      const fired = [...(firedByScenario.get(res.scenarioId) ?? [])].sort();
      totalFired += fired.length;
      const verdict = res.detected ? "detected" : res.partial ? "partial" : "MISSED";
      console.log(`  ${res.scenarioId.padEnd(11)} ${verdict.padEnd(8)} alerts=${String(res.alertsFired).padStart(2)} rules=${fired.length} ${JSON.stringify(fired)}`);
      ok(res.alertsFired >= 1 && fired.length >= 1,
        `${res.scenarioId} (${res.scenarioName}): at least one enabled rule fired on its injected telemetry (alerts=${res.alertsFired}, rules=${fired.length})`);
    }
    console.log(`  total distinct (scenario, rule) firings: ${totalFired}`);

    // The ransomware scenario: the aggregate-line rule (69f5c62d) AND the
    // host-grouped volume rule, which is the one that needed a host to count on.
    const impactFired = [...(firedByScenario.get("impact-001") ?? [])];
    ok(impactFired.includes(VOLUME_RULE),
      `impact-001: the host-grouped volume rule "${VOLUME_RULE}" (threshold ${VOLUME_RULE_THRESHOLD}, groupBy host) fired — the drill rows carried a host`);
    ok(impactFired.length >= 2,
      `impact-001: at least 2 distinct rules fired (got ${impactFired.length}: ${JSON.stringify(impactFired)})`);
    const impactResult = run.results.find((r) => r.scenarioId === "impact-001");
    ok(impactResult?.detected === true, "impact-001 scores detected (an attributable alert matched an expected pattern)");

    // Volume-rule evidence is the exact survivor set, not one trigger row.
    const volumeAlert = (await c.query(
      `SELECT cardinality(a.source_log_ids) AS n FROM alerts a JOIN correlation_rules r ON r.id = a.correlation_rule_id
        WHERE a.tenant_id = $1 AND r.name = $2 ORDER BY a.created_at DESC LIMIT 1`, [TENANT, VOLUME_RULE])).rows[0];
    ok(Number(volumeAlert?.n ?? 0) >= VOLUME_RULE_THRESHOLD,
      `the volume alert carries the rename rows that met the threshold as evidence (source_log_ids=${volumeAlert?.n ?? 0})`);

    // Coverage: everything the static satisfiability pin promises, the pipeline delivers.
    ok(run.missedCount === 0, `no scenario is missed by the real pipeline (missed=${run.missedCount})`);
  } finally {
    batchLogWriter.stop();
    try { await batchLogWriter.flushAll(); } catch {}
    await purgeTenant(c, TENANT);
    const residue = await tenantResidue(c, TENANT);
    ok(residue.total === 0, `no residue for ${TENANT} (${residue.total} rows)`);
    await c.end();
  }
}

liveProof()
  .then(() => {
    console.log("\n═══════════════════════════════════════════════════");
    console.log(`  Purple-team coverage fires: ${passed} passed, ${failed} failed`);
    console.log("═══════════════════════════════════════════════════");
    if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
    console.log("\n✅ All purple-team coverage-fires checks passed!");
    process.exit(0);
  })
  .catch((e) => { console.error("crash:", e); process.exit(2); });
