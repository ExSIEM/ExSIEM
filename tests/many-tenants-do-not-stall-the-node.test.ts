/** ExSIEM — release regression test. */
/**
 * A node with many tenants starts, stays responsive, and finishes seeding.
 *
 * WHAT WAS WRONG, measured on one node with 80 to 110 tenants (each holds its
 * own copy of the ~1,100-rule library):
 *
 *   - Every worker rebuilt its whole rule cache every 120 s whether or not a
 *     rule had changed: 2.5 s a time, 1.6 to 2.5 s of it one uninterrupted
 *     block of the event loop — every page and API call on the worker waited —
 *     and ~640 MB of garbage. It grows with tenants × rules.
 *   - The rule seeder did every stale tenant in ONE pass and marked none done
 *     until the last statement. A restart before the end lost all of it, and
 *     the next start began again.
 *   - Before touching a tenant it applied 833 rule retirements at four or five
 *     scans of the whole rule table each: 98 s, to find nothing.
 *   - Start-up held syslog and answered not-ready until EVERY tenant was on
 *     this release's library, failing open after 60 s — which, with the two
 *     above, it always reached. After every update: a minute of held lines.
 *   - Setting up alert sealing failed at every start ("tuple concurrently
 *     updated"): the sealer and its listener both created the trigger function.
 *
 * WHAT IS PINNED.
 *
 *   1. The rule change log: a trigger records every statement that changes a
 *      rule — including an in-place update that keeps its timestamps, which
 *      the count/newest-timestamp check could not see — and NOT a rule's
 *      trigger count being bumped when it fires.
 *   2. The timed rebuild is skipped when the log says nothing changed, and
 *      runs when something has.
 *   3. A rebuild over tens of thousands of rules never holds the event loop
 *      for long; the copies of one rule share their compiled conditions; each
 *      keeps its OWN matcher, because the matcher is bound to the rule's tenant.
 *   4. The seeder works a few tenants at a time and a pass stopped part-way
 *      keeps what it finished; the next pass does only the rest.
 *   5. A retirement still happens when its rule is in the table, and when
 *      none is the pass asks the table twice, not four thousand times.
 *   6. The readiness gate waits for a tenant with NO library, not for one on
 *      the last release's.
 *   7. Alert-seal setup run from several places at once succeeds.
 *   8. A list of stored keys has its keys derived off the event loop before it
 *      is decrypted (19 AI-model keys held the loop 624 ms at every start).
 *
 * Run: npx tsx --env-file=.env tests/many-tenants-do-not-stall-the-node.test.ts
 *      (creates and removes its own tenants; about a minute)
 */
import "../server/bootTimezone";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { requireLiveDb } from "./_require-live-db";

/** One compiled rule of a tenant, as the cache holds it now. */
function cacheBeforeFor(rp: any, tenant: string): any { return rp._compiledRulesSnapshot().find((r: any) => r.tenantId === tenant); }
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const done = (): never => { console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`); process.exit(failed === 0 ? 0 : 1); };
const root = join(import.meta.dirname, "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");

if (!requireLiveDb("many tenants on one node")) done();

const { pool } = await import("../server/db");
const q = async (text: string, params: any[] = []) => (await pool.query(text, params)).rows;
const log = await import("../server/rulesChangeLog");
const rp = await import("../server/realtimePipeline");
const oob = await import("../server/outOfBoxRules");
const seal = await import("../server/alertSeal");

const RUN = `mt${Date.now().toString(36)}`;
const TENANTS = Array.from({ length: 24 }, (_, i) => `${RUN}-${String(i).padStart(2, "0")}`);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Longest time the event loop was held while `f` ran. */
async function longestBlock(f: () => Promise<unknown>): Promise<{ block: number; took: number }> {
  let worst = 0, last = Date.now();
  const iv = setInterval(() => { const n = Date.now(); worst = Math.max(worst, n - last - 10); last = n; }, 10);
  const t = Date.now();
  let took: number;
  // The gap since the timer last ran is read HERE, before anything else: a
  // block that lasts until f() resolves is otherwise never seen, because the
  // timer that would have noticed it is cleared before it gets its turn. (This
  // function first did exactly that, and measured a 2,100 ms block as 155.)
  try { await f(); } finally { took = Date.now() - t; worst = Math.max(worst, Date.now() - last - 10); clearInterval(iv); }
  return { block: worst, took };
}

try {
  // ── 1. The change log ──────────────────────────────────────────────────────
  console.log("\n1. every statement that changes a rule is recorded; bookkeeping is not");
  ok(await log.ensureRulesChangeLog(), "the change log is installed");
  ok((await Promise.all([log.ensureRulesChangeLog(), log.ensureRulesChangeLog(), log.ensureRulesChangeLog()])).every(Boolean), "…and installing it from several places at once is fine");
  const T0 = `${RUN}-log`;
  await q(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [T0, T0, `${T0}@example.test`]);
  const mark = async () => (await log.readRulesChangeMark())!;
  const ruleId = randomUUID();
  let before = await mark();
  ok(typeof before === "string" && before.startsWith("log:"), `it reads as a mark (${before})`);
  ok((await mark()) === before, "two readings with nothing in between are equal");
  await q(`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled) VALUES ($1, $2, $3, 'pattern_match', $4::jsonb, true)`,
    [ruleId, T0, `${RUN} rule`, JSON.stringify([{ field: "message", operator: "contains", value: `${RUN}-needle` }])]);
  ok((await mark()) !== before, "an INSERT moves it");
  before = await mark();
  await q(`UPDATE correlation_rules SET trigger_count = COALESCE(trigger_count, 0) + 1, last_triggered = NOW() WHERE id = $1`, [ruleId]);
  ok((await mark()) === before, "a rule firing (trigger_count, last_triggered) does NOT — or every alert would rebuild every worker's cache");
  await q(`UPDATE correlation_rules SET false_positive_count = 3 WHERE id = $1`, [ruleId]);
  ok((await mark()) === before, "…nor does analyst feedback (false_positive_count)");
  // The seeder's kind of change: new logic, timestamps kept.
  const stamps = (await q(`SELECT count(*)::int AS n, max(created_at)::text AS c, max(updated_at)::text AS u FROM correlation_rules WHERE is_enabled = true AND tenant_id IS NOT NULL AND tenant_id <> ''`))[0];
  await q(`UPDATE correlation_rules SET conditions = $2::jsonb, updated_at = created_at WHERE id = $1`, [ruleId, JSON.stringify([{ field: "message", operator: "contains", value: `${RUN}-other` }])]);
  const stampsAfter = (await q(`SELECT count(*)::int AS n, max(created_at)::text AS c, max(updated_at)::text AS u FROM correlation_rules WHERE is_enabled = true AND tenant_id IS NOT NULL AND tenant_id <> ''`))[0];
  ok(JSON.stringify(stamps) === JSON.stringify(stampsAfter), "a rule's logic rewritten in place with its timestamps kept leaves count and newest-timestamp unchanged — what the old check read");
  ok((await mark()) !== before, "…and moves the change log");
  before = await mark();
  await q(`UPDATE correlation_rules SET is_enabled = false WHERE id = $1`, [ruleId]);
  ok((await mark()) !== before, "disabling a rule moves it");
  before = await mark();
  await q(`DELETE FROM correlation_rules WHERE id = $1`, [ruleId]);
  ok((await mark()) !== before, "a DELETE moves it");
  // A slow transaction commits an id LOWER than one already seen: the count still moves.
  {
    const slow = await pool.connect();
    try {
      await slow.query("BEGIN");
      await slow.query(`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled) VALUES ($1, $2, $3, 'pattern_match', '[{"field":"message","operator":"contains","value":"x"}]'::jsonb, true)`, [randomUUID(), T0, `${RUN} slow`]);
      await q(`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled) VALUES ($1, $2, $3, 'pattern_match', '[{"field":"message","operator":"contains","value":"y"}]'::jsonb, true)`, [randomUUID(), T0, `${RUN} fast`]);
      const seenFast = await mark();
      await slow.query("COMMIT");
      ok((await mark()) !== seenFast, "a transaction that commits after a later one was already seen still moves it");
    } finally { slow.release(); }
  }
  // The UPDATE trigger compares the statement's before and after rows, column by column.
  const cols = (await q(`SELECT pg_get_functiondef('exsiem_rules_changed_upd'::regproc) AS d`))[0]?.d ?? "";
  const all = (await q(`SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'correlation_rules'`)).map((r: any) => r.column_name as string);
  const unwatched = all.filter((c) => !cols.includes(`o."${c}"::text IS DISTINCT FROM n."${c}"::text`));
  ok(unwatched.sort().join(",") === [...log.RULE_BOOKKEEPING_COLUMNS].sort().join(","), `every column of the table is watched except the named bookkeeping ones — a column added later counts by default  [not watched: ${unwatched.join(", ")}]`);

  // ── 4. The seeder, a few tenants at a time ─────────────────────────────────
  console.log("\n4. the seeder works in batches, and a pass stopped part-way keeps what it finished");
  for (const t of TENANTS) await q(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [t, t, `${t}@example.test`]);
  const marked = async () => Number((await q(`SELECT count(*)::int AS n FROM tenant_content_seed WHERE tenant_id LIKE $1`, [`${RUN}-%`]))[0].n);
  ok(oob.SEED_TENANT_BATCH >= 1 && oob.SEED_TENANT_BATCH <= 50, `tenants are done ${oob.SEED_TENANT_BATCH} at a time`);

  console.log("\n6. the readiness gate");
  ok((await oob.shippedRuleContentSettled()) === false, "with tenants that hold no library, the gate is not settled");

  oob._stopSeedAfterBatchesForTest(2);
  await oob.seedOutOfBoxRules();
  oob._stopSeedAfterBatchesForTest(null);
  const afterStop = await marked();
  ok(afterStop >= oob.SEED_TENANT_BATCH && afterStop <= 2 * oob.SEED_TENANT_BATCH, `a pass stopped after two batches has marked those tenants done, and no others  [${afterStop} marked]`);
  const partial = await q(`SELECT s.tenant_id, s.rule_count, (SELECT count(*)::int FROM correlation_rules r WHERE r.tenant_id = s.tenant_id) AS n FROM tenant_content_seed s WHERE s.tenant_id LIKE $1`, [`${RUN}-%`]);
  ok(partial.length > 0 && partial.every((r: any) => r.n === r.rule_count && r.n > 500), `…and each of them holds its whole library  [${partial[0]?.n} rules]`);
  const seedRun = await longestBlock(() => oob.seedOutOfBoxRules());
  ok((await marked()) === TENANTS.length + 1, `the next pass finishes the rest  [${await marked()} of ${TENANTS.length + 1} marked, ${seedRun.took} ms]`);
  ok(seedRun.block < 400, `…without holding the event loop  [longest block ${seedRun.block} ms]`);
  const third = await oob.seedOutOfBoxRules();
  ok(third.seeded === 0, "and a pass with nothing to do seeds nothing");
  ok((await oob.shippedRuleContentSettled()) === true, "(6) once every tenant holds a library the gate settles");
  await q(`UPDATE tenant_content_seed SET fingerprint = 'an-earlier-release' WHERE tenant_id LIKE $1`, [`${RUN}-%`]);
  ok((await oob.shippedRuleContentSettled()) === true, "(6) tenants on an EARLIER release's library do not unsettle it — they detect with that library while the seeder brings them forward");
  await q(`DELETE FROM tenant_content_seed WHERE tenant_id = $1`, [TENANTS[0]]);
  ok((await oob.shippedRuleContentSettled()) === false, "(6) a tenant with no mark at all does");

  // ── 5. Retirements ─────────────────────────────────────────────────────────
  console.log("\n5. a retirement is still applied when its rule is in the table");
  const retired = Object.entries(oob.RETIRED_RULE_NAMES as Record<string, string | null>);
  const withdrawn = retired.find(([, to]) => to === null)?.[0];
  if (withdrawn) {
    const A = TENANTS[1];
    await q(`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled) VALUES ($1, $2, $3, 'pattern_match', '[{"field":"message","operator":"contains","value":"z"}]'::jsonb, true), ($4, $2, $5, 'pattern_match', '[{"field":"message","operator":"contains","value":"z"}]'::jsonb, true)`,
      [randomUUID(), A, withdrawn, randomUUID(), `${withdrawn} (variant 2)`]);
    await oob.seedOutOfBoxRules();
    const left = await q(`SELECT name FROM correlation_rules WHERE tenant_id = $1 AND name IN ($2, $3)`, [A, withdrawn, `${withdrawn} (variant 2)`]);
    ok(left.length === 0, `a withdrawn rule, and a generated variant of it, are removed  ["${withdrawn}": ${left.length} left]`);
  } else ok(true, "(no withdrawn rule in this release's map to try)");
  const src = read("server/outOfBoxRules.ts");
  const pass = src.slice(src.indexOf("const retirements = Object.entries(RETIRED_RULE_NAMES);"), src.indexOf("// Top every tenant up to the FULL out-of-box ruleset."));
  ok(/if \(presenceKnown && !present\.has\(oldName\)\) continue;/.test(pass) && pass.indexOf("presenceKnown && !present.has(oldName)") < pass.indexOf("DELETE FROM correlation_rules"),
    "a retirement with no row in the table runs no statement");
  ok(/presenceKnown = true;/.test(pass) && /catch \(e: any\) \{[\s\S]{0,260}applying every retirement/.test(pass), "…and if the table cannot be asked, every retirement is applied as before");

  // ── 2, 3. The rule cache ───────────────────────────────────────────────────
  console.log("\n3. a rebuild over every tenant's rules does not hold the event loop");
  await rp._refreshCorrelationRulesForTests();                // warm: the first build measures every regex once
  const rebuild = await longestBlock(() => rp._refreshCorrelationRulesForTests());
  const snap = rp._compiledRulesSnapshot();
  const mine = snap.filter((r: any) => String(r.tenantId).startsWith(`${RUN}-`));
  ok(mine.length > 20_000, `the cache holds this test's tenants' rules (${mine.length} of ${snap.length})`);
  // 300 ms up to 150,000 rules (a hundred-odd tenants). Beyond that the limit is
  // the collector's own pauses over a heap of that size — 401 ms at 572,000
  // rules — and a full rebuild is by then the rare case (start-up, and the
  // half-hourly safety rebuild): an edit re-reads one tenant (6b).
  const blockLimit = snap.length <= 150_000 ? 300 : 1_000;
  ok(rebuild.block < blockLimit, `the longest the event loop was held during a rebuild of ${snap.length} rules: ${rebuild.block} ms, limit ${blockLimit} (it was 1,600 to 2,500 ms at 111,000)`);
  const byName = new Map<string, any[]>();
  for (const r of mine) { const a = byName.get(r.name); if (a) a.push(r); else byName.set(r.name, [r]); }
  const copies = [...byName.values()].find((a) => a.length >= 2 && new Set(a.map((r) => r.tenantId)).size >= 2)!;
  ok(!!copies && copies[0].conditions === copies[1].conditions, "two tenants' copies of one rule share their compiled conditions");
  ok(!!copies && typeof copies[0].match === "function" && copies[0].match !== copies[1].match, "…and each has its own handle on the matcher");

  // ── 3b. One matcher per rule text, and never another tenant's answer ───────
  console.log("\n3b. the copies of a rule share one compiled matcher, and each is still asked as its own tenant");
  const pipelineSrc = read("server/realtimePipeline.ts");
  ok(/let sharedMatch = sharedMatchers\.get\(textKey\);[\s\S]{0,400}compiled\.match = bindSharedMatcher\(sharedMatch, compiled\.tenantId\);/.test(pipelineSrc), "the rebuild compiles a matcher once per rule text and binds each copy to its tenant");
  const compiler = pipelineSrc.slice(pipelineSrc.indexOf("export function compileRule"), pipelineSrc.indexOf("export function compileRule") + 22_000);
  ok(/const bound: RuleTenantCell = cell \?\? \{ tenant: r\.tenantId \};/.test(compiler) && !/const tenant = r\.tenantId|, tenant\)|\(tenant,/.test(compiler) && (compiler.match(/bound\.tenant/g) ?? []).length === 4,
    "every per-tenant question the matcher asks — reference sets (two operators), non-scalar fields, source identities — reads the tenant from the cell, none from a captured string");
  // Two tenants, a reference set of the SAME name with different members, the
  // same rule in each: "user not in the allow-list". A copy answered as the
  // other tenant would alert on its own allowed user and stay silent on a
  // stranger — the worst way for sharing to go wrong.
  const [tA, tB] = [TENANTS[1], TENANTS[2]];
  rp.__setReferenceSetCacheForTests(rp.buildReferenceSetCache([
    { tenantId: tA, name: "Allowed Admins", value: "alice" }, { tenantId: tB, name: "Allowed Admins", value: "bob" },
  ]));
  const ruleName = `Admin not on the allow-list ${RUN}`;
  for (const t of [tA, tB]) {
    await q(`INSERT INTO correlation_rules (tenant_id, name, rule_type, conditions, rule_logic, is_enabled) VALUES ($1, $2, 'pattern_match', $3::jsonb, '{"threshold":1}'::jsonb, true)`,
      [t, ruleName, JSON.stringify([{ field: "user", operator: "not_in_referenceset", value: "Allowed Admins" }, { field: "source", operator: "equals", value: "gate-admin" }])]);
  }
  await rp._refreshCorrelationRulesForTests();
  const pair = rp._compiledRulesSnapshot().filter((r: any) => r.name === ruleName);
  const cpA = pair.find((r: any) => r.tenantId === tA)!, cpB = pair.find((r: any) => r.tenantId === tB)!;
  const ev = (user: string, tenantId: string) => ({ user, source: "gate-admin", tenantId, message: "" }) as any;
  const lcOf = (e: any) => ({ user: e.user, source: e.source, message: "" });
  ok(!!cpA && !!cpB && cpA.conditions === cpB.conditions && cpA.match !== cpB.match, "the two tenants' copies are in the cache, sharing conditions");
  let wrong = 0;
  for (let i = 0; i < 2_000; i++) {
    // Interleaved, so each call follows one made as the other tenant.
    const ea = ev(i % 2 ? "alice" : "bob", tA), eb = ev(i % 2 ? "alice" : "bob", tB);
    if (cpA.match!(ea, lcOf(ea)) !== (ea.user !== "alice")) wrong++;
    if (cpB.match!(eb, lcOf(eb)) !== (eb.user !== "bob")) wrong++;
    if (cpB.match!(ea, lcOf(ea)) !== (ea.user !== "bob")) wrong++;
  }
  ok(wrong === 0, `4,000 interleaved evaluations: tenant A's copy never fires on its allowed admin and always on B's, and the reverse  [${wrong} wrong]`);
  await q(`DELETE FROM correlation_rules WHERE name = $1`, [ruleName]);
  await rp._refreshCorrelationRulesForTests();   // the cache is level with the table again for what follows
  // What it buys: memory per copy. Measured, with a collection forced before each reading.
  const v8 = await import("node:v8"); const vm = await import("node:vm");
  v8.setFlagsFromString("--expose-gc"); const gc = vm.runInNewContext("gc") as () => void;
  const heap = () => { gc(); return process.memoryUsage().heapUsed; };
  const defs = rp._compiledRulesSnapshot().filter((r: any) => r.tenantId === TENANTS[3]).slice(0, 600);
  const measureCopies = (make: (d: any, t: number) => unknown) => { const keep: unknown[] = []; const h0 = heap(); for (let t = 0; t < 20; t++) for (const d of defs) keep.push(make(d, t)); const per = (heap() - h0) / keep.length; return { per, keep }; };
  const ownCost = measureCopies((d, t) => rp.compileRule({ ...d, tenantId: `m-${t}`, match: undefined }));
  const cells = new Map<any, any>();
  const sharedCost = measureCopies((d, t) => { let s = cells.get(d); if (!s) { const cell = { tenant: "" }; s = { cell, fn: rp.compileRule({ ...d, match: undefined }, cell) }; cells.set(d, s); } return rp.bindSharedMatcher(s, `m-${t}`); });
  ok(defs.length === 600 && sharedCost.per * 4 < ownCost.per, `a copy's matcher costs ${Math.round(sharedCost.per)} bytes shared against ${Math.round(ownCost.per)} of its own (${(ownCost.per / sharedCost.per).toFixed(1)}× less) — what lets hundreds of tenants fit one worker's memory`);

  console.log("\n2. on the timer, nothing changed means nothing rebuilt");
  const s0 = rp.getRuleRebuildStats();
  ok(s0.exact === true, "the cache was loaded against the change log");
  const skip = await longestBlock(() => rp._refreshRulesOnTimerForTests());
  const s1 = rp.getRuleRebuildStats();
  ok(s1.built === s0.built && s1.skippedUnchanged === s0.skippedUnchanged + 1, `the timed rebuild is skipped  [${skip.took} ms]`);
  await q(`UPDATE correlation_rules SET trigger_count = COALESCE(trigger_count, 0) + 1 WHERE id = $1`, [mine[0].id]);
  await rp._refreshRulesOnTimerForTests();
  ok(rp.getRuleRebuildStats().built === s0.built, "…and still skipped after a rule has only fired");
  const newRule = randomUUID();
  await q(`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled) VALUES ($1, $2, $3, 'pattern_match', '[{"field":"message","operator":"contains","value":"q"}]'::jsonb, true)`, [newRule, TENANTS[2], `${RUN} added later`]);
  await rp._refreshRulesOnTimerForTests();
  const s2 = rp.getRuleRebuildStats();
  ok(rp._compiledRuleIdsForTests().includes(newRule), "a rule added since is in the cache after the next timer");
  ok(s2.built === s0.built && s2.partial === s0.partial + 1 && s2.lastPartialTenants === 1, `…by re-reading ONE tenant's rules, not everyone's  [${s2.lastBuildMs} ms]`);

  // ── 6b. Only what changed, and exactly what a full read would give ─────────
  console.log("\n6b. one tenant's rules are re-read; the result is what a full read gives");
  const markNow = async () => (await log.readRulesChangeMark())!;
  const m0 = await markNow();
  await q(`UPDATE correlation_rules SET description = description, conditions = conditions, is_enabled = is_enabled WHERE tenant_id = $1`, [TENANTS[4]]);
  await q(`DELETE FROM correlation_rules WHERE id = $1`, [randomUUID()]);
  await q(`UPDATE correlation_rules SET name = name WHERE id = $1`, [randomUUID()]);
  ok((await markNow()) === m0, "a statement that leaves every rule as it was — a seeder rewriting 1,100 rules to what they already are, a DELETE of nothing — is not a change");
  const cacheBefore = rp._compiledRulesSnapshot();
  const keptObject = cacheBefore.find((r: any) => r.tenantId === TENANTS[6])!;
  const victims = cacheBefore.filter((r: any) => r.tenantId === TENANTS[5]).slice(0, 4);
  const addedRule = randomUUID();
  await q(`UPDATE correlation_rules SET conditions = '[{"field":"message","operator":"contains","value":"changed-by-the-gate"}]'::jsonb WHERE id = $1`, [victims[0].id]);
  await q(`UPDATE correlation_rules SET is_enabled = false WHERE id = $1`, [victims[1].id]);
  await q(`DELETE FROM correlation_rules WHERE id = $1`, [victims[2].id]);
  await q(`UPDATE correlation_rules SET output_severity = 'critical', name = name || ' (renamed)' WHERE id = $1`, [victims[3].id]);
  await q(`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, rule_logic, is_enabled) VALUES ($1, $2, $3, 'pattern_match', '[{"field":"user","operator":"equals","value":"nobody-in-particular"}]'::jsonb, '{"threshold":3}'::jsonb, true)`, [addedRule, TENANTS[7], `${RUN} added to another tenant`]);
  const namedTenants = (await q(`SELECT DISTINCT changed_for FROM correlation_rules_changes WHERE id > $1`, [m0.split(":")[2]])).map((r: any) => r.changed_for).sort();
  ok(namedTenants.join() === [TENANTS[5], TENANTS[7]].sort().join(), `the change log names the two tenants whose rules changed, and no other  [${namedTenants.length}]`);
  const p0 = rp.getRuleRebuildStats();
  const partRun = await longestBlock(() => rp._refreshRulesOnTimerForTests());
  const p1 = rp.getRuleRebuildStats();
  const cacheAfter = rp._compiledRulesSnapshot();
  ok(p1.built === p0.built && p1.partial === p0.partial + 1 && p1.lastPartialTenants === 2, `the timer re-reads those two tenants  [${partRun.took} ms, longest block ${partRun.block} ms, against ${rebuild.took} ms for everyone]`);
  // 3×, not 5×: about 100 ms of a timed refresh is fixed cost (the change-log
  // read, the prefilter swap) that does not shrink with the tenant count, and CI
  // runners measured the full rebuild at 4.65× to 10× of it — 5× failed a run
  // that had re-read exactly the two tenants (asserted above). What this line is
  // for is a refresh that reads everyone again, which lands near 1×.
  ok(partRun.took * 3 < rebuild.took, `…in a fraction of a full rebuild's time (${partRun.took} ms against ${rebuild.took} ms)`);
  const inCache = (id: string) => cacheAfter.find((r: any) => r.id === id);
  ok(inCache(victims[0].id)?.conditions[0]?.value === "changed-by-the-gate" && !inCache(victims[1].id) && !inCache(victims[2].id) && inCache(victims[3].id)?.severity === "critical" && inCache(addedRule)?.threshold === 3,
    "an edited rule is the new rule, a disabled and a deleted one are gone, a renamed one is renamed, an added one is there");
  ok(cacheAfter.find((r: any) => r.id === keptObject.id) === keptObject, "a tenant whose rules did not change keeps the very objects it had — nothing of its was re-read");
  const sibling = cacheAfter.find((r: any) => r.tenantId === TENANTS[5] && r.id !== victims[0].id && r.id !== victims[3].id)!;
  const twin = cacheAfter.find((r: any) => r.tenantId === TENANTS[6] && r.name === sibling.name);
  ok(!!twin && twin.conditions === sibling.conditions, "and the re-read tenant's copies still share their compiled conditions with every other tenant's");
  const partialSig = rp._ruleCacheSignatureForTests();
  await rp._refreshCorrelationRulesForTests();
  const fullSig = rp._ruleCacheSignatureForTests();
  ok(partialSig.digest === fullSig.digest && partialSig.rules === fullSig.rules && partialSig.prefilterEntries === fullSig.prefilterEntries && fullSig.prefilterEntries > 10_000,
    `the cache after the partial re-read is, entry for entry, the cache a full read builds: ${fullSig.rules} rules, ${fullSig.tenants} tenant indexes, ${fullSig.prefilterEntries} prefilter entries  [${partialSig.digest.slice(0, 12)} / ${fullSig.digest.slice(0, 12)}]`);
  // The prefilter index, updated for some partitions, against one built from scratch.
  {
    const { LiteralPrefilter } = await import("../server/lib/literalPrefilter");
    type E = { literal: string; item: string; partition: string };
    const base: E[] = [];
    for (const t of ["a", "b", "c"]) for (const [lit, item] of [["failed password", "r1"], ["password", "r2"], ["powershell -enc", "r3"], ["shell", "r4"]]) base.push({ literal: lit, item: `${t}:${item}`, partition: t });
    const replaced: E[] = [{ literal: "mimikatz", item: "b:new1", partition: "b" }, { literal: "password", item: "b:new2", partition: "b" }, { literal: "katz", item: "b:new3", partition: "b" }];
    const updated = new LiteralPrefilter<string>(); for (const e of base) updated.add(e.literal, e.item, e.partition); updated.build();
    updated.replacePartitions(["b"], replaced);
    const fresh = new LiteralPrefilter<string>(); for (const e of [...base.filter((e) => e.partition !== "b"), ...replaced]) fresh.add(e.literal, e.item, e.partition); fresh.build();
    const hits = (f: any, text: string, part: string) => { const set = new Set<string>(); f.collect(text, set, part); return [...set].sort().join(); };
    const texts = ["failed password for root", "powershell -enc aaaa", "ran mimikatz.exe", "nothing here", "password shell katz"];
    const same = texts.every((x) => ["a", "b", "c"].every((part) => hits(updated, x, part) === hits(fresh, x, part)));
    ok(same && hits(updated, "ran mimikatz.exe", "b") === "b:new1,b:new3" && hits(updated, "ran mimikatz.exe", "a") === "" && hits(updated, "failed password", "b") === "b:new2",
      "a prefilter with one partition replaced answers as one built from scratch — a literal added after the build is found, and the replaced tenant's old entries are gone");
    updated.build(); updated.build();
    const again = new Set<string>(); let adds = 0; updated.collect("failed password", { add: (v: string) => { adds++; again.add(v); return again; } } as any, "a");
    ok(adds === 2 && again.size === 2, `building the index again does not file a pattern twice  [${adds} offered, ${again.size} distinct]`);
  }
  const pipelineNow = read("server/realtimePipeline.ts");
  const immediate = pipelineNow.slice(pipelineNow.indexOf("function evaluateLogImmediate"), pipelineNow.indexOf("function evaluateLogImmediate") + 4_000);
  ok(/if \(prefilterEnabled && rulePrefilter\) \{[\s\S]{0,900}buckets\.push\(Array\.from\(getBatchRuleCandidates\(entry, lc\)\)\);/.test(immediate) && /const index = rulesIndexByTenant\.get\(tenantId\);/.test(immediate) && /if \(!ruleAppliesTo\(rule, tenantId\)\) continue;/.test(immediate),
    "the streaming path evaluates the prefilter's candidates for the log's tenant (its tenant's own index with the prefilter off), and still checks each rule applies to that tenant");
  // A log line is offered its own tenant's rules, not everyone's.
  const mineOnly = rp._streamingCandidateCountForTests(TENANTS[6], "no-such-source"), everyones = rp._compiledRulesSnapshot().length;
  ok(mineOnly > 0 && mineOnly < 2_000 && everyones > 20_000, `the streaming path walks ${mineOnly} rules for one tenant's log, of ${everyones} loaded — it walked all of them, so the work per log grew with every tenant added`);
  ok(/const RULES_FP = \/\^log:\(\\d\+\):\(\\d\+\)\\\|plan:\(\[0-9a-f\]\{32\}\)\$\/;/.test(read("server/realtimePipeline.ts")) && /const exact = RULES_FP\.test\(rulesFingerprint\);/.test(read("server/realtimePipeline.ts")) && !/!rulesPlanInUse &&/.test(read("server/realtimePipeline.ts")) && /\|plan:\$\{await readPropagationMark\(\)\}/.test(read("server/realtimePipeline.ts")),
    "the fingerprint covers how rules propagate between tenants, so an unchanged library is skipped with a hierarchy in use too");
  // Two callers at once share one build rather than each holding every rule in memory.
  const b0 = rp.getRuleRebuildStats().built;
  await Promise.all([rp._refreshCorrelationRulesForTests(), rp._refreshCorrelationRulesForTests(), rp._refreshCorrelationRulesForTests()]);
  const ran = rp.getRuleRebuildStats().built - b0;
  ok(ran >= 1 && ran <= 2, `three callers at once are served by one build and at most one follow-up, not three  [${ran}]`);

  // ── 7. Alert-seal setup ────────────────────────────────────────────────────
  // ── 6c. The half-hourly check is a look at the triggers, not a full read ────
  // Every half hour each worker used to read EVERY tenant's rules "in case a
  // trigger was dropped". It now looks at the triggers; the full read is daily.
  console.log("\n6c. every half hour the triggers are checked; nobody's rules are re-read unless one is missing");
  {
    const MIN = 60_000;
    await rp._refreshCorrelationRulesForTests();
    const a0 = rp.getRuleRebuildStats();
    rp._ageRuleTimersForTests({ safetyCheckMs: 31 * MIN, fullBuildMs: 31 * MIN });
    const quiet = await longestBlock(() => rp._refreshRulesOnTimerForTests());
    const a1 = rp.getRuleRebuildStats();
    ok(a1.safetyChecks === a0.safetyChecks + 1 && a1.built === a0.built && a1.partial === a0.partial, `half an hour on, nothing changed: the triggers are checked and no rule is re-read  [${quiet.took} ms against ${rebuild.took} ms for the full read this used to be]`);
    ok(quiet.took * 5 < rebuild.took, "…at a small fraction of the full read's cost");

    // Old log entries are trimmed at the check; that must not look like a change.
    await q(`INSERT INTO correlation_rules_changes (at, changed_for) SELECT NOW() - interval '3 hours', $1 FROM generate_series(1, 25)`, [TENANTS[2]]);
    await rp._refreshRulesOnTimerForTests();                 // picks the 25 entries up as a change for one tenant
    const b0 = rp.getRuleRebuildStats();
    rp._ageRuleTimersForTests({ safetyCheckMs: 31 * MIN, fullBuildMs: 31 * MIN });
    await rp._refreshRulesOnTimerForTests();                 // the check: trims them
    const left = Number((await q(`SELECT count(*)::int AS n FROM correlation_rules_changes WHERE at < NOW() - interval '1 hour'`))[0].n);
    const b1 = rp.getRuleRebuildStats();
    await rp._refreshRulesOnTimerForTests();                 // an ordinary tick after it
    const b2 = rp.getRuleRebuildStats();
    ok(left <= 1 && b1.built === b0.built && b1.partial === b0.partial, `the check trims old log entries without re-reading anyone  [${left} old entr${left === 1 ? "y" : "ies"} left]`);
    ok(b2.built === b1.built && b2.partial === b1.partial && b2.skippedUnchanged === b1.skippedUnchanged + 1, "…and the next ordinary tick sees nothing changed — the trim was accounted for, not mistaken for an edit");

    // A real edit that lands just before a check is still picked up, for its tenant only.
    const lateRule = randomUUID();
    await q(`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled) VALUES ($1, $2, 'added before the check', 'pattern_match', '[{"field":"message","operator":"contains","value":"zz"}]'::jsonb, true)`, [lateRule, TENANTS[3]]);
    rp._ageRuleTimersForTests({ safetyCheckMs: 31 * MIN, fullBuildMs: 31 * MIN });
    await rp._refreshRulesOnTimerForTests();
    const c1 = rp.getRuleRebuildStats();
    ok(rp._compiledRuleIdsForTests().includes(lateRule) && c1.built === b2.built && c1.partial === b2.partial + 1, "a rule added just before the check is loaded by it, by re-reading that one tenant");

    // The thing the half-hourly full read was there for: a trigger that is gone.
    await q(`ALTER TABLE correlation_rules DISABLE TRIGGER exsiem_rules_changed_upd`);
    const missed = cacheBeforeFor(rp, TENANTS[4]);
    await q(`UPDATE correlation_rules SET output_severity = 'critical' WHERE id = $1`, [missed.id]);
    await rp._refreshRulesOnTimerForTests();
    ok(rp._compiledRulesSnapshot().find((r: any) => r.id === missed.id)?.severity !== "critical" || missed.severity === "critical", "with the UPDATE trigger disabled, an edit does not reach the log (the case the check exists for)");
    rp._ageRuleTimersForTests({ safetyCheckMs: 31 * MIN, fullBuildMs: 31 * MIN });
    await rp._refreshRulesOnTimerForTests();
    const d1 = rp.getRuleRebuildStats();
    const enabled = (await q(`SELECT count(*)::int AS n FROM pg_trigger WHERE tgrelid = 'correlation_rules'::regclass AND tgname LIKE 'exsiem_rules_changed_%' AND tgenabled <> 'D' AND NOT tgisinternal`))[0].n;
    ok(d1.triggersRepaired === c1.triggersRepaired + 1 && d1.built === c1.built + 1, "the next check finds the trigger disabled, and reads every tenant's rules once");
    ok(Number(enabled) === 4, `…after putting all four triggers back  [${enabled} enabled]`);
    ok(rp._compiledRulesSnapshot().find((r: any) => r.id === missed.id)?.severity === "critical", "…so the edit that was missed is in the cache");

    // And the unconditional full read still happens — daily.
    const e0 = rp.getRuleRebuildStats();
    rp._ageRuleTimersForTests({ safetyCheckMs: 0, fullBuildMs: 23 * 60 * MIN });
    await rp._refreshRulesOnTimerForTests();
    ok(rp.getRuleRebuildStats().built === e0.built, "23 hours after a full read: not yet");
    rp._ageRuleTimersForTests({ safetyCheckMs: 0, fullBuildMs: 25 * 60 * MIN });
    await rp._refreshRulesOnTimerForTests();
    ok(rp.getRuleRebuildStats().built === e0.built + 1, "25 hours after: everything is read again, once a day");
  }

  console.log("\n7. alert-seal setup from several places at once");
  seal._resetAlertSealSetupForTest();
  ok((await Promise.all([seal.ensureAlertSeal(), seal.ensureAlertSeal(), seal.ensureAlertSeal(), seal.ensureAlertSeal()])).every(Boolean), "four at once all succeed");
  const sealSrc = read("server/alertSeal.ts");
  ok(/ensuring \?\?= ensureAlertSealOnce\(\)/.test(sealSrc) && /pg_advisory_xact_lock\(hashtext\('exsiem:alert_seal_setup'\)\)/.test(sealSrc), "one at a time in a process, and under a lock other processes take too");

  // ── 8. A list of stored secrets ────────────────────────────────────────────
  console.log("\n8. decrypting a list of stored keys");
  const sec = await import("../server/security");
  // Encrypted in a CHILD process, so this one has never derived their keys —
  // which is the state of every process at its first list read.
  const { execFileSync } = await import("node:child_process");
  const made = JSON.parse(execFileSync(process.execPath, ["--import", "tsx", "-e",
    `import("./server/security").then((s) => console.log(JSON.stringify(Array.from({ length: 24 }, (_, i) => s.encryptField("key-" + i)))))`],
    { cwd: root, env: process.env, encoding: "utf8" }).trim().split("\n").pop()!) as string[];
  ok(made.length === 24 && made.every((v) => sec.isEncrypted(v)), "24 stored values, each with its own salt, none seen by this process");
  const warm = await longestBlock(() => sec.warmFieldKeys(made.slice(0, 12)));
  const tWarm = Date.now(); const openedWarm = made.slice(0, 12).map((v) => sec.decryptField(v)); const warmMs = Date.now() - tWarm;
  const tCold = Date.now(); made.slice(12).map((v) => sec.decryptField(v)); const coldMs = Date.now() - tCold;
  ok(openedWarm.every((v, i) => v === "key-" + i), "values whose keys were derived ahead decrypt to what was stored");
  ok(warm.block < coldMs / 2 && warmMs < 40, `deriving 12 keys ahead holds the event loop ${warm.block} ms and the decrypts after it take ${warmMs} ms…`);
  ok(coldMs > 4 * Math.max(warmMs, 10), `…where 12 decrypted cold hold it for all of ${coldMs} ms (the measure this check stands on)`);
  ok((await sec.warmFieldKeys([null, undefined, "plain", "zz:zz:zz:zz", ...made])) === 0, "values that are not encrypted, and keys already derived, are nothing to do");
  const store = read("server/storage.ts");
ok((store.match(/return \(await withKeysDerived<AiModel>\(rows\)\)\.map\(\(r: AiModel\) => decryptAiKey\(r\)!\);/g) ?? []).length === 2, "both AI-model lists (one tenant's, and all) derive their keys ahead of the decrypt");
  ok((store.match(/return \(await withKeysDerived<MispConfiguration>\(rows\)\)\.map\(\(r: MispConfiguration\) => decryptMispKey\(r\)!\);/g) ?? []).length === 2, "so do both MISP configuration lists");
  ok(!/return rows\.map\(\(r: (AiModel|MispConfiguration)\) => decrypt/.test(store), "and no list of either decrypts its rows cold");
  ok(/export async function withKeysDerived[\s\S]{0,160}await warmFieldKeys\(rows\.map\(/.test(read("server/security.ts")), "(the helper they call is the warm-up, not a pass-through)");
} catch (e: any) {
  ok(false, `ran to the end (${e?.stack ?? e})`);
} finally {
  try { (await import("../server/outOfBoxRules"))._stopSeedAfterBatchesForTest(null); } catch { /* not loaded */ }
  await pool.query(`DELETE FROM tenants WHERE id LIKE $1`, [`${RUN}-%`]).catch(() => {});
  await pool.query(`DELETE FROM tenant_content_seed WHERE tenant_id LIKE $1`, [`${RUN}-%`]).catch(() => {});
}
await sleep(50);
done();
