/**
 * False-positive benchmark — how much noise does the shipped rule library make
 * on traffic that contains no attack at all?
 *
 * WHY THIS IS THE MISSING RECEIPT. Every other detection measurement in this repo
 * asks "does an attack fire an alert?" (detection-efficacy, rule-fixtures). None
 * asks the question a SOC actually lives with: how many alerts arrive on a normal
 * Tuesday? Alert fatigue is what kills SOCs — a library that detects everything
 * and pages 400 times a day is worse than one that detects slightly less and
 * pages 4 times, because the analyst stops reading either way. Vendors publish
 * detection coverage and never publish this number.
 *
 * WHAT IS MEASURED. Every template in tests/fixtures/benign-corpus.ts is expanded
 * with per-event variation, parsed through the REAL parser (parseLogLine), and
 * evaluated against the REAL loaded rule library. A CLEAN event that matches a
 * rule is a false positive; the rate is FP-events / CLEAN-events.
 *
 * TWO DISTINCTIONS THAT DECIDE WHETHER THE NUMBER IS HONEST:
 *
 *  1. THRESHOLD RULES ARE NOT COUNTED AS ALERTS. A rule with threshold > 1
 *     (`10 failed logins from one IP in 5 minutes`) matching ONE benign event has
 *     not fired anything — it has contributed one count toward a window that will
 *     never fill on benign traffic. Counting those as false positives would
 *     manufacture a scary number out of rules behaving exactly as designed. They
 *     are reported separately as "candidates".
 *
 *  2. POLICY-BUCKET LINES ARE NOT COUNTED AS FALSE POSITIVES. An admin running
 *     sudo, a new IAM user, one mistyped password — whether those deserve an alert
 *     is a judgement about a given org's risk appetite, not a defect. Calling them
 *     FPs would let this benchmark report whatever number it wanted by choosing
 *     the corpus. They are measured and shown, but never in the rate.
 *
 * The actionable output is the NOISIEST-RULES table: a named rule plus the routine
 * template it fires on is a concrete tuning task, not a vague "too noisy" feeling.
 *
 *   DATABASE_URL=…  npx tsx tools/bench-false-positives.ts [eventsPerTemplate]
 *   DATABASE_URL=…  npx tsx tools/bench-false-positives.ts --update-baseline
 *
 * #StumpIndustriesLLC;)
 */

import { randomBytes } from "crypto";
import { readFileSync, writeFileSync, existsSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

// events-per-template is POSITIONAL and this tool also takes a flag, so it must
// not be read off argv[2] by position: `parseInt("--update-baseline", 10)` is
// NaN, `i < NaN` is false on the first test, and the run measures nothing while
// still printing a 0.00% false-positive rate and writing it out. That is not
// hypothetical — it is how 925e5f45 replaced a baseline of 5,900 clean events
// with `"cleanEvents": 0`, and every gate run since has compared against a
// measurement that never happened. Take the first argument that is not a flag,
// and refuse anything that is not a usable count instead of running empty.
const positional = process.argv.slice(2).filter((a) => !a.startsWith("-"));
if (positional.length > 1) {
  console.error(`✗ at most one argument (events per template); got: ${positional.join(" ")}`);
  process.exit(2);
}
const PER_TEMPLATE = positional.length ? Number(positional[0]) : 100;
if (!Number.isInteger(PER_TEMPLATE) || PER_TEMPLATE < 1) {
  console.error(`✗ events per template must be a positive integer; got "${positional[0]}".`);
  console.error("  Flags go anywhere on the line; the count is the only positional argument.");
  process.exit(2);
}
const UPDATE = process.argv.includes("--update-baseline");
const __dirname = dirname(fileURLToPath(import.meta.url));
const BASELINE_PATH = join(__dirname, "..", "tests", "fixtures", "false-positive-baseline.json");

/** Deterministic per-event variation — no RNG, so a run is reproducible. */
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
    console.log("⚠️  DATABASE_URL not set — skipping false-positive benchmark.");
    return;
  }

  const rp = await import("../server/realtimePipeline");
  const { parseLogLine } = await import("../server/logParsers");
  // ── THE PAYLOAD PRODUCTION STORES, NOT A HAND-MADE ONE ─────────────────────
  //
  // Every event here was built from `parseLogLine` output with `{ raw }` as the
  // payload, which is NOT what ingest produces: ingest runs one more step,
  // `normalizeParsedLine`, and that is where the ECS tree comes from. Without it,
  // `resolveEntryField` loses four of its tiers — the curated PAYLOAD_FIELD_PATHS
  // table (`process_name`, `command_line`, `event_id`, `logon_type`, `file_path`,
  // `dns_query`, `url`, `user_agent`, `http_status`, …), the ExNorm spellings, the
  // ~1,000 catalogued dotted paths, and the label fallback. A condition on any of
  // them resolved to "" on every one of the 100,000+ events this bench replays, so
  // THE RULES THAT READ THEM WERE NOT MEASURED AT ALL. A 0.00% noise floor over a
  // corpus that cannot reach a rule is not a result about that rule.
  //
  // The threshold bench carried the identical defect and it was not hypothetical
  // there: its own positive control — sixty failed logins from one address — went
  // silent the release `Brute Force` moved onto `event.outcome`, and the two
  // genuine false positives it had been hiding surfaced the hour it was repaired.
  // This bench has no positive control to notice with, which is why the blindness
  // survived here longer.
  const { normalizeParsedLine } = await import("../server/logNormalizer");
  const normOf = (p: any, raw: string): Record<string, unknown> | undefined => {
    try {
      const np = normalizeParsedLine(p as any, undefined, raw) as any;
      return np && typeof np === "object" ? np : undefined;
    } catch { return undefined; }
  };
  const { BENIGN_TEMPLATES } = await import("../tests/fixtures/benign-corpus");

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  ExSIEM false-positive benchmark — alerts on traffic with NO attack");
  console.log("═══════════════════════════════════════════════════════════════");

  // Bring the DB up to the SOURCE tree before measuring. The benchmark reads
  // compiled rules out of the database, and the seeders are INSERT-plus-refresh
  // that normally only run at server startup — so against a database seeded by an
  // older checkout this measured rules that no longer exist in source and reported
  // a rate with no relation to the tree under test. Observed: a stale DB scored
  // 14.67% and named ten "noisy rules" that had already been repaired in source;
  // after reseeding the same tree scored 0.00%. Both the false alarm and the
  // false all-clear are worse than a slow benchmark, so reseed unconditionally.
  // BENCH_NO_RESEED=1 measures the database exactly as it stands.
  if (!/^(1|true|yes)$/i.test(process.env.BENCH_NO_RESEED ?? "")) {
    const t0 = Date.now();
    const { seedOutOfBoxRules } = await import("../server/outOfBoxRules");
    const { seedCloudDetectionRules } = await import("../server/cloudDetectionRules");
    await seedOutOfBoxRules();
    await seedCloudDetectionRules(process.env.BENCH_TENANT ?? "default");
    console.log(`  reseeded built-in + cloud rules from source (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
  } else {
    console.log("  ⚠️  BENCH_NO_RESEED=1 — measuring the DB as-is; rules may lag the source tree.");
  }

  if (!(await rp.ensureRulesLoaded(60_000))) {
    console.log("  ❌ rules did not load — is the DB seeded?"); process.exit(1);
  }

  // Rule metadata: name + threshold, so a threshold-rule match is never miscounted
  // as a fired alert (see the header).
  //
  // SCOPED TO ONE TENANT. _fullScanMatchIds evaluates EVERY compiled rule
  // regardless of tenant (it is a raw diagnostic hook), so on a multi-tenant
  // database the same shipped rule exists once per tenant and every match would be
  // counted N times — a 100-event template reporting 200 hits. The per-event FP
  // rate is unaffected (it counts events, not matches), but the noisiest-rules
  // table would be inflated by the tenant count, so restrict to the tenant whose
  // events we are actually synthesising.
  const TENANT = process.env.BENCH_TENANT ?? "default";
  const meta = new Map<string, { name: string; threshold: number; severity: string }>();
  let skippedOtherTenant = 0;
  for (const r of rp._compiledRulesSnapshot()) {
    if ((r.tenantId || "") !== TENANT) { skippedOtherTenant++; continue; }
    meta.set(r.id, { name: r.name, threshold: r.threshold ?? 1, severity: r.severity ?? "?" });
  }
  console.log(`  rules loaded : ${meta.size} for tenant "${TENANT}"` +
    (skippedOtherTenant ? `  (${skippedOtherTenant} other-tenant copies excluded)` : ""));
  console.log(`  templates    : ${BENIGN_TEMPLATES.length}  ×  ${PER_TEMPLATE} events each`);

  interface Tally { clean: number; fp: number; cand: number }
  const perTemplate = new Map<string, Tally>();
  const ruleHits = new Map<string, { count: number; templates: Set<string>; threshold: number; severity: string }>();
  const policyHits = new Map<string, { count: number; templates: Set<string>; severity: string }>();

  let cleanEvents = 0, cleanFpEvents = 0, cleanCandidateEvents = 0;
  let policyEvents = 0, policyAlertEvents = 0;

  for (const tpl of BENIGN_TEMPLATES) {
    const t: Tally = { clean: 0, fp: 0, cand: 0 };
    perTemplate.set(tpl.id, t);

    for (let i = 0; i < PER_TEMPLATE; i++) {
      const raw = expand(tpl.line, i);
      const p: any = parseLogLine(raw);
      const ev: any = {
        tenantId: "default",
        source: p?.source ?? "unknown",
        level: p?.level ?? "info",
        category: p?.category ?? "general",
        message: p?.message ?? "",
        sourceIp: p?.sourceIp, destinationIp: p?.destinationIp,
        user: p?.user, action: p?.action, protocol: p?.protocol,
        application: p?.application, hostname: p?.hostname, port: p?.port,
        rawPayload: { raw }, timestamp: new Date(),
        // See normOf above: this is the field ingest fills and four tiers of
        // resolveEntryField read.
        normalizedPayload: normOf(p, raw),
      };

      const matched = rp._fullScanMatchIds(ev);
      let firedHere = false, candidateHere = false;

      for (const id of matched) {
        const m = meta.get(id);
        if (!m) continue;
        const isAlert = m.threshold <= 1;   // single-event rule → this IS an alert
        if (tpl.bucket === "policy") {
          if (isAlert) {
            const e = policyHits.get(m.name) ?? { count: 0, templates: new Set<string>(), severity: m.severity };
            e.count++; e.templates.add(tpl.id); policyHits.set(m.name, e);
          }
          continue;
        }
        if (isAlert) {
          firedHere = true;
          const e = ruleHits.get(m.name) ?? { count: 0, templates: new Set<string>(), threshold: m.threshold, severity: m.severity };
          e.count++; e.templates.add(tpl.id); ruleHits.set(m.name, e);
        } else {
          candidateHere = true;
        }
      }

      if (tpl.bucket === "policy") {
        policyEvents++;
        // `meta.has` first: an id from another tenant must not be read as a
        // threshold-1 alert via a defaulted lookup.
        if ([...matched].some((id) => meta.has(id) && meta.get(id)!.threshold <= 1)) policyAlertEvents++;
      } else {
        cleanEvents++; t.clean++;
        if (firedHere) { cleanFpEvents++; t.fp++; }
        if (candidateHere) { cleanCandidateEvents++; t.cand++; }
      }
    }
  }

  const fpRate = cleanEvents ? (cleanFpEvents / cleanEvents) * 100 : 0;

  console.log("───────────────────────────────────────────────────────────────");
  console.log("  CLEAN traffic (must never alert)");
  console.log(`    events                 : ${cleanEvents.toLocaleString()}`);
  console.log(`    events that ALERTED    : ${cleanFpEvents.toLocaleString()}   ← false positives`);
  console.log(`    FALSE-POSITIVE RATE    : ${fpRate.toFixed(2)}%`);
  console.log(`    threshold-rule candidates: ${cleanCandidateEvents.toLocaleString()}  (NOT alerts — need N in window)`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  POLICY traffic (alerting here is a tuning choice, not a defect)");
  console.log(`    events                 : ${policyEvents.toLocaleString()}`);
  console.log(`    events that ALERTED    : ${policyAlertEvents.toLocaleString()}` +
    (policyEvents ? `   (${((policyAlertEvents / policyEvents) * 100).toFixed(1)}%)` : ""));

  // SEVERITY CALIBRATION. Whether routine admin activity alerts at all is a
  // tuning choice; the SEVERITY it alerts at is not. "critical" means drop
  // everything and respond now. A planned service restart, an HR-provisioned
  // account, or one mistyped password is never that, whatever an org's appetite
  // for reviewing it — so a critical rule firing here is a miscalibration by the
  // rule's own reckoning, not a difference of opinion about the corpus.
  if (policyHits.size > 0) {
    const rank = (x: string) => (x === "critical" ? 0 : x === "high" ? 1 : x === "medium" ? 2 : 3);
    const rows = [...policyHits.entries()].sort(
      (a, b) => rank(a[1].severity) - rank(b[1].severity) || b[1].count - a[1].count);
    const crit = rows.filter(([, e]) => e.severity === "critical");
    console.log(`    rules alerting here    : ${rows.length}` +
      (crit.length ? `   (${crit.length} at CRITICAL — see below)` : "   (none at critical)"));
    console.log("  RULES FIRING ON ROUTINE ADMIN ACTIVITY  (severity is the tuning task)");
    for (const [name, e] of rows.slice(0, 20)) {
      console.log(`    ${String(e.count).padStart(6)}  [${e.severity}] ${name}`);
      console.log(`            fires on: ${[...e.templates].slice(0, 5).join(", ")}`);
    }
    if (rows.length > 20) console.log(`    … and ${rows.length - 20} more rule(s)`);
  }

  if (ruleHits.size > 0) {
    console.log("───────────────────────────────────────────────────────────────");
    console.log("  NOISIEST RULES ON CLEAN TRAFFIC  (each row is a tuning task)");
    const rows = [...ruleHits.entries()].sort((a, b) => b[1].count - a[1].count);
    for (const [name, e] of rows.slice(0, 20)) {
      console.log(`    ${String(e.count).padStart(6)}  [${e.severity}] ${name}`);
      console.log(`            fires on: ${[...e.templates].slice(0, 5).join(", ")}`);
    }
    if (rows.length > 20) console.log(`    … and ${rows.length - 20} more rule(s)`);
  }

  const noisyTemplates = [...perTemplate.entries()].filter(([, t]) => t.fp > 0);
  if (noisyTemplates.length) {
    console.log("───────────────────────────────────────────────────────────────");
    console.log("  CLEAN TEMPLATES THAT ALERTED");
    for (const [id, t] of noisyTemplates.sort((a, b) => b[1].fp - a[1].fp)) {
      const tpl = BENIGN_TEMPLATES.find((x) => x.id === id)!;
      console.log(`    ${id}  ${t.fp}/${t.clean}`);
      console.log(`        why benign: ${tpl.why}`);
    }
  }

  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting:");
  console.log("   · The corpus is CURATED, not captured production traffic. It");
  console.log("     covers the dominant routine sources (web, DNS, firewall, auth,");
  console.log("     endpoint, cloud, mail, DB, monitoring), but a real environment");
  console.log("     has bespoke applications this cannot anticipate. Treat the rate");
  console.log("     as a lower bound on noise, not a guarantee.");
  console.log("   · Threshold/sequence rules are excluded from the rate by design:");
  console.log("     one benign event cannot fire them. That makes this a measure of");
  console.log("     SINGLE-EVENT rule precision specifically.");
  console.log("   · No competitor was measured. This is ExSIEM's own noise floor.");
  console.log("");

  const prev = existsSync(BASELINE_PATH)
    ? JSON.parse(readFileSync(BASELINE_PATH, "utf8"))
    : null;

  if (UPDATE) {
    // A run that saw no clean events reports 0.00% by definition (`fpRate` is
    // guarded against dividing by zero), so without this the tool cheerfully
    // records a perfect score it never measured. See the argument parsing at
    // the top for how that happened.
    if (cleanEvents === 0) {
      console.log("\n  ❌ REFUSING to write a baseline from a run that measured ZERO clean events.");
      console.log("     0.00% here is the empty-corpus answer, not a result: with no events there is");
      console.log("     nothing for a rule to fire on. Check that tests/fixtures/benign-corpus.ts loaded");
      console.log("     and that the events-per-template argument is a positive number.");
      process.exit(1);
    }
    if (prev && typeof prev.falsePositiveRatePct === "number" && fpRate > prev.falsePositiveRatePct + 0.01) {
      console.log(`\n  ⚠ the noise cap LOOSENS: ${prev.falsePositiveRatePct}% → ${fpRate.toFixed(2)}%.`);
      console.log("     --update-baseline is for an alert that is genuinely wanted. Name it in the commit.");
    }
    writeFileSync(BASELINE_PATH, JSON.stringify({
      falsePositiveRatePct: Number(fpRate.toFixed(2)),
      cleanEvents, cleanFpEvents,
      noisyRules: [...ruleHits.keys()].sort(),
    }, null, 2) + "\n");
    console.log(`  baseline updated → FP rate ${fpRate.toFixed(2)}% over ${cleanEvents.toLocaleString()} clean event(s), ${ruleHits.size} noisy rule(s)\n`);
    process.exit(0);
  }

  // Ratchet: noise must never grow. Compared on the RATE (corpus-size independent)
  // with a small tolerance so an added benign template cannot trip it spuriously.
  if (prev && typeof prev.falsePositiveRatePct === "number") {
    // Comparing against a baseline built from nothing proves nothing, and the
    // comparison below would pass forever: 0.00% is under any recorded rate.
    if (!prev.cleanEvents) {
      console.log(`\n  ❌ the committed baseline records cleanEvents: ${prev.cleanEvents ?? "(absent)"} — it measured`);
      console.log("     no traffic, so nothing about the current run can be above or below it.");
      console.log("     Rebuild it against the corpus: npx tsx tools/bench-false-positives.ts --update-baseline");
      process.exit(1);
    }
    console.log(`  baseline FP rate: ${prev.falsePositiveRatePct}% over ${Number(prev.cleanEvents).toLocaleString()} clean event(s)   current: ${fpRate.toFixed(2)}% over ${cleanEvents.toLocaleString()}`);
    if (fpRate > prev.falsePositiveRatePct + 0.01) {
      console.log(`\n  ❌ FALSE POSITIVES INCREASED — a rule change made the library noisier on`);
      console.log("     traffic containing no attack. Tune the rule, or if the new alert is");
      console.log("     genuinely wanted, re-run with --update-baseline to accept it.");
      process.exit(1);
    }
    console.log("  ✅ noise did not increase.\n");
  }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
