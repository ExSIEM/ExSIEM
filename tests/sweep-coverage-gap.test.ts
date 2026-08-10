/**
 * A periodic sweep that caps its work-list and says nothing has silently stopped
 * doing its job for everything past the cap.
 *
 *     const allTenants = await db.select({ id: tenants.id }).from(tenants).limit(5000);
 *     for (const t of allTenants) { ...enforce retention... }
 *
 * Tenant 5001 never has its data purged. The source-health monitor — whose
 * entire purpose is noticing a log source that went dark — itself goes dark on
 * source 5001. Neither raises anything, because the symptom of both is work that
 * does NOT happen, and an absence has no error rate.
 *
 * Two things this file has to prove, because a coverage guard that gets either
 * wrong is worse than no guard:
 *
 *   1. Detection is EXACT. A `rows.length >= cap` heuristic fires a false alarm
 *      on the deployment that has precisely `cap` rows, and a coverage-gap signal
 *      that cries wolf is a coverage-gap signal nobody reads. The measurements
 *      below walk cap-1 / cap / cap+1 against a REAL Postgres table.
 *   2. The cap still caps. A guard that reported the gap but returned all the
 *      rows would have removed the backstop it exists to annotate.
 *
 * The live-DB section is the point of the file: it inserts real tenant rows and
 * runs the real query shape, so it measures Postgres's behaviour rather than my
 * belief about it.
 *
 * Run:  DATABASE_URL=... npx tsx tests/sweep-coverage-gap.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  const sc: any = await import("../server/sweepCoverage.ts");

  // Fall back so the unfixed tree FAILS these assertions rather than throwing on
  // the first missing symbol — a crash proves a name is absent, not that the
  // behaviour is wrong, and it hides every assertion after it.
  const takeCapped = sc.takeCapped ?? ((rows: any[]) => rows);
  const probe = sc.probe ?? ((c: number) => c);
  const gaps = () => (sc.getSweepCoverageGaps?.() ?? []);
  const reset = () => sc._resetSweepCoverage?.();

  console.log("\n=== the probe fetches one more row than the cap ===");
  ok(probe(5000) === 5001,
    "probe(cap) issues LIMIT cap+1 — the extra row is the ONLY thing that distinguishes 'exactly full' from 'there is more', and it costs one row");

  console.log("\n=== detection is exact at the boundary, not a >= heuristic ===");
  reset();
  const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `t${i}` }));

  const under = takeCapped(rows(9), 10, "probe:under", "tenant");
  ok(under.length === 9, "cap 10, 9 rows: all 9 returned");
  ok(gaps().find((g: any) => g.sweep === "probe:under") === undefined,
    "…and NO gap recorded — an under-full sweep covered everything");

  const exact = takeCapped(rows(10), 10, "probe:exact", "tenant");
  ok(exact.length === 10, "cap 10, exactly 10 rows: all 10 returned");
  ok(gaps().find((g: any) => g.sweep === "probe:exact") === undefined,
    "…and STILL no gap. This is the assertion a `length >= cap` check fails: a deployment with exactly 5000 tenants is fully covered, and telling its operator otherwise every 5 minutes is how a real gap gets tuned out");

  const over = takeCapped(rows(11), 10, "probe:over", "tenant");
  ok(over.length === 10,
    "cap 10, 11 rows: only 10 returned — the guard annotates the cap, it does not remove it. Returning all 11 would have deleted the backstop");
  const g = gaps().find((x: any) => x.sweep === "probe:over");
  ok(g !== undefined, "…and a gap IS recorded once the cap is genuinely exceeded");
  ok(g?.cap === 10, "…carrying the cap that was hit, so the operator knows what to raise");
  ok(g?.hits === 1 && g?.lastAt > 0, "…with an occurrence count and a timestamp");

  console.log("\n=== the caller can never act on the probe row ===");
  const marked = takeCapped([...rows(10), { id: "PROBE_ROW" }], 10, "probe:slice", "tenant");
  ok(!marked.some((r: any) => r.id === "PROBE_ROW"),
    "the cap+1 row is sliced off before the caller sees it — otherwise every capped sweep would quietly process one row more than its cap");

  console.log("\n=== a gap that closes stops being reported as open, but stays on the record ===");
  takeCapped(rows(11), 10, "probe:heal", "tenant");
  takeCapped(rows(11), 10, "probe:heal", "tenant");
  let h = gaps().find((x: any) => x.sweep === "probe:heal");
  ok(h?.hits === 2 && h?.lastAt > 0, "two truncated runs: hits=2, and the gap reads as currently open");
  takeCapped(rows(5), 10, "probe:heal", "tenant");
  h = gaps().find((x: any) => x.sweep === "probe:heal");
  ok(h?.lastAt === 0,
    "after a full-coverage run the gap reads as CLOSED — an operator who raised the cap must be able to see that it worked");
  ok(h?.hits === 2,
    "…but the cumulative count survives. Work was skipped while the gap was open; healing it does not un-skip that work, so zeroing the counter would erase the evidence");

  console.log("\n=== it is loud, and rate-limited ===");
  const src = readFileSync(join(here, "..", "server", "sweepCoverage.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/log\.error\(/.test(code),
    "the gap logs at ERROR — 'some of your tenants are not covered by retention enforcement' is not a warning");
  ok(/WARN_INTERVAL_MS/.test(code) && /lastWarnAt/.test(code),
    "…rate-limited per sweep, so a permanently-over-cap deployment does not turn a coverage gap into a log flood");
  ok(!/rows\.length - cap/.test(code),
    "it does NOT report a skipped-row COUNT. The +1 probe knows only 'at least one'; printing `rows.length - cap` would tell a deployment missing forty thousand tenants that it was missing one");

  console.log("\n=== every periodic sweep that caps is actually wired to it ===");
  // A helper nothing calls is not a fix. These are the background jobs whose
  // work-list is a capped, unordered scan of every tenant / every source.
  // Third element is the file's own work-list SCAN, so the "no un-probed scan
  // left behind" check can be anchored to it. Anchoring generically was wrong
  // twice over, and the negative control is what surfaced both:
  //
  //   - `!/\.limit\(\d{3,}\)/` passed vacuously on the four files whose cap is a
  //     named constant rather than a literal.
  //   - broadening it to any `.from(<table>) … .limit(` then crossed statement
  //     boundaries and flagged retentionEngine's unrelated `.limit(1)` policy
  //     lookup, plus assetDiscovery's PER_TENANT_ROW_CAP.
  //
  // assetDiscovery's PER_TENANT_ROW_CAP is deliberately NOT in scope: it is a
  // per-tenant row budget over a ROLLING 5-minute lookback, so an IP missed this
  // cycle is picked up on the next one while it keeps appearing in logs. That is
  // self-healing. A tenant never visited at all is not.
  const WIRED: Array<[string, RegExp, string]> = [
    ["server/retentionEngine.ts", /\.from\(tenants\)\.limit\((\w+)/, "retention — a skipped tenant's data is never purged: unbounded growth, and a retention promise the deployment is not keeping"],
    ["server/sourceHealthMonitor.ts", /\.from\(logIngestionSources\)[^;]*?\.limit\((\w+)/, "source health — a skipped source can go dark forever without an alert, which is the exact failure this monitor exists to catch"],
    ["server/outOfBoxPlaybooks.ts", /\.from\(tenants\)\.limit\((\w+)/, "out-of-box playbooks — a skipped tenant silently gets no SOAR automation"],
    ["server/outOfBoxAgentRules.ts", /\.from\(tenants\)\.limit\((\w+)/, "out-of-box agent rules — a skipped tenant silently gets no endpoint detections"],
    ["server/defaultGateRules.ts", /\.from\(tenants\)\.limit\((\w+)/, "default gate rules — a skipped tenant silently ingests the full unfiltered firehose"],
    ["server/zeroTrustEngine.ts", /\.from\(tenants\)\.limit\((\w+)/, "zero-trust scoring — a skipped tenant is silently never scored"],
    ["server/detectionValidation.ts", /\.from\(tenants\)\.limit\((\w+)/, "detection validation — a skipped tenant's coverage claims are never checked"],
    ["server/assetDiscovery.ts", /selectDistinct\(\{ tenantId[^;]*?\.limit\((\w+)/, "asset discovery — a skipped tenant's new assets are never inventoried"],
  ];
  for (const [file, scan, why] of WIRED) {
    const s = readFileSync(join(here, "..", file), "utf8");
    const c = s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    ok(/takeCapped\(/.test(c) && /limit\(probe\(/.test(c), `${file}: ${why}`);

    // The work-list scan must itself be probed. A takeCapped call elsewhere in
    // the file while the scan still ends in a bare `.limit(...)` is a sweep
    // still truncating in silence.
    const m = c.match(scan);
    ok(m !== null, `${file}: the work-list scan is still recognisable — if this fails the check below proves nothing`);
    // The capture group is the identifier immediately after `.limit(`. Matching
    // on `m[0]` instead was wrong: the pattern ends AT `.limit(`, so the matched
    // text never contained the argument and the check could only ever fail.
    ok(m?.[1] === "probe",
      `${file}: that scan's OWN limit goes through probe() (got \`${m?.[1] ?? "no match"}\`), so the guard sees the same bound the query used`);
  }

  console.log("\n=== the gap reaches Prometheus ===");
  const msrc = readFileSync(join(here, "..", "server", "routes", "metrics.ts"), "utf8");
  const mcode = msrc.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/getSweepCoverageGaps/.test(mcode) && /exsiem_sweep_coverage_gap_total/.test(mcode),
    "the cumulative count is exported");
  ok(/exsiem_sweep_coverage_gap_open/.test(mcode),
    "…and a separate 'is it happening right now' gauge, so an alert can fire on the live condition rather than on a counter that never decreases");
  ok(/import \{ getSweepCoverageGaps \} from/.test(mcode) && !/require\(\s*["']\.\.\/sweepCoverage/.test(msrc),
    "…via a static import. `require()` inside a try in an ESM module swallows its own ReferenceError and emits nothing while looking healthy — the same shape as the defect this guard exists to catch");
  ok(/sweep="/.test(mcode) && /cap="/.test(mcode),
    "…labelled by sweep and cap, so 'retention is missing tenants' and 'asset discovery is missing tenants' are distinguishable — they have different remedies");

  // ── The oracle: real rows, real query, real boundary ─────────────────────
  const LIVE = process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost:5432/t");
  if (!LIVE) {
    console.log("\n=== live-DB boundary check: SKIPPED (no real DATABASE_URL) ===");
  } else {
    console.log("\n=== live DB: the boundary measured against real rows ===");
    const { db } = await import("../server/db.ts");
    const { sql } = await import("drizzle-orm");
    const PREFIX = "sweep-cov-probe-";
    try {
      await db.execute(sql`DELETE FROM tenants WHERE id LIKE ${PREFIX + "%"}`);
      const N = 12;
      for (let i = 0; i < N; i++) {
        await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${PREFIX + i}, ${"Probe " + i}, 'p@local')`);
      }

      // The real query shape the sweeps use, against the real table.
      const fetchAt = async (cap: number) => {
        const r: any = await db.execute(
          sql`SELECT id FROM tenants WHERE id LIKE ${PREFIX + "%"} LIMIT ${cap + 1}`);
        return (r.rows ?? r) as Array<{ id: string }>;
      };

      reset();
      const at13 = takeCapped(await fetchAt(13), 13, "live:under", "tenant");
      ok(at13.length === N, `cap 13 over ${N} real rows: all ${N} returned`);
      ok(gaps().find((x: any) => x.sweep === "live:under") === undefined,
        "…no gap — Postgres returned fewer than the probe limit, which is what full coverage looks like");

      const at12 = takeCapped(await fetchAt(12), 12, "live:exact", "tenant");
      ok(at12.length === N, `cap ${N} over exactly ${N} real rows: all ${N} returned`);
      ok(gaps().find((x: any) => x.sweep === "live:exact") === undefined,
        `…and NO false alarm at the exact boundary. Postgres was asked for ${N + 1} and could only give ${N}; that IS the exactness the probe buys`);

      const at11 = takeCapped(await fetchAt(11), 11, "live:over", "tenant");
      ok(at11.length === 11, `cap 11 over ${N} real rows: 11 returned, the 12th withheld`);
      ok(gaps().find((x: any) => x.sweep === "live:over")?.hits === 1,
        "…and the gap is recorded. One row past the cap is enough to know work was skipped — which is the whole point, since one unenforced tenant is a compliance failure the same as a thousand");
    } finally {
      await db.execute(sql`DELETE FROM tenants WHERE id LIKE ${PREFIX + "%"}`).catch(() => {});
    }
  }

  console.log(`\nsweep-coverage-gap: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("A sweep that skips work now says so.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
