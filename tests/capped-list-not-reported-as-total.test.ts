import { readRouteSource } from "./_route-source";
/**
 * A headline total must be COUNTED, never folded over a capped list.
 *
 * The Attack Path Analysis page showed four cards — Attack Paths, High Severity,
 * Affected Nodes, Active Threats — computed in the browser as `.length`,
 * `.filter(...).length` and `.reduce(...)` over the response of
 * `GET /api/attack-paths`. That endpoint's storage call ends in `.limit(500)`.
 *
 * So the cards did not describe the estate; they described the page. A tenant
 * with 1,240 attack paths saw "500". "High Severity" read 499 — not a property
 * of the estate but of the most recent 500 rows. And "Affected Nodes" was a SUM
 * over an arbitrary `created_at DESC` slice, a number with no meaning at all.
 * The screenshot that started this read 500 / 499 / 17890 / 500: three of the
 * four are the cap or one off it.
 *
 * This is a CLASS, not a one-off. `/api/ueba/stats` carries a comment recording
 * the identical defect and the identical 500 cap, found and fixed earlier for a
 * different page. A number whose label says "total" and whose value is a page
 * size is indistinguishable, to the operator, from a quiet outage.
 *
 * The gate seeds PAST the cap and proves three things:
 *   1. the cap is real — the list endpoint truncates, so the risk exists;
 *   2. the stats endpoint reports the true totals anyway;
 *   3. folding the capped list — exactly what the page used to do — produces a
 *      DIFFERENT and wrong answer on this data. Without (3) the gate would pass
 *      just as happily against the defect whenever the table is small.
 *
 * Requires DATABASE_URL. Creates and removes its own tenant + rows.
 *
 * Run: npx tsx tests/capped-list-not-reported-as-total.test.ts
 */
process.env.NODE_ENV ||= "test";
process.env.SESSION_SECRET ||= "capped-list-total-gate-secret-at-least-32-chars";
process.env.EXSIEM_OFFLINE ||= "true";
const HAS_DB = !!process.env.DATABASE_URL;
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0, skipped = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const TENANT = "capped-total-gate-tenant";
const OFFENSE_TAGGED = "capped-total-gate-offense";

// Seeded well past the 500 cap so a capped fold and a real count cannot agree.
const N = 640;
const HIGH_EVERY = 2;   // severity critical/high on every 2nd row  -> 320
const ACTIVE_EVERY = 4; // is_active true on every 4th row          -> 160
const NODES_PER_ROW = 3;

async function main() {
  if (!HAS_DB) {
    console.log("  ⊘ SKIPPED — no DATABASE_URL; this gate needs a real table to seed past the cap");
    skipped++;
    console.log(`\ncapped-list-not-reported-as-total: ${passed} passed, ${failed} failed, ${skipped} skipped`);
    process.exit(0);
  }

  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { storage, ATTACK_PATH_LIST_LIMIT, ATTACK_PATH_LIST_LIMIT_BY_OFFENSE } = await import("../server/storage");

  const cleanup = async () => {
    // Order matters: attack_paths references both offenses and tenants.
    await db.execute(sql`DELETE FROM attack_paths WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM offenses WHERE id = ${OFFENSE_TAGGED}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
  };

  try {
    await cleanup();
    await db.execute(sql`
      INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'capped total gate', 'gate@example.test')
      ON CONFLICT (id) DO NOTHING`);

    // attack_paths.offense_id carries a FOREIGN KEY to offenses.id on a freshly
    // pushed schema, so section 4 needs a REAL offense to point at, not a bare
    // string. This gate first shipped without one: it passed locally — against a
    // long-lived sandbox database that had drifted and carried only the tenant FK
    // — and failed in CI, where the schema is pushed fresh from the model and has
    // both. The same fresh-versus-existing divergence this repo keeps rediscovering,
    // this time inside a gate written about a different instance of it.
    await db.execute(sql`
      INSERT INTO offenses (id, title, description, severity, category, source, tenant_id)
      VALUES (${OFFENSE_TAGGED}, 'capped total gate offense', 'fixture for the offense-scoped count',
              'high', 'gate', 'gate', ${TENANT})
      ON CONFLICT (id) DO NOTHING`);

    // generate_series keeps the seed to one statement. Row i gets a deterministic
    // severity / is_active / total_nodes so the expected totals are arithmetic,
    // not a second query that could share a bug with the one under test.
    await db.execute(sql`
      INSERT INTO attack_paths (name, severity, is_active, total_nodes, tenant_id, offense_id, created_at)
      SELECT
        'gate path ' || i,
        CASE WHEN i % ${HIGH_EVERY} = 0 THEN 'high' ELSE 'medium' END,
        (i % ${ACTIVE_EVERY} = 0),
        ${NODES_PER_ROW},
        ${TENANT},
        CASE WHEN i % ${HIGH_EVERY} = 0 THEN ${OFFENSE_TAGGED} ELSE NULL END,
        NOW() - (i || ' seconds')::interval
      FROM generate_series(1, ${N}) AS i`);

    const expected = {
      total: N,
      highSeverity: Math.floor(N / HIGH_EVERY),
      activeThreats: Math.floor(N / ACTIVE_EVERY),
      affectedNodes: N * NODES_PER_ROW,
    };

    // ── 1. The cap is real ───────────────────────────────────────────────────
    // If the list stopped truncating this gate would still pass on totals while
    // proving nothing, so establish the precondition explicitly.
    console.log("\n── 1. The list endpoint really does truncate ──");
    const list = await storage.getAttackPaths(undefined, TENANT);
    ok(list.length === ATTACK_PATH_LIST_LIMIT,
      `the list returns exactly the cap (${list.length} of ${N} seeded, cap ${ATTACK_PATH_LIST_LIMIT})`);
    ok(list.length < N, `…which is fewer than exist (${list.length} < ${N})`);

    // ── 2. The stats endpoint counts the whole table ─────────────────────────
    console.log("\n── 2. Stats report the estate, not the page ──");
    const s = await storage.getAttackPathStats(undefined, TENANT);
    ok(s.total === expected.total, `total        = ${s.total} (expected ${expected.total})`);
    ok(s.highSeverity === expected.highSeverity, `highSeverity = ${s.highSeverity} (expected ${expected.highSeverity})`);
    ok(s.activeThreats === expected.activeThreats, `activeThreats= ${s.activeThreats} (expected ${expected.activeThreats})`);
    ok(s.affectedNodes === expected.affectedNodes, `affectedNodes= ${s.affectedNodes} (expected ${expected.affectedNodes})`);
    ok(s.returnedByList === ATTACK_PATH_LIST_LIMIT,
      `returnedByList = ${s.returnedByList}, so the UI can say "showing N of ${s.total}"`);

    // ── 3. The OLD computation gives a different, wrong answer ───────────────
    // This is the section that makes the gate mean something. Reproduce the page's
    // former arithmetic verbatim over the capped list and require it to DISAGREE.
    // A gate that only checked section 2 would pass against the defect on any
    // table smaller than the cap.
    console.log("\n── 3. Folding the capped list — the old page code — is measurably wrong ──");
    const foldedTotal = list.length;
    const foldedHigh = list.filter((p: any) => p.severity === "critical" || p.severity === "high").length;
    const foldedActive = list.filter((p: any) => p.isActive).length;
    const foldedNodes = list.reduce((sum: number, p: any) => sum + (p.totalNodes || 0), 0);

    ok(foldedTotal !== s.total,
      `client-side .length would say ${foldedTotal}, truth is ${s.total} — understated by ${s.total - foldedTotal}`);
    ok(foldedHigh !== s.highSeverity,
      `client-side high-severity filter would say ${foldedHigh}, truth is ${s.highSeverity}`);
    ok(foldedActive !== s.activeThreats,
      `client-side active filter would say ${foldedActive}, truth is ${s.activeThreats}`);
    ok(foldedNodes !== s.affectedNodes,
      `client-side node sum would say ${foldedNodes}, truth is ${s.affectedNodes}`);

    // ── 4. Filtering by offense scopes the count, and caps lower ─────────────
    console.log("\n── 4. The offense filter scopes the totals too ──");
    const byOffense = await storage.getAttackPathStats(OFFENSE_TAGGED, TENANT);
    ok(byOffense.total === expected.highSeverity,
      `an offense-scoped total counts only that offense's paths (${byOffense.total})`);
    ok(byOffense.total < s.total, `…and is smaller than the estate-wide total (${byOffense.total} < ${s.total})`);
    ok(byOffense.returnedByList === ATTACK_PATH_LIST_LIMIT_BY_OFFENSE,
      `…while the offense-filtered list caps at ${ATTACK_PATH_LIST_LIMIT_BY_OFFENSE}, which the disclosure reflects`);

    // ── 5. Counting does not leak across tenants ────────────────────────────
    // An aggregate is the easiest place to lose a tenant predicate, because the
    // result is one number and nothing about it looks foreign.
    console.log("\n── 5. A count is still tenant-scoped ──");
    const other = await storage.getAttackPathStats(undefined, "default");
    ok(other.total !== s.total || other.total === 0,
      `another tenant's count (${other.total}) is not this tenant's (${s.total})`);
    const rows: any = await db.execute(sql`
      SELECT COUNT(*)::int AS n FROM attack_paths WHERE tenant_id = 'default'`);
    const trueOther = Number(((rows as any).rows ?? rows)[0]?.n) || 0;
    ok(other.total === trueOther, `…and matches that tenant's real row count (${other.total} = ${trueOther})`);

    // ── 6. Empty is zero, not a crash ───────────────────────────────────────
    console.log("\n── 6. A tenant with nothing reads zero ──");
    const empty = await storage.getAttackPathStats(undefined, "capped-total-gate-nonexistent");
    ok(empty.total === 0 && empty.affectedNodes === 0 && empty.highSeverity === 0 && empty.activeThreats === 0,
      "a tenant with no attack paths reports zeros rather than throwing");
    ok(empty.returnedByList === 0, "…and claims no rows are listed");
    // ── 7. The whole class, page by page ────────────────────────────────────
    // The sweep that started with attack-path found the same defect on fifteen
    // more dashboards. A behavioural gate for each would need sixteen seeded
    // fixtures; what is cheap and still red-provable is to pin, per page, that
    // the capped fold is GONE and that the page reads a counting endpoint which
    // the server actually registers. Both halves matter: asserting only the
    // absence would pass if the card were deleted, and asserting only the
    // endpoint would pass if the page fetched it and ignored it.
    console.log("\n── 7. Every page in the sweep reads a counted total, not a capped fold ──");
    const { readFileSync, existsSync } = await import("fs");
    const { join, dirname } = await import("path");
    const { fileURLToPath } = await import("url");
    const root = join(dirname(fileURLToPath(import.meta.url)), "..");
    const read = (rel: string) => existsSync(join(root, rel)) ? readFileSync(join(root, rel), "utf8") : "";

    /** page → [the fold that must be gone, the counting endpoint it must read] */
    const SWEEP: Array<[string, RegExp, string]> = [
      // Anchored to the CARD markup, not the identifier: `attackPaths.length` is
      // still used, correctly, in the "Showing N most recent of M" disclosure.
      ["client/src/pages/attack-path.tsx",          /text-2xl font-bold">\{attackPaths\.length\}/,   "/api/attack-paths/stats"],
      ["client/src/pages/ueba.tsx",                 /\{userProfiles\.length\}/,                      "/api/ueba/stats"],
      ["client/src/pages/tenants.tsx",              /\{tenantHealth\.length\}/,                      "/api/tenants/health/summary"],
      ["client/src/pages/attack-chains.tsx",        /\{activeChains\.length\}/,                      "/api/attack-chains"],
      ["client/src/pages/deception.tsx",            /\{safeIntel\.length\}/,                         "/api/deception/attacker-intel/summary"],
      ["client/src/pages/soar-playbooks.tsx",       /value:\s*playbooks\.length/,                    "/api/soar/playbooks/stats"],
      ["client/src/pages/network-hierarchy.tsx",    /\{segments\.length\}/,                          "/api/network-hierarchy/summary"],
      // Likewise: the tab label "Log Sources (N)" legitimately counts loaded rows.
      ["client/src/pages/log-sources.tsx",          /text-3xl font-bold text-blue-600">\{sources\.length\}/, "/api/siem/log-sources/stats"],
      ["client/src/pages/dark-web-monitoring.tsx",  /breaches\.filter\(b => b\.status === "new"\)/,  "/api/dark-web/summary"],
      ["client/src/pages/threat-hunting.tsx",       /const totalHunts = hunts\.length/,               "/api/threat-hunts/stats"],
      ["client/src/pages/billing-dashboard.tsx",    /\{tenantUsage\.length\}/,                       "/api/billing/tenant-count"],
      ["client/src/pages/network-baseline.tsx",     /const totalIps = ips\.length/,                   "/api/network/ip-activity-summary"],
      ["client/src/pages/threat-intel.tsx",         /feeds\.reduce\(\(s, f\) => s \+ f\.iocCount/,     "/api/threat-intel/feeds/stats"],
      ["client/src/pages/users.tsx",                /\{users\.length\}/,                             "/api/users/stats"],
      ["client/src/pages/integrations.tsx",         /\{integrations\.length\}/,                      "/api/siem/integrations/stats"],
      ["client/src/pages/data-fields.tsx",          /\{fields\.length\}/,                            "/api/siem/data-fields/stats"],
      ["client/src/pages/roles.tsx",                /\{\(activeSessions as any\[\]\)\.length\}/,      "/api/security/sessions/tenant/count"],
    ];

    // Every server file that can register a route, concatenated once.
    // The whole route corpus (routes.ts + every server/routes/*.ts — handlers
    // move between them as the split proceeds) plus the route files outside it.
    const serverSrc = [
      readRouteSource(),
      ...["server/securityRoutes.ts", "server/deceptionRoutes.ts", "server/threatHuntingRoutes.ts",
          "server/attackChainRoutes.ts"].map(read),
    ].join("\n");

    for (const [page, fold, endpoint] of SWEEP) {
      const src = read(page);
      const label = page.replace("client/src/pages/", "");
      if (!src) { ok(false, `${label}: file not found — the sweep entry is stale`); continue; }
      ok(!fold.test(src), `${label.padEnd(28)} no longer renders a capped fold as a headline`);
      ok(src.includes(endpoint), `${label.padEnd(28)} reads ${endpoint}`);
    }

    // …and the endpoints those pages call actually exist server-side. A page
    // fetching a 404 would satisfy the check above and render a dash forever.
    console.log("\n── 8. Every counting endpoint the pages call is registered ──");
    const ENDPOINT_PATHS: Array<[string, string]> = [
      ["/api/attack-paths/stats",              '"/api/attack-paths/stats"'],
      ["/api/ueba/stats",                      '"/api/ueba/stats"'],
      ["/api/tenants/health/summary",          '"/api/tenants/health/summary"'],
      ["/api/deception/attacker-intel/summary",'"/api/deception/attacker-intel/summary"'],
      ["/api/soar/playbooks/stats",            '"/api/soar/playbooks/stats"'],
      ["/api/network-hierarchy/summary",       '"/api/network-hierarchy/summary"'],
      ["/api/siem/log-sources/stats",          '"/log-sources/stats"'],
      ["/api/dark-web/summary",                '"/api/dark-web/summary"'],
      ["/api/threat-hunts/stats",              '"/api/threat-hunts/stats"'],
      ["/api/billing/tenant-count",            '"/billing/tenant-count"'],
      ["/api/network/ip-activity-summary",     '"/api/network/ip-activity-summary"'],
      ["/api/threat-intel/feeds/stats",        '"/api/threat-intel/feeds/stats"'],
      ["/api/users/stats",                     '"/api/users/stats"'],
      ["/api/siem/integrations/stats",         '"/integrations/stats"'],
      ["/api/siem/data-fields/stats",          '"/data-fields/stats"'],
      ["/api/security/sessions/tenant/count",  "'/sessions/tenant/count'"],
    ];
    for (const [name, needle] of ENDPOINT_PATHS) {
      ok(serverSrc.includes(needle), `${name.padEnd(40)} is registered`);
    }

    // A ":id" sibling declared FIRST would swallow these as ids and 404 them.
    // Express matches in declaration order, so order is behaviour here.
    console.log("\n── 9. No /:id route shadows a /stats sibling ──");
    const routesSrc = readRouteSource();
    const orderPairs: Array<[string, string, string]> = [
      ["attack-paths", '"/api/attack-paths/stats"', '"/api/attack-paths/:id"'],
      ["soar/playbooks", '"/api/soar/playbooks/stats"', '"/api/soar/playbooks/:id"'],
      ["users", '"/api/users/stats"', '"/api/users/:id"'],
    ];
    for (const [name, statsLit, idLit] of orderPairs) {
      const si = routesSrc.indexOf(statsLit), ii = routesSrc.indexOf(idLit);
      if (si < 0 || ii < 0) { ok(si >= 0, `${name}: /stats route present`); continue; }
      ok(si < ii, `${name.padEnd(16)} /stats is declared before /:id (${si} < ${ii})`);
    }
    const pdSrc = read("server/routes/productionSiem.ts");
    const dsi = pdSrc.indexOf('"/data-fields/stats"'), dii = pdSrc.indexOf('"/data-fields/:id"');
    ok(dsi >= 0 && dii >= 0 && dsi < dii, "data-fields      /stats is declared before /:id");

  } finally {
    await cleanup();
  }

  console.log(`\ncapped-list-not-reported-as-total: ${passed} passed, ${failed} failed, ${skipped} skipped`);
  if (failed > 0) {
    console.log("\nFailures:");
    for (const f of fails) console.log("  - " + f);
    process.exit(1);
  }
  console.log("Headline totals are counted, not folded over a capped page.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
