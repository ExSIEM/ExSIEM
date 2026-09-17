/**
 * Artifacts list must not hard-stop at 2000 rows (Artifact Management page).
 *
 * What shipped: storage.getAllArtifacts() ended in an unconditional .limit(2000)
 * with no offset, GET /api/offense-artifacts returned that single window as a
 * bare array, and the Artifacts page fetched it once — so a tenant with more
 * than 2000 artifacts could never see, count, or manage anything past the
 * newest 2000. The page's "Total Artifacts" card silently pegged at 2000.
 *
 * The fix: getAllArtifacts takes { limit, offset } (2000 stays as the per-call
 * page bound and the legacy no-opts default), the route grows a paged mode
 * (?limit=/?offset= → { artifacts, total, limit, offset, stats } envelope with
 * tenant-wide aggregate stats), and the page walks pages via useInfiniteQuery
 * with a Load-more control and server-side totals.
 *
 * This test extracts the REAL clamp expressions from source and evaluates them
 * against hostile inputs, and pins the structural pieces each layer needs, so
 * reverting any one layer to the hard-stop behaviour goes red.
 *
 * Pure — no DB, no server import. Run: npx tsx tests/artifact-pagination.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

function extractFn(src: string, name: string): string {
  const start = src.indexOf(`async ${name}(`);
  if (start === -1) return "";
  // Slice to the next method at the same two-space indent.
  const rest = src.slice(start);
  const end = rest.search(/\n  async /);
  return end === -1 ? rest : rest.slice(0, end);
}

function main() {
  const storageSrc = readFileSync(join(process.cwd(), "server/storage.ts"), "utf8");
  const routesSrc = readRouteSource();
  const pageSrc = readFileSync(join(process.cwd(), "client/src/pages/artifacts.tsx"), "utf8");

  // ── storage.getAllArtifacts: pageable, not a fixed 2000-row window ──────────
  const fnSrc = extractFn(storageSrc, "getAllArtifacts");
  ok(fnSrc.length > 0, "found DatabaseStorage.getAllArtifacts");
  ok(/opts\?\s*:\s*\{\s*limit\?\s*:\s*number;\s*offset\?\s*:\s*number\s*\}/.test(fnSrc),
    "getAllArtifacts accepts { limit?, offset? } opts");
  ok((fnSrc.match(/\.offset\(offset\)/g) || []).length >= 2,
    "both branches (tenant / no-tenant) apply .offset(offset)");
  ok(!/\.limit\(2000\)/.test(fnSrc),
    "no unconditional .limit(2000) literal left in getAllArtifacts");

  // Evaluate the real clamp lines against hostile inputs. NaN must never reach
  // SQL LIMIT/OFFSET, and 2000 must remain the per-call ceiling.
  const limitM = fnSrc.match(/const\s+limit\s*=\s*(Math\.min[^\n;]*);/);
  const offsetM = fnSrc.match(/const\s+offset\s*=\s*(Math\.max[^\n;]*);/);
  ok(!!limitM && !!offsetM, "extracted limit/offset clamp expressions from getAllArtifacts");
  if (limitM && offsetM) {
    const evalClamp = (expr: string, opts: any) =>
      new Function("opts", "return (" + expr.replace(/opts\?\./g, "opts.") + ");")(opts ?? {});
    ok(evalClamp(limitM[1], {}) === 2000, "no opts -> limit defaults to 2000 (legacy callers unchanged)");
    ok(evalClamp(offsetM[1], {}) === 0, "no opts -> offset defaults to 0");
    ok(evalClamp(limitM[1], { limit: 500 }) === 500, "limit: 500 honoured");
    ok(evalClamp(offsetM[1], { offset: 4000 }) === 4000, "offset: 4000 honoured (pages past 2000)");
    ok(evalClamp(limitM[1], { limit: 999999 }) === 2000, "limit clamped to 2000 ceiling");
    for (const poison of [NaN, -5, 0, "abc" as any]) {
      const l = evalClamp(limitM[1], { limit: poison });
      const o = evalClamp(offsetM[1], { offset: poison });
      ok(Number.isFinite(l) && l >= 1 && l <= 2000, `hostile limit ${JSON.stringify(poison)} -> finite in [1,2000] (${l})`);
      ok(Number.isFinite(o) && o >= 0, `hostile offset ${JSON.stringify(poison)} -> finite >= 0 (${o})`);
    }
  }

  // ── storage.getArtifactStats: tenant-wide aggregates in one pass ────────────
  const statsSrc = extractFn(storageSrc, "getArtifactStats");
  ok(statsSrc.length > 0, "found DatabaseStorage.getArtifactStats");
  ok(/COUNT\(\*\)/i.test(statsSrc) && /FILTER\s*\(WHERE\s+is_malicious\)/i.test(statsSrc),
    "getArtifactStats aggregates total + malicious via COUNT FILTER");
  ok(/getArtifactStats\(tenantId\?: string\)/.test(storageSrc),
    "IStorage interface declares getArtifactStats");

  // ── route: paged envelope alongside the legacy bare array ───────────────────
  const handlerStart = routesSrc.indexOf('app.get("/api/offense-artifacts"');
  ok(handlerStart > 0, "found GET /api/offense-artifacts handler");
  const handler = routesSrc.slice(handlerStart, handlerStart + 4000);
  ok(/req\.query\.limit !== undefined \|\| req\.query\.offset !== undefined/.test(handler),
    "route detects paged mode from ?limit= / ?offset=");
  ok(/storage\.getAllArtifacts\(tenantId\)\s*;?\s*\n?\s*return res\.json\(artifacts\)|const artifacts = await storage\.getAllArtifacts\(tenantId\);/.test(handler),
    "legacy no-param call still returns the bare array (back-compat)");
  ok(/storage\.getAllArtifacts\(tenantId,\s*\{\s*limit,\s*offset\s*\}\)/.test(handler),
    "paged mode passes { limit, offset } through to storage");
  ok(/storage\.getArtifactStats\(tenantId\)/.test(handler),
    "paged mode fetches tenant-wide stats");
  ok(/res\.json\(\{\s*artifacts,\s*total:\s*stats\.total,\s*limit,\s*offset,\s*stats\s*\}\)/.test(handler),
    "paged mode responds with the { artifacts, total, limit, offset, stats } envelope");

  // NaN guard on the route's clamp lines (mirrors the ueba-profiles gate: the
  // `|| 500` fallback must sit AFTER parseInt, or ?limit=abc binds NaN).
  const rLimit = handler.match(/const\s+limit\s*=\s*(Math\.min[^\n;]*);/);
  const rOffset = handler.match(/const\s+offset\s*=\s*(Math\.max[^\n;]*);/);
  ok(!!rLimit && !!rOffset, "extracted route limit/offset clamp expressions");
  if (rLimit && rOffset) {
    const evalQ = (expr: string, q: any) => {
      const req = { query: q };
      return new Function("req", "return (" + expr.replace(/\s+as\s+string/g, "") + ");")(req);
    };
    ok(evalQ(rLimit[1], { limit: "abc" }) === 500, '?limit=abc -> 500, not NaN');
    ok(evalQ(rOffset[1], { offset: "abc" }) === 0, '?offset=abc -> 0, not NaN');
    ok(evalQ(rLimit[1], { limit: "999999" }) === 2000, "?limit=999999 -> clamped to 2000");
    ok(evalQ(rOffset[1], { offset: "6000" }) === 6000, "?offset=6000 -> honoured (past the old window)");
    ok(evalQ(rLimit[1], {}) === 500, "missing limit in paged mode -> 500");
  }

  // ── page: walks pages instead of one capped fetch ───────────────────────────
  ok(/useInfiniteQuery<ArtifactPage>/.test(pageSrc), "Artifacts page uses useInfiniteQuery over the paged endpoint");
  ok(/offset=\$\{pageParam\}/.test(pageSrc), "page requests successive offsets");
  ok(/button-load-more-artifacts/.test(pageSrc), "page renders a Load-more control");
  ok(/getNextPageParam/.test(pageSrc) && /loaded < lastPage\.total/.test(pageSrc),
    "next page is derived from rows loaded vs server total");
  ok(/data-testid="text-total-artifacts">\{totalArtifactsOnServer\}/.test(pageSrc),
    "Total Artifacts card shows the server-side total, not the loaded-page count");

  console.log("");
  console.log("  Artifact pagination gate: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK — the artifacts list pages past 2000 rows; no layer hard-stops.");
  process.exit(0);
}

main();
