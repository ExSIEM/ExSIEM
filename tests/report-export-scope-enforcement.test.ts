/**
 * Report-export must enforce the DATA namespace's granular read scope, not just the
 * coarse /api/reports read-floor (server/routes.ts GET /api/reports/:id/download).
 *
 * The platform enforces per-namespace API-key read scopes via a URL-prefix read-floor
 * (apiKeyService.keyAllowsReadToPath): /api/logs needs read:logs, /api/offenses needs
 * read:offenses, /api/reports needs only read:analytics. But the report-download
 * handler materializes RAW cross-namespace rows (up to 5000 offenses / alerts /
 * security logs / IOCs) and returned them gated ONLY by the /api/reports floor. So a
 * key scoped to ["read:analytics"] (the "reports read-only" key) — which is correctly
 * 403'd on /api/logs and /api/offenses — could pull the full logs/offenses tables via
 * a report id: a confused-deputy / broken-function-level-authorization exfiltration.
 * Fix: in the handler, require the matching granular read scope (read:offenses /
 * read:alerts / read:logs / read:ioc) for API-key auth before materializing.
 *
 * Part 1 uses the REAL keyAllowsReadToPath + keyHasScope to demonstrate the exact
 * bypass and that the fix's per-type check closes it. Part 2 is a source invariant
 * (revert-gate). Pure - no DB.
 *
 * Run: npx tsx tests/report-export-scope-enforcement.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://t:t@127.0.0.1:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "7c1f9a4e2b6d80f35a9e1c47db02f68a3e5c7190a4bd2f86c0e93157a2d4b6f8";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "9d3b1e7a5c208f46b9e0d24c17a3f5089b6e42d1c78a0f395e6b1d84c2a70f53";

// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

// The handler's report-type → required-read-scopes mapping. Since AC-03 it is
// server/reportExportScope.ts reportExportRequiredScopes(), which the handler
// calls for every format; this used to be a hand-kept mirror of inline code.
// Returns null for types that expose no raw namespace data (metadata fallback).
let requiredScopes: (shape: { type: string; format: string; complianceFramework: boolean }) => string[] | null;
function neededScopesForType(type: string, keyHasScope: (s: any, r: string) => boolean, scopes: string[]): { needed: string[] | null; allowed: boolean } {
  const needed = requiredScopes({ type, format: "csv", complianceFramework: false });
  const allowed = !needed || needed.some((s) => keyHasScope(scopes, s));
  return { needed, allowed };
}

async function main() {
  const { keyAllowsReadToPath, keyHasScope } = await import("../server/apiKeyService");
  requiredScopes = (await import("../server/reportExportScope")).reportExportRequiredScopes;

  console.log("=== the bypass exists at the read-floor (real keyAllowsReadToPath) ===");
  {
    const analyticsOnly = ["read:analytics"];
    ok(keyAllowsReadToPath(analyticsOnly, "/api/reports/abc/download.csv") === true,
      "read:analytics key passes the /api/reports read-floor (report download is reachable)");
    ok(keyAllowsReadToPath(analyticsOnly, "/api/logs") === false,
      "the same key is DENIED on /api/logs (needs read:logs)");
    ok(keyAllowsReadToPath(analyticsOnly, "/api/offenses") === false,
      "the same key is DENIED on /api/offenses (needs read:offenses)");
    ok(keyAllowsReadToPath(analyticsOnly, "/api/alerts") === false,
      "the same key is DENIED on /api/alerts (needs read:alerts)");
    ok(keyAllowsReadToPath(analyticsOnly, "/api/iocs") === false,
      "the same key is DENIED on /api/iocs (needs read:ioc)");
    // => the ONLY thing that can stop a read:analytics key from exfiltrating logs/
    //    offenses via a report export is the in-handler per-type scope check.
  }

  console.log("\n=== the fix: a read:analytics-only key is blocked per data type (real keyHasScope) ===");
  {
    const analyticsOnly = ["read:analytics"];
    for (const t of ["compliance", "incident", "executive", "monthly", "threat"]) {
      ok(neededScopesForType(t, keyHasScope, analyticsOnly).allowed === false,
        `'${t}' report (offenses data) is BLOCKED for a read:analytics-only key`);
    }
    ok(neededScopesForType("alert-summary", keyHasScope, analyticsOnly).allowed === false,
      "'alert' report is BLOCKED for a read:analytics-only key");
    ok(neededScopesForType("log-review", keyHasScope, analyticsOnly).allowed === false,
      "'log' report is BLOCKED for a read:analytics-only key");
    ok(neededScopesForType("ioc-feed", keyHasScope, analyticsOnly).allowed === false,
      "'ioc' report is BLOCKED for a read:analytics-only key");
    // Metadata fallback (unknown type) exposes only report metadata — no namespace data.
    ok(neededScopesForType("custom-widget", keyHasScope, analyticsOnly).allowed === true,
      "an unknown-type report (metadata only) is still allowed (no raw namespace data)");
  }

  console.log("\n=== keys that legitimately hold the namespace scope are allowed ===");
  {
    ok(neededScopesForType("compliance", keyHasScope, ["read:analytics", "read:offenses"]).allowed === true,
      "read:analytics + read:offenses → compliance/offense export allowed");
    ok(neededScopesForType("log-review", keyHasScope, ["read:analytics", "read:logs"]).allowed === true,
      "read:logs → log export allowed");
    ok(neededScopesForType("log-review", keyHasScope, ["read:analytics", "manage:search"]).allowed === true,
      "manage:search (implies log read) → log export allowed");
    ok(neededScopesForType("ioc-feed", keyHasScope, ["manage:threat-intel"]).allowed === true,
      "manage:threat-intel → IOC export allowed");
    // Unrestricted (no scopes) and admin keys are governed by owner role — keyHasScope
    // returns true, so the export is not additionally blocked.
    ok(neededScopesForType("compliance", keyHasScope, []).allowed === true,
      "an unrestricted key (no scopes) is not blocked (role governs)");
    ok(neededScopesForType("log-review", keyHasScope, ["admin"]).allowed === true,
      "an admin-scoped key is allowed");
  }

  console.log("\n=== source invariant: the handler enforces the per-type scope BEFORE materializing ===");
  {
    const src = readRouteSource();
    const start = src.indexOf('app.get("/api/reports/:id/download');
    ok(start > 0, "found the report-download handler");
    // Slice to the END of the handler (the next top-level route registration),
    // not a fixed byte count. This was `start + 8000`, and the handler sits close
    // to that line: adding a few lines of comment moved `FROM offenses` from
    // ~7,900 to 8,062, which made the ordering assertion below fail over prose
    // while the order it exists to check was untouched. A window measured in
    // bytes expires.
    const nextRoute = src.slice(start + 1).search(/\n\s{2}app\.(get|post|put|patch|delete|use)\(/);
    const handler = nextRoute > 0 ? src.slice(start, start + 1 + nextRoute) : src.slice(start);
    ok(handler.length > 2000, `the handler slice reaches its end (${handler.length} chars)`);
    const checkIdx = handler.indexOf("insufficient_scope");
    const offensesSelectIdx = handler.indexOf("FROM offenses");
    ok(checkIdx > 0, "handler returns insufficient_scope for an unauthorized key");
    ok(checkIdx > 0 && offensesSelectIdx > 0 && checkIdx < offensesSelectIdx,
      "the scope check runs BEFORE the offenses SELECT materializes data");
    ok(/req as any\)\.apiKey/.test(handler),
      "the check is gated on req.apiKey (session/role auth unaffected)");
    ok(/keyHasScope\(/.test(handler), "the handler uses keyHasScope for the per-type check");
    // The per-type mapping lives in server/reportExportScope.ts (AC-03): the
    // handler must call it before the check, and it must name each scope.
    const callIdx = handler.indexOf("reportExportRequiredScopes(");
    ok(callIdx > 0 && callIdx < checkIdx, "the handler derives the needed scopes through reportExportRequiredScopes before the check");
    const { readFileSync } = await import("node:fs");
    const scopeSrc = readFileSync(new URL("../server/reportExportScope.ts", import.meta.url), "utf8");
    for (const s of ["read:offenses", "read:alerts", "read:logs", "read:ioc"]) {
      ok(scopeSrc.includes(`"${s}"`), `the handler's scope mapping (reportExportScope.ts) references the ${s} scope`);
    }
  }

  console.log("");
  console.log("  Report export scope enforcement: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - report export requires the data namespace's granular read scope; no read:analytics-only exfiltration.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
