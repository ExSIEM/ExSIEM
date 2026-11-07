/**
 * v74 external validation — search reliability gates (FOCUSED-SEARCH-001,
 * -002, -005, -006, -007).
 *
 * Five confirmed defects, one theme: an analyst's explicit scope (dates,
 * facets, filters, page size) must survive every layer — validation,
 * model translation, fallback, and the response receipt — or fail loudly.
 *
 * Behavioral checks run against a real database (the FS-007 executor and the
 * FS-002 fallback probe are directly importable). Route-inline logic
 * (FS-001/005/006 live inside HTTP handlers) is pinned at source level here
 * and was verified live against the running server during remediation.
 *
 * Run: DATABASE_URL=postgresql://…/exsiem npx tsx tests/v74-search-reliability.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { randomUUID } from "crypto";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "v74-search-rel-test";

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { executeExQL } = await import("../server/exqlEngine");
  const { zeroResultConsistencyCheck } = await import("../server/searchConsistency");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'v74 search rel', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = async () => {
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`).catch(() => {});
    await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${TENANT}`).catch(() => {});
  };
  await cleanup();

  // The v74 fixture shape: 12 sshd failures + 5 windows-security 4625s from
  // one attacker IP, plus a pile of IOCs unrelated to any tag.
  for (let i = 0; i < 12; i++) {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip)
      VALUES (${randomUUID()}, ${TENANT}, NOW() - INTERVAL '30 minutes', 'sshd', 'warn', 'authentication',
              ${`Failed password for root from 198.51.100.200 port ${4000 + i} ssh2`}, '198.51.100.200')`);
  }
  for (let i = 0; i < 5; i++) {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip)
      VALUES (${randomUUID()}, ${TENANT}, NOW() - INTERVAL '30 minutes', 'windows-security', 'warn', 'authentication',
              ${`Event ID 4625 An account failed to log on from 198.51.100.200 attempt ${i}`}, '198.51.100.200')`);
  }
  for (let i = 0; i < 30; i++) {
    await db.execute(sql`
      INSERT INTO ioc_entries (id, tenant_id, value, type, threat_level, source, is_active, confidence)
      VALUES (${randomUUID()}, ${TENANT}, ${`198.51.100.${i}`}, 'ip', 'medium', 'abusech', true, 70)`);
  }

  console.log("\n=== FS-007: unsupported IOC field is a structured error, never a corpus dump ===");
  {
    const r: any = await executeExQL("iocs tag:NO-SUCH-IOC-TAG-74-RELIABILITY | head 50", TENANT);
    ok(r.success === false, `iocs tag:… fails structurally instead of returning rows (success=${r.success})`);
    ok(r.totalCount === 0 && r.rows.length === 0, `…with zero rows (got ${r.totalCount})`);
    // The parser resolves the tag: shortcut to field `category`; the error
    // names both so the analyst recognizes what they typed.
    ok(/unsupported field "tag"\/"category"/i.test(r.error ?? ""), `…naming the unsupported field/shortcut (got "${(r.error ?? "").slice(0, 90)}")`);
    ok(/value, type, severity, source/.test(r.error ?? ""), "…and listing the fields the iocs source does support");

    // Scope control mirroring the audit's own: a token the parser does not
    // recognize as a field at all becomes inert keyword text — a qualified
    // zero, never a corpus dump.
    const bogus: any = await executeExQL("iocs bogusField:x | head 5", TENANT);
    ok(bogus.success === true && bogus.totalCount === 0, `unrecognized token stays a no-match (got success=${bogus.success}, total=${bogus.totalCount})`);

    const valid: any = await executeExQL("iocs source:abusech | head 50", TENANT);
    ok(valid.success === true && valid.totalCount === 30, `supported IOC filters still work (source:abusech → ${valid.totalCount})`);
    const bySeverity: any = await executeExQL("iocs severity:medium | head 5", TENANT);
    ok(bySeverity.success === true && bySeverity.totalCount === 30, "severity/threatLevel filter path preserved");
  }

  console.log("\n=== FS-002: the fallback probe honors explicit facets ===");
  {
    // The v74 reproduction: direct query zero, fallback keyword probe finds
    // rows — but the analyst constrained source to windows-security. The
    // probe must never hand back the 12 sshd rows that violate the facet.
    const constrained = await zeroResultConsistencyCheck({
      originalQuery: "Show failed SSH logins from 198.51.100.200",
      exqlQuery: "logs last 24h source:windows-security | head 100",
      tenantId: TENANT,
      translated: true,
      servesFallback: true,
      effectiveFilters: { source: "windows-security" },
    });
    ok(constrained !== null, "probe ran");
    ok((constrained?.fallbackTotal ?? -1) === 5, `fallback matched only the 5 windows-security rows (got ${constrained?.fallbackTotal})`);
    ok((constrained?.fallbackRows ?? []).every((r: any) => r.source === "windows-security"),
      "no fallback row violates the explicit source facet");
    ok((constrained?.warnings ?? []).some((w: string) => /constrained to your explicit filters/i.test(w)),
      "the response carries a scope receipt naming the enforced facets");

    const unconstrained = await zeroResultConsistencyCheck({
      originalQuery: "Show failed SSH logins from 198.51.100.200",
      exqlQuery: "logs last 24h | head 100",
      tenantId: TENANT,
      translated: true,
      servesFallback: true,
    });
    ok((unconstrained?.fallbackTotal ?? 0) === 17, `without explicit facets the probe still finds all 17 (got ${unconstrained?.fallbackTotal})`);

    const level = await zeroResultConsistencyCheck({
      originalQuery: "failed logins from 198.51.100.200",
      exqlQuery: "logs last 24h level:error | head 100",
      tenantId: TENANT,
      translated: true,
      servesFallback: true,
      effectiveFilters: { level: "error" },
    });
    ok((level?.fallbackTotal ?? -1) === 0, "an explicit level facet with no matching rows yields a qualified zero, not substituted data");
  }

  console.log("\n=== FS-001/005/006: route-inline fixes pinned at source ===");
  {
    const routes = readRouteSource();
    const mgmt = routes.slice(routes.indexOf('app.get("/api/logs/management"'), routes.indexOf('app.get("/api/logs/analytics"'));
    // The v75 remediation moved these rules into the shared
    // validateExplicitSearchBounds() so the AI-search route could not keep a
    // second, laxer date parser. The FS-001 invariant is unchanged — the
    // management route still fails closed on a bad or reversed window — so pin
    // the rules where they now live, plus this route's use of them.
    ok(/function validateExplicitSearchBounds\(/.test(routes) &&
       /\$\{field\} must be a valid ISO-8601 timestamp/.test(routes) &&
       /field: "startDate" \| "endDate"/.test(routes),
      "FS-001: invalid start/end dates are rejected with a field-named ISO-8601 error");
    ok(/endDate must be after startDate/.test(routes), "FS-001: reversed range is a 400");
    ok(/validateExplicitSearchBounds\(startDate, endDate\)/.test(mgmt) && /return res\.status\(400\)/.test(mgmt),
      "FS-001: the management route applies those rules at its boundary");
    ok(/limit:\s*effectiveLimit/.test(mgmt) && !/limit:\s*parseInt\(limit as string\)/.test(mgmt),
      "FS-005: the response serializes the enforced limit, not the caller's raw value");
    ok(/limitCapped:\s*true/.test(mgmt), "FS-005: capped requests carry a limitCapped receipt");
    ok(/effectiveWindow/.test(mgmt), "FS-001: the effective window is part of the response receipt");

    // performAiLogSearch ends where the bounds validator begins; the heuristic
    // translator that used to sit between them now lives in
    // server/nlHeuristicTranslator.ts (2026-10-08).
    // EXSIEM-106-008: the end anchor used to be `function
    // validateExplicitSearchBounds`, which moved to
    // server/routes/searchWindowContract.ts — and indexOf returning -1 does not
    // fail, it makes slice() run to one character before the end of the source,
    // so every pin below would have kept passing against the WHOLE file. That is
    // the exact "assertion scoped file-wide" shape CLAUDE.md names, so the
    // anchors are asserted found before anything is asserted about the slice.
    const _performAt = routes.indexOf("async function performAiLogSearch");
    const _performEnd = routes.indexOf("function buildThreatAnalysis(result: any)");
    ok(_performAt > 0 && _performEnd > _performAt,
      `performAiLogSearch's body was located before anything is pinned in it  [${_performAt}..${_performEnd}]`);
    const perform = routes.slice(_performAt, _performEnd);
    ok(/aiGenerated && _hasExplicitDates/.test(perform),
      "FS-006: model-generated ExQL is augmented with the analyst's explicit dates");
    ok(/after \$\{filters\.startDate\}/.test(perform) && /before \$\{filters\.endDate\}/.test(perform),
      "FS-006: canonical after/before bounds are appended");
    // Q22 (Assessment 110): every model-emitted bound goes (withoutTimeTokens), not only `last N`.
    ok(/exqlQuery = withoutTimeTokens\(exqlQuery\);/.test(perform),
      "FS-006: a conflicting model-emitted relative window is stripped first");
    ok(/effectiveFilters:\s*\{/.test(perform),
      "FS-002: the zero-result probe receives the analyst's explicit facets");
  }

  await cleanup();
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
