/**
 * V73-AI-001 — the AI log search must never silently erase known evidence
 * with a model-invented facet.
 *
 * External v73 validation, reproduced live: "Show failed SSH login attempts
 * from 198.51.100.44 in the last 24 hours" produced a valid intent whose
 * model-INFERRED category ("authentication") did not match the stored
 * transport category ("ingested" — the webhook ingest path's label). Every
 * predicate was ANDed, the direct query matched nothing, and the route
 * returned an unqualified HTTP 200 total:0 while ip:198.51.100.44 and the
 * same plus "Failed password" both returned the rows. An analyst reading
 * that answer stops hunting — an investigation blind spot.
 *
 * The executor now carries facet provenance: analyst-grounded facets (IPs,
 * time, keywords, level, user) stay exact; model-inferred source/category
 * are relaxed one at a time (category first) ONLY on a zero direct result,
 * and anything they were hiding comes back as an explicitly MARKED fallback
 * (queryRewrite + fallbackRows + warning). A zero that survives relaxation
 * is labeled a reviewed empty result.
 *
 * Run: DATABASE_URL=postgresql://…/exsiem npx tsx tests/v73-ai-search-relaxation.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { randomUUID } from "crypto";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "v73-ai-relax-test";
const ATTACKER = "198.51.100.44";

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { executeNlIntentSearch } = await import("../server/nlSearchExecutor");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'v73 relax', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = () => db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`).catch(() => {});
  await cleanup();

  // The v73 fixture shape: SSH failures stored under the webhook transport
  // category "ingested" — NOT the semantic "authentication" a model guesses.
  for (let i = 0; i < 8; i++) {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip)
      VALUES (${randomUUID()}, ${TENANT}, NOW() - INTERVAL '1 hour', 'sshd', 'warn', 'ingested',
              ${`Failed password for invalid user root from ${ATTACKER} port ${2200 + i} ssh2`}, ${ATTACKER})`);
  }

  console.log("\n=== 1. semantic-category mismatch: fallback marked, evidence surfaced ===");
  {
    const r = await executeNlIntentSearch(TENANT, {
      sourceIp: ATTACKER, source: "sshd", category: "authentication",
      freeText: "Failed password", lastHours: 24,
    } as any, 100);
    ok(r.total === 0, `direct interpreted query still returns 0 (got ${r.total}) — the direct result is never silently widened`);
    ok(r.queryRewrite !== null, "queryRewrite metadata present");
    ok((r.queryRewrite?.relaxedFields ?? []).includes("category"), `category named as the relaxed AI-inferred field (got ${JSON.stringify(r.queryRewrite?.relaxedFields)})`);
    ok((r.queryRewrite?.fallbackCount ?? 0) === 8, `fallback found all 8 hidden rows (got ${r.queryRewrite?.fallbackCount})`);
    ok(r.fallbackRows.length === 8, "fallback rows returned");
    ok(r.warnings.some((w) => /category/.test(w)), "warning names the removed facet");
  }

  console.log("\n=== 2. grounded known category: direct hit, no fallback executed ===");
  {
    const r = await executeNlIntentSearch(TENANT, {
      sourceIp: ATTACKER, category: "ingested", lastHours: 24,
    } as any, 100);
    ok(r.total === 8, `matching category returns the rows directly (got ${r.total})`);
    ok(r.queryRewrite === null && r.fallbackRows.length === 0, "no relaxation ran on a non-zero direct result");
    ok(r.warnings.length === 0, "no warnings on a clean direct hit");
  }

  console.log("\n=== 3. no matching evidence anywhere: reviewed empty, nothing fabricated ===");
  {
    const r = await executeNlIntentSearch(TENANT, {
      sourceIp: "203.0.113.99", category: "authentication", lastHours: 24,
    } as any, 100);
    ok(r.total === 0 && r.fallbackRows.length === 0 && r.queryRewrite === null,
      "zero stays zero when the grounded IP truly has no rows");
    ok(r.warnings.some((w) => /reviewed/.test(w)),
      "the empty result is labeled as reviewed (relaxation ran and confirmed it), not raw model output");
  }

  console.log("\n=== 4. both inferred facets wrong: relaxed in order until evidence appears ===");
  {
    const r = await executeNlIntentSearch(TENANT, {
      sourceIp: ATTACKER, source: "nonexistent-daemon", category: "authentication", lastHours: 24,
    } as any, 100);
    ok(r.total === 0, "direct query is zero");
    ok(JSON.stringify(r.queryRewrite?.relaxedFields) === JSON.stringify(["category", "source"]),
      `category removed first, then source (got ${JSON.stringify(r.queryRewrite?.relaxedFields)})`);
    ok((r.queryRewrite?.fallbackCount ?? 0) === 8, "grounded IP facet alone recovers the evidence");
  }

  console.log("\n=== 5. grounded facets are never relaxed ===");
  {
    // Wrong IP + wrong category: category is removed, but the analyst's IP is
    // pinned — no rows may come back for an IP the analyst did not ask about.
    const r = await executeNlIntentSearch(TENANT, {
      sourceIp: "203.0.113.99", source: "sshd", category: "authentication", lastHours: 24,
    } as any, 100);
    ok(r.fallbackRows.length === 0 && r.queryRewrite === null,
      "relaxation never drops the analyst-grounded sourceIp to manufacture a result");
  }

  console.log("\n=== 6. explicit token search path is untouched (source pin) ===");
  {
    // The audit's companion requirement: an analyst's explicit
    // `category:authentication` token stays exact. The token grammar path in
    // productionSiem.ts must not route through the relaxing executor.
    const src = readFileSync(join(__dirname, "..", "server", "routes", "productionSiem.ts"), "utf8");
    const handler = src.slice(src.indexOf('router.post("/ai-log-search"'), src.indexOf('router.get("/storage-backends"'));
    const executorCalls = handler.match(/executeNlIntentSearch\(/g) ?? [];
    ok(executorCalls.length === 1, `exactly one executor call site (got ${executorCalls.length})`);
    const intentBranch = handler.slice(handler.indexOf("if (parsed.intent)"), handler.indexOf("} else {"));
    ok(intentBranch.includes("executeNlIntentSearch("),
      "…and it sits inside the validated-AI-intent branch, so structured token searches never relax");
  }

  await cleanup();
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
