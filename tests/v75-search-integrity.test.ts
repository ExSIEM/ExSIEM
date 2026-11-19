/**
 * v75 external validation — search-integrity gates
 * (V75-EXQL-003 P0, V75-SEARCH-001 P1, V75-AI-002 P1).
 *
 * One theme across all three: what the analyst is TOLD must match what the
 * server actually did — the risk it derived, the window it searched, and the
 * model it called.
 *
 *  - V75-EXQL-003: a display projection (`table`/`fields`) stripped
 *    level/source/category, and the risk narrative was then computed from the
 *    stripped rows — twelve explicitly `level = error` SSH failures came back
 *    "low risk, no suspicious activity", and the UI defaulted the missing level
 *    to INFO with a blank Source.
 *  - V75-SEARCH-001: `POST /api/logs/ai-search` turned a malformed startDate
 *    into `undefined` and executed a wider window, then called the empty result
 *    "a true no-match"; reversed bounds ran as a contradictory query.
 *  - V75-AI-002: a model saved with the UI's own advertised
 *    `…/v1/chat/completions` passed Test, then 404'd on every inference because
 *    the SDK appended its own path to that same string.
 *
 * Engine + pure logic are exercised behaviorally against a real database;
 * route-inline and client-render logic is pinned at source (and was verified
 * live against the running server during remediation).
 *
 * Run: DATABASE_URL=… npx tsx tests/v75-search-integrity.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { randomUUID } from "crypto";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string) => readFileSync(join(ROOT, rel), "utf8");

/**
 * One top-level function's body, so a pin cannot be satisfied by a match
 * somewhere else in the file.
 *
 * WHY THIS EXISTS. The V75-EXQL-003 pins below were file-wide: they asserted
 * that two lines appeared *somewhere* in the route corpus. That is weaker than
 * it reads — either line could migrate into the other builder, or into any
 * handler in any route module, and the gate would stay green. It also breaks
 * for the wrong reason: when buildSearchSummary moved to server/searchFacets.ts
 * the pin went red because the FILE changed, not because the behaviour did.
 *
 * Top-level functions here close on a `}` in column 0, which is what bounds the
 * slice. Returns "" when the function is not there, and every caller asserts on
 * the length first — a pin against an empty string is a pin that cannot fail.
 */
function topLevelFunction(src: string, name: string): string {
  const start = src.search(new RegExp(`^(?:export )?(?:async )?function ${name}\\b`, "m"));
  if (start < 0) return "";
  const end = src.indexOf("\n}", start);
  return end < 0 ? "" : src.slice(start, end + 2);
}

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "v75-integrity-" + randomUUID().slice(0, 8);
const ATTACKER = "198.51.100.200";

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { executeExQL } = await import("../server/exqlEngine");
  const { normalizeOpenAiCompatibleBaseUrl } = await import("../server/aiModelProvider");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'v75', 'v75@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = () => db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`).catch(() => {});
  await cleanup();

  // The v75 fixture: 12 error-level SSH failed passwords from one attacker IP.
  for (let i = 0; i < 12; i++) {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, "user", threat_score)
      VALUES (${randomUUID()}, ${TENANT}, NOW() - INTERVAL '20 minutes', 'sshd', 'error', 'authentication',
              ${`Failed password for root from ${ATTACKER} port ${5000 + i} ssh2`}, ${ATTACKER}, 'root', 8)`);
  }

  console.log("\n=== V75-EXQL-003: a display projection never erases the analysis basis ===");
  {
    const projected: any = await executeExQL(
      `logs last 24h sourceIp:${ATTACKER} level:error | table timestamp, user, src, message | head 20`, TENANT);
    ok(projected.success === true && projected.rows.length === 12, `projection query returned the 12 rows (got ${projected.rows.length})`);

    const keys = Object.keys(projected.rows[0] ?? {}).sort();
    ok(!keys.includes("level") && !keys.includes("source") && !keys.includes("category"),
      `display rows stay projected — level/source/category are NOT returned (keys: ${keys.join(",")})`);

    ok(projected.projectionApplied === true, "result is flagged projectionApplied");
    ok(!!projected.analysis, "result carries the pre-projection analysis basis");
    ok((projected.analysis?.levelCounts?.error ?? 0) === 12,
      `the basis still knows all 12 rows were error-level (got ${projected.analysis?.levelCounts?.error})`);
    ok((projected.analysis?.sourceCounts?.sshd ?? 0) === 12, "the basis still knows the source is sshd");
    ok((projected.analysis?.categoryCounts?.authentication ?? 0) === 12, "the basis still knows the category is authentication");
    ok(projected.analysis?.maxThreatScore === 8, `the basis kept the max threat score (got ${projected.analysis?.maxThreatScore})`);

    // The basis is aggregates ONLY — a caller who narrowed the projection must
    // not get the hidden records back through this channel.
    const basisJson = JSON.stringify(projected.analysis);
    ok(!basisJson.includes("Failed password") && !basisJson.includes(ATTACKER),
      "the basis is bounded counts, never the unprojected records");

    // The buckets are counted at capture time with the consumers' own
    // precedence, so a row that is BOTH level:error and severity:high counts
    // once. Summing the raw families instead reported these 12 rows as 12
    // errors AND 12 warnings.
    ok(projected.analysis?.summaryErrors === 12 && projected.analysis?.summaryWarnings === 0,
      `severity buckets are exact, not double-counted (errors=${projected.analysis?.summaryErrors}, warnings=${projected.analysis?.summaryWarnings})`);
    ok(projected.analysis?.riskErrors === 12, `risk bucket keeps all 12 (got ${projected.analysis?.riskErrors})`);
    ok((projected.analysis?.riskErrors ?? 0) >= 5, "a risk builder reading the basis lands on critical, not low");
  }

  console.log("\n=== …and the basis reproduces the unprojected numbers EXACTLY ===");
  {
    // The acceptance property: a display projection may change what is SHOWN,
    // never what is CONCLUDED. Same selection, with and without `table`.
    const sel = `logs last 24h sourceIp:${ATTACKER} level:error`;
    const projected: any = await executeExQL(`${sel} | table timestamp, user, src, message | head 20`, TENANT);
    const plain: any = await executeExQL(`${sel} | head 20`, TENANT);
    let pe = 0, pw = 0;
    for (const r of plain.rows as any[]) {
      if (r.level === "error" || r.severity === "critical") pe++;
      else if (r.level === "warn" || r.severity === "high") pw++;
    }
    ok(projected.analysis?.summaryErrors === pe && projected.analysis?.summaryWarnings === pw,
      `projected basis matches the unprojected row counts exactly (${projected.analysis?.summaryErrors}/${projected.analysis?.summaryWarnings} vs ${pe}/${pw})`);
  }

  console.log("\n=== …and an unprojected query is unchanged (no false positives) ===");
  {
    const plain: any = await executeExQL(`logs last 24h sourceIp:${ATTACKER} level:error | head 20`, TENANT);
    ok(plain.rows.length === 12 && plain.rows[0].level === "error", "unprojected rows still carry level");
    ok(!plain.projectionApplied && !plain.analysis, "no projection ⇒ no analysis basis is attached");
  }

  console.log("\n=== …a `fields` projection arms the same capture ===");
  {
    const f: any = await executeExQL(`logs last 24h sourceIp:${ATTACKER} level:error | fields timestamp, message | head 20`, TENANT);
    ok(f.projectionApplied === true && (f.analysis?.levelCounts?.error ?? 0) === 12,
      "`fields` projection also preserves the basis");
  }

  console.log("\n=== V75-AI-002: one normalization for Test and inference ===");
  {
    const cases: Array<[string, string]> = [
      ["http://host/v1", "http://host/v1"],
      ["http://host/v1/", "http://host/v1"],
      ["http://host/v1/chat/completions", "http://host/v1"],
      ["http://host/v1/chat/completions/", "http://host/v1"],
    ];
    for (const [input, want] of cases) {
      ok(normalizeOpenAiCompatibleBaseUrl(input) === want,
        `${input} → SDK base ${want} (so the SDK's appended path yields exactly /v1/chat/completions)`);
    }
    const azure = "https://r.openai.azure.com/openai/deployments/d/chat/completions?api-version=2024-02-01";
    ok(normalizeOpenAiCompatibleBaseUrl(azure) === azure, "an Azure deployment URL (query-bearing) is left untouched");
    // This used to assert that Ollama's native path was left EXACTLY as stored.
    // That was the wrong half of V75-AI-002's own requirement — "one
    // normalization for Test and inference" — because the SDK appends
    // /chat/completions to whatever this returns, so leaving `/api/chat` alone
    // made inference POST to `/api/chat/chat/completions`. Measured against the
    // real provider with a stub server at the socket:
    //
    //   stored /api/chat      -> POST /api/chat/chat/completions      (404s)
    //   stored /api/generate  -> POST /api/generate/chat/completions  (404s)
    //
    // and /api/generate is the shape this repo's own older discovery wrote into
    // ai_models.endpoint, so those rows are in real databases. A native path now
    // resolves to the daemon's OpenAI-compatible base, which is what makes Test
    // and inference agree on a URL that actually serves. Pin THAT, since it is
    // what the finding was about.
    const SDK_SUFFIX = "/chat/completions";
    for (const native of ["http://host/api/chat", "http://host/api/generate"]) {
      const dialled = normalizeOpenAiCompatibleBaseUrl(native) + SDK_SUFFIX;
      ok(dialled === "http://host/v1/chat/completions",
        `${native} → the URL inference actually POSTs is ${dialled}`);
      ok(!/\/api\/(chat|generate)\//.test(dialled),
        `…and never the doubled path that 404'd on every call (${native})`);
    }

    const provider = read("server/aiModelProvider.ts");
    // 2026-10-12: the normalised base then passes through openAiCompatibleBaseFor,
    // which maps a local runtime's native path / bare host and Google's REST root
    // onto the OpenAI-compatible surface each actually serves (still after the guard).
    ok(/isAllowedFetchUrl\(endpoint, modelType\)\) return openAiCompatibleBaseFor\(modelType, normalizeOpenAiCompatibleBaseUrl\(endpoint\)\)/.test(provider),
      "getBaseUrl normalizes AFTER the SSRF guard and before the client cache key");
    const routes = readRouteSource();
    ok(/let testEndpoint = normalizeOpenAiCompatibleBaseUrl\(model\.endpoint\)/.test(routes),
      "the Test route starts from the same normalized base — Test and inference cannot diverge");
    // The check moved from the raw endpoint string to the parsed URL pathname,
    // so a query string or fragment can no longer disguise an /api/chat URL.
    ok(/const ollamaPath = \(\(\) => \{ try \{ return new URL\(testEndpoint\)\.pathname; \}/.test(routes) &&
       /if \(!\/\\\/api\\\/chat\$\/i\.test\(ollamaPath\)\)/.test(routes),
      "the Ollama test path is untouched by the OpenAI normalization");
  }

  console.log("\n=== V75-SEARCH-001: one validator, both search surfaces (source pins) ===");
  {
    const routes = readRouteSource();
    ok(/function validateExplicitSearchBounds\(/.test(routes), "a single shared bound validator exists");
    ok(/\$\{field\} must be a valid ISO-8601 timestamp/.test(routes),
      "…rejecting an unparsable bound with a field-named error");
    ok(/message: "endDate must be after startDate"/.test(routes),
      "…and rejecting a reversed window (both bounds parse, but the range runs backwards)");
    ok(/if \(v === undefined \|\| v === null \|\| v === ""\) return \{ ok: true \};/.test(routes),
      "…while an OMITTED bound stays omitted — only supplied-and-invalid fails closed");
    ok(!/const validatedStartDate = typeof startDate === "string" && !isNaN\(Date\.parse\(startDate\)\)/.test(routes),
      "the silent ternary that turned an invalid bound into `undefined` is gone");

    const ai = routes.slice(routes.indexOf('app.post("/api/logs/ai-search"'), routes.indexOf('app.post("/api/logs/ai-search"') + 6000);
    ok(/const _bounds = validateExplicitSearchBounds\(startDate, endDate\)/.test(ai),
      "ai-search validates the caller's explicit bounds");
    ok(/if \(!_bounds\.ok\) \{\s*\n\s*return res\.status\(400\)/.test(ai),
      "…and returns 400 on a malformed or reversed window");
    const beforeAudit = ai.indexOf("validateExplicitSearchBounds") < ai.indexOf("auditLog(SecurityEvents.AI_SEARCH_QUERY");
    ok(beforeAudit, "…before any audit, model, ExQL or fallback work runs");

    const mgmt = routes.slice(routes.indexOf('app.get("/api/logs/management"'), routes.indexOf('app.get("/api/logs/analytics"'));
    ok(/validateExplicitSearchBounds\(startDate, endDate\)/.test(mgmt),
      "the deterministic Log Management route uses the SAME validator (no second date parser)");
  }

  console.log("\n=== V75-EXQL-003: the risk builders and the renderer read the basis ===");
  {
    // Each builder is read where it lives — buildThreatAnalysis in the route
    // corpus, buildSearchSummary in server/searchFacets.ts next to the facets it
    // now reports — and each pin is scoped to that builder's own body.
    const summaryFn = topLevelFunction(read("server/searchFacets.ts"), "buildSearchSummary");
    const threatFn = topLevelFunction(readRouteSource(), "buildThreatAnalysis");
    ok(summaryFn.length > 400 && threatFn.length > 400,
      `both builders were located before anything is asserted about them  [${summaryFn.length}/${threatFn.length} chars]`);

    for (const [name, body] of [["buildSearchSummary", summaryFn], ["buildThreatAnalysis", threatFn]] as const) {
      ok(/const basis = result\.projectionApplied \? result\.analysis : null;/.test(body),
        `${name} prefers the pre-projection basis over the rows a projection stripped`);
    }
    ok(/errorCount = basis\.riskErrors \?\? 0;/.test(threatFn),
      "buildThreatAnalysis reads the exact pre-bucketed risk count rather than re-deriving it");
    ok(/errors = basis\.summaryErrors \?\? 0;/.test(summaryFn),
      "…and buildSearchSummary reads its own, bucketed with the same precedence");

    const ui = read("client/src/pages/log-search.tsx");
    ok(!/\{\(log\.level \|\| 'info'\)\.toUpperCase\(\)\}/.test(ui),
      "the UI no longer defaults a MISSING level to INFO");
    ok(/not selected/.test(ui), "…it renders an explicit not-selected marker instead");
    ok(!/<span className="font-medium">Source:<\/span> \{log\.source\}\s*\n\s*<\/div>\s*\n\s*\)\}/.test(ui) || /log\.source \?/.test(ui),
      "a projected-away source renders as not-selected rather than a blank value");
  }

  await cleanup();
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
