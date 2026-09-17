/**
 * Resource bounds and auth-before-body on the ingest and admin surfaces the
 * DoS review flagged.
 *
 *  1. Multipart: busboy defaults everything except fileSize to Infinity, so a
 *     request could carry any number of 1 MB text parts, each buffered in
 *     memory. All three multer instances now cap files/fields/parts/fieldSize.
 *  2. /api/bindplane/logs/:agentId parsed the multipart body BEFORE resolving
 *     the tenant and checking the forwarder credential (a header). Auth first.
 *  3. HEC buffered a 20 MB raw body with no limiter and no auth until the
 *     handler; OTLP buffered and decoded 16 MB before auth. Both now check the
 *     token from headers/query first.
 *  4. SOAR playbook create/import ran one synchronous scrypt per secret per
 *     step with no cap on steps: minutes of blocked event loop per request.
 *     Step count and secret budget are refused before any encryption.
 *  5. Tenant custom CSS was an unbounded text with no content rule.
 *  6. The forensic PII redactor recursed without a depth cap over ingest JSON.
 *  7. A tenant admin could invoke a platform-global AI model's test.
 *
 * Run: npx tsx tests/ingest-bounds-and-auth-order.test.ts
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { readRouteSource } from "./_route-source";

process.env.NODE_ENV ??= "test";
process.env.DATABASE_URL ??= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
process.env.SESSION_SECRET ??= "bounds-gate-secret-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "bounds-gate-field-key-0123456789abcdef0123456789abcdef";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const routeBlock = (src: string, needle: string) => { const i = src.indexOf(needle); return i < 0 ? "" : src.slice(i, src.indexOf("\n  app.", i + 10)); };

async function main() {
  const rt = readRouteSource();

  console.log("\n=== 1. multipart limits on every multer instance ===");
  const instances = [...rt.matchAll(/multer\(\{[\s\S]*?\n(?:  )?\}\);/g)].map((m) => m[0]);
  const cr = read("server/caseRoutes.ts");
  const caseInst = cr.match(/multer\(\{[\s\S]*?\n  \}\);/)?.[0] ?? "";
  ok(instances.length === 2 && caseInst.length > 0, `found the three multer instances [routes.ts ×${instances.length}, caseRoutes.ts ×${caseInst ? 1 : 0}]`);
  for (const [label, src] of [["routes.ts#1", instances[0]], ["routes.ts#2", instances[1]], ["caseRoutes.ts", caseInst]] as const) {
    ok(/files:\s*1\b/.test(src ?? "") && /fields:\s*20\b/.test(src ?? "") && /parts:\s*25\b/.test(src ?? "") && /fieldSize:\s*64 \* 1024/.test(src ?? ""),
      `${label}: files/fields/parts/fieldSize are all bounded (busboy defaults to Infinity)`);
  }

  console.log("\n=== 2. forwarder route: tenant + credential BEFORE the body is parsed ===");
  const bp = routeBlock(rt, 'app.post("/api/bindplane/logs/:agentId"');
  ok(bp.length > 0, "the BindPlane route was found");
  const iAuth = bp.indexOf("authenticateForwarder(req, tenant as any, \"bindplane\")"), iUpload = bp.indexOf("upload.single('logFile')");
  ok(iAuth > 0 && iUpload > 0 && iAuth < iUpload, "authenticateForwarder runs before upload.single (auth is a header; the body is never needed for it)");
  ok(bp.indexOf("getTenantByBindplaneAgentId(req.params.agentId)") < iUpload, "…and the tenant lookup does too");

  console.log("\n=== 3. HEC / OTLP: token from headers before the body is buffered ===");
  const idx = read("server/index.ts");
  // The auth middleware is async; index.ts registers it through asyncMiddleware()
  // so a rejection reaches next() instead of hanging the request. The pin is
  // about ORDER, so the wrapper is allowed and the order is not.
  ok(/app\.use\(HEC_PATH_PREFIXES, apiLimiter, (?:asyncMiddleware\()?hecAuthBeforeBody\)?, hecRawBody\);/.test(idx), "index.ts mounts limiter → hecAuthBeforeBody → hecRawBody on the HEC prefixes, in that order");
  const hec = await import("../server/hecReceiver");
  {
    let status = 0, bodyRead = false, nexted = false;
    const req: any = { method: "POST", path: "/services/collector/event", headers: {}, query: {}, get body() { bodyRead = true; return undefined; } };
    const res: any = { status(s: number) { status = s; return this; }, json() { return this; } };
    await hec.hecAuthBeforeBody(req, res, () => { nexted = true; });
    ok(status === 401 && !nexted && !bodyRead, `a POST with no token is answered 401 by the gate without touching the body (status ${status})`);
    status = 0; nexted = false;
    await hec.hecAuthBeforeBody({ method: "GET", path: "/services/collector/health", headers: {}, query: {} } as any, res, () => { nexted = true; });
    ok(nexted && status === 0, "a health probe passes through the gate");
  }
  const otlp = routeBlock(rt, 'app.post(\n    ["/v1/logs", "/api/v1/logs", "/api/otlp/v1/logs"]');
  ok(/apiLimiter,\s*otlpAuthGate,\s*express\.raw\(/.test(otlp), "OTLP: otlpAuthGate sits before express.raw / express.json");
  ok(otlp.indexOf("decodeOtlpLogs(body)") > 0 && !/const otlpAuth = await resolveIngestAuth\(req\);[\s\S]*decodeOtlpLogs/.test(otlp.slice(otlp.indexOf("async (req: any, res)"))), "…and the handler no longer authenticates after decoding");

  console.log("\n=== 4. playbook step and secret-encryption budget ===");
  const se = await import("../server/soarEngine");
  const mk = (n: number, secrets: Record<string, string>) => Array.from({ length: n }, (_, i) => ({ name: `s${i}`, actionType: "webhook", actionConfig: { ...secrets } }));
  ok(se.playbookStepsBudgetProblem(mk(10, { apiKey: "k" })) === null, "10 steps with one secret each: allowed");
  ok(/too many steps/.test(se.playbookStepsBudgetProblem(mk(se.MAX_PLAYBOOK_STEPS + 1, {})) ?? ""), `${se.MAX_PLAYBOOK_STEPS + 1} steps: refused`);
  ok(/too many secret fields/.test(se.playbookStepsBudgetProblem(mk(40, { apiKey: "a", token: "b", password: "c" })) ?? ""), "40 steps × 3 secrets = 120 scrypts: refused before any runs");
  ok(se.playbookStepsBudgetProblem(mk(40, { apiKey: "a", token: "b" })) === null, "40 × 2 = 80: allowed");
  ok(se.countActionConfigSecrets(mk(1, { apiKey: "x", headers: undefined as any })) === 1, "counting ignores non-secret keys");
  ok(se.countActionConfigSecrets([{ actionConfig: { headers: { Authorization: "Bearer x", "X-Trace": "y" } } }]) === 1, "sensitive headers count, plain ones do not");
  ok(se.playbookStepsBudgetProblem(undefined) === null && /must be an array/.test(se.playbookStepsBudgetProblem("x") ?? ""), "absent steps pass, a non-array is refused");
  ok(/playbookStepsBudgetProblem\(stepsData\)/.test(routeBlock(rt, 'app.post("/api/soar/playbooks/import"')), "import route applies the budget before encrypting");
  ok(/playbookStepsBudgetProblem\(req\.body\?\.steps\)/.test(routeBlock(rt, 'app.post("/api/soar/playbooks", ')), "create route applies the budget before parsing/encrypting");

  console.log("\n=== 5. tenant custom CSS bounds ===");
  const css = await import("../server/brandingCss");
  ok(css.customCssProblem(".brand { color: #123; } .x{background:#fff}") === null, "ordinary CSS is accepted");
  ok(css.customCssProblem("") === null && css.customCssProblem(undefined) === null, "empty/absent is accepted");
  ok(/url\(\)/.test(css.customCssProblem('input[value^="a"]{background:url(https://evil/a)}') ?? ""), "url() is refused (attribute exfiltration)");
  ok(/@import/.test(css.customCssProblem("@import 'https://evil/x.css';") ?? ""), "@import is refused");
  ok(/url\(\)/.test(css.customCssProblem("a{background:u/**/rl(x)}") ?? ""), "a comment-split url() is still refused");
  ok(/url\(\)/.test(css.customCssProblem("a{background:\\75 rl(x)}") ?? ""), "a hex-escaped url() is still refused");
  ok(/exceeds/.test(css.customCssProblem("a{}".repeat(30000)) ?? ""), "a stylesheet over 64 KB is refused");
  ok(/customCssProblem\(\(brandingFields as any\)\.customCss\)/.test(routeBlock(rt, 'app.post("/api/branding"')), "the branding route applies it");

  console.log("\n=== 6. forensic PII redaction has a depth cap ===");
  const fx = await import("../server/forensicExporter");
  let deep: any = "leaf"; for (let i = 0; i < 5000; i++) deep = { k: [deep] };
  let threw = false, out: any; try { out = fx.redactPii(deep); } catch { threw = true; }
  ok(!threw, "a 10,000-level nested payload does not throw a RangeError");
  ok(JSON.stringify(out).includes("[REDACTED:depth]"), "…and is truncated with a marker instead");

  console.log("\n=== 7. platform-global AI model test is superadmin-only ===");
  const ps = read("server/routes/productionSiem.ts");
  const seg = ps.slice(ps.indexOf("/ai-models/:id/test"), ps.indexOf("/ai-models/:id/test") + 2500);
  ok(/model\.tenantId == null \? !isSuperAdmin : model\.tenantId !== tenantId/.test(seg), "a NULL-tenant model's test route requires superadmin");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
  console.log("✅ ingest and admin surfaces are bounded and authenticate before they buffer.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
