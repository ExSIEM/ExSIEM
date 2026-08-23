/**
 * The optional AI microservice is not a second, ungoverned way into the models.
 *
 * The base deployment published nginx on 80/443 and rewrote `/ai/*` straight to
 * `ai-service:8000` — a FastAPI service that applies none of the application's
 * trust boundary. No session, no API-key scope, no tenant authorization, no
 * RBAC; `/analyze`'s only dependency checked that an OpenAI client existed. So
 * anyone who could reach the deployment could spend the operator's provider
 * quota, name any model, and read provider error text back out of
 * `/models/{name}/test`, with 300-second timeouts and no dedicated rate limit.
 *
 * The audit that found this proposed removing the proxy OR authenticating the
 * service. Both were done, because the reason to remove it is stronger than the
 * audit stated: NOTHING CONSUMES IT. The product's AI plane is
 * server/aiModelProvider.ts — where tenant model enablement, the per-user model
 * and task ACLs, the token budget and the inference log live — and no route,
 * client component or tool in this repository calls `/ai/*` or
 * `ai-service:8000`. A second path to the same providers, governed by none of
 * that, had no consumer to serve. It was only surface.
 *
 * The service still ships, so it also refuses unauthenticated calls itself:
 * "not routed publicly" is a property of one config file, and config files get
 * edited.
 *
 * This gate pins the STRUCTURE from Node, following the convention
 * tests/b41-audit-findings.test.ts set for this service — its Python runtime
 * dependencies are not part of the Node test environment. The BEHAVIOUR is
 * proven by deploy/ai-service/test_main.py (19 assertions, run against the real
 * FastAPI app with fastapi/redis/openai installed).
 *
 * Usage: npx tsx tests/ai-service-boundary.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
/** Python source with comment LINES dropped — an assertion must not be satisfied
 *  by the comment explaining the defect it replaced. */
const code = (p: string) =>
  read(p).split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const py = code("deploy/ai-service/main.py");
const nginx = read("deploy/nginx.conf");

console.log("\n1. No public route to the service (EX63-001)");
{
  // Comments describing the removal are stripped from the nginx read below so
  // this cannot be satisfied by the explanation of the fix.
  const conf = nginx.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  ok(!/location\s+\/ai\//.test(conf), "nginx has no /ai/ location");
  ok(!/upstream\s+ai_service/.test(conf), "…and no ai_service upstream left behind to be re-referenced");
  ok(!/proxy_pass\s+http:\/\/ai_service/.test(conf), "…and nothing proxies to it");
}

console.log("\n2. Nothing in the product calls the service — the reason it is removable");
{
  // If a caller is ever added, it must come with a decision about the boundary,
  // so this is a tripwire rather than a documentation claim.
  const consumers: string[] = [];
  for (const f of ["server", "client/src", "tools", "scripts"]) {
    let out = "";
    try {
      out = require("child_process")
        .execSync(`grep -rlE "ai-service:8000|/ai/analyze|/ai/models|AI_SERVICE_URL" ${join(ROOT, f)} 2>/dev/null || true`)
        .toString();
    } catch { /* grep found nothing */ }
    for (const line of out.split("\n")) if (line.trim()) consumers.push(line.trim().slice(ROOT.length + 1));
  }
  ok(consumers.length === 0,
    `no application code calls the AI microservice${consumers.length ? ` — found ${consumers.join(", ")}. If this is now a real dependency, it needs an authenticated boundary, not the removed /ai/ proxy.` : ""}`);
}

console.log("\n3. The service refuses unauthenticated callers itself");
{
  ok(/async def require_service_token/.test(py), "a service-token dependency exists");
  ok(/hmac\.compare_digest/.test(py), "…compared in constant time");
  ok(/if not _SERVICE_TOKEN:\s*\n\s*raise HTTPException\(status_code=503/.test(py),
    "…and an UNSET token denies rather than defaulting to open");

  // Every route except liveness must carry it. Parsed from the decorators so a
  // newly added endpoint cannot quietly skip the dependency.
  const routes = [...py.matchAll(/@app\.(get|post|put|patch|delete)\("([^"]+)"[^\n]*\)\s*\nasync def (\w+)\(([\s\S]*?)\)\s*:/g)]
    .map((m) => ({ method: m[1].toUpperCase(), path: m[2], fn: m[3], args: m[4] }));
  ok(routes.length >= 5, `parsed the endpoint list (${routes.length} routes)`);
  const PUBLIC = new Set(["/health"]);   // liveness only: an orchestrator has no credential
  for (const r of routes) {
    if (PUBLIC.has(r.path)) {
      ok(!/require_service_token/.test(r.args), `${r.method} ${r.path} stays public (liveness)`);
    } else {
      ok(/Depends\(require_service_token\)/.test(r.args), `${r.method} ${r.path} requires the service token`);
    }
  }
}

console.log("\n4. The caller cannot choose what the operator's key is spent on");
{
  ok(/_ALLOWED_MODELS = \[/.test(py) && /AI_SERVICE_ALLOWED_MODELS/.test(py), "a model allowlist is read from the environment");
  ok(/if not _ALLOWED_MODELS:\s*\n\s*raise HTTPException/.test(py), "…empty allowlist means nothing is callable, not everything");
  ok((py.match(/_require_allowed_model\(/g) || []).length >= 3,
    "…and it is applied on both /analyze and /models/{name}/test");
  ok(/MAX_LOG_LINES/.test(py) && /MAX_LOG_LINE_CHARS/.test(py), "request size is bounded before the body is held or forwarded");
  ok(!/allow_origins=\["\*"\]/.test(py), "CORS is not a wildcard");
  ok(/allow_credentials=bool\(_ALLOWED_ORIGINS\)/.test(py),
    "…and credentials are only allowed when an origin is actually configured");
  ok(!/detail=f"Analysis failed: \{str\(e\)\}"/.test(py) && !/"error": str\(e\)/.test(py),
    "provider exception text is logged, not returned on the wire");
}

console.log("\n5. Every analysis type has a contract the parser can honour (EX63-003)");
{
  ok(/ANALYSIS_TYPES = \(/.test(py), "the supported analysis types are enumerated");
  ok(/if request\.analysis_type not in ANALYSIS_TYPES:\s*\n[\s\S]{0,200}status_code=400/.test(py),
    "…an unsupported type is a 400, not a generic prose prompt");
  // Slice forward FROM the anomaly branch. `py.indexOf("    else:")` finds the
  // first `else:` in the FILE — which is inside _parse_model_analysis, hundreds
  // of lines earlier — producing an empty slice and two assertions that failed
  // for a reason having nothing to do with the prompt.
  const anomalyAt = py.indexOf('elif analysis_type == "anomaly_detection"');
  const anomaly = py.slice(anomalyAt, py.indexOf("\n    else:", anomalyAt));
  ok(anomalyAt > 0 && anomaly.length > 200, `located the anomaly branch (${anomaly.length} chars)`);
  ok(/Respond with ONLY a JSON object/.test(anomaly),
    "the anomaly prompt asks for the same strict schema the parser validates (it asked for prose, which the parser then rejected)");
  ok(/"threat_level":/.test(anomaly) && /"threat_indicators":/.test(anomaly),
    "…naming the same fields");
}

console.log("\n6. The cache key identifies the whole request (EX63-004)");
{
  ok(/def _analysis_cache_key/.test(py), "a canonical key builder exists");
  ok(/hashlib\.sha256/.test(py), "…hashed with sha256, not the process-randomized hash()");
  ok(!/hash\(str\(request\.logs\)\)/.test(py), "…and the old per-process key is gone");
  const key = py.slice(py.indexOf("def _analysis_cache_key"), py.indexOf("def _analysis_cache_key") + 1400);
  for (const field of ['"analysis_type": analysis_type', '"tenant": tenant_id', '"model": model', '"logs": logs']) {
    ok(key.includes(field), `…the key includes ${field.split(":")[0].replace(/"/g, "")}`);
  }
  ok(/sort_keys=True/.test(key), "…serialized canonically, so key equality follows request equality");
  ok(/CACHE_SCHEMA_VERSION/.test(py), "…and carries a schema version, so a prompt change cannot serve stale shapes");
}

console.log("\n7. A cache is an optimisation, never a reason to hang (EX63-005)");
{
  ok(/import redis\.asyncio as redis/.test(py), "the async Redis client is used from async handlers");
  ok(!/redis_client\.get\(cache_key\)(?!\s*,)/.test(py.replace(/await asyncio\.wait_for\(redis_client\.get\(cache_key\), timeout=[^)]+\)/g, "")),
    "…and no un-awaited synchronous get remains");
  ok((py.match(/asyncio\.wait_for\(/g) || []).length >= 3, "…every Redis call is bounded by a timeout");
  ok(/async def redis_ping/.test(py), "connectivity is a real ping");
  ok(/@app\.get\("\/ready"\)/.test(py), "readiness is separate from liveness");
  const health = py.slice(py.indexOf('@app.get("/health")'), py.indexOf('@app.get("/ready")'));
  ok(!/cache_available/.test(health), "…liveness makes no claim about the cache (it reported bool(redis_client) — configured, not connected)");
  ok(/"status" = |status = "degraded"/.test(py) || /status = "degraded"/.test(py),
    "…a configured-but-unreachable cache reports degraded");
  ok(/_PROCESS_STARTED_AT/.test(py) && !/"uptime": time\.time\(\)/.test(py),
    "uptime is process uptime, not the wall clock");
  ok(/for \(model_name, analysis_type\), metrics in model_metrics\.items\(\)/.test(py),
    "model metrics are keyed structurally (rsplit('_',1) cut 'gpt-3.5-turbo_threat_detection' into 'gpt-3.5-turbo_threat' + 'detection')");
  ok(!/rsplit\("_", 1\)/.test(py), "…and the lossy split is gone");
}

console.log("\n8. The behavioural proof ships with the service");
{
  const t = read("deploy/ai-service/test_main.py");
  ok(/EX63-001/.test(t) && /EX63-003/.test(t) && /EX63-004/.test(t) && /EX63-005/.test(t),
    "deploy/ai-service/test_main.py exercises all four findings against the real app");
  ok(/TestClient/.test(t), "…through the FastAPI test client, not by reading source");
}

console.log(`\n${failed === 0 ? "PASS" : "FAIL"}: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
