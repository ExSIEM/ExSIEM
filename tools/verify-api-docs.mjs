/**
 * API documentation verification harness — asserts that docs/API.md and the
 * generated docs/openapi-spec.yaml match what the server actually serves.
 *
 * 1. Registers the first admin (or logs in with ADMIN_EMAIL/ADMIN_PASSWORD).
 * 2. Pulls GET /api/meta/routes (live ground truth) and diffs it against
 *    docs/openapi-spec.yaml — fails on undocumented or phantom routes.
 * 3. Exercises ~150 documented endpoints and asserts the documented status
 *    codes and response shapes.
 *
 * Usage: start the server, then from the repo root:
 *   node tools/verify-api-docs.mjs
 * Env: BASE (default http://127.0.0.1:5000), ADMIN_EMAIL, ADMIN_PASSWORD,
 *      SCRATCH (dir for route-diff.json / verify-results.json; default cwd).
 * NOTE: creates and mutates real data (alerts, cases, rules…) — run against a
 * disposable instance, never production.
 */
const BASE = process.env.BASE || "http://127.0.0.1:5000";
const SCRATCH = process.env.SCRATCH || ".";
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "admin@test.local";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "Str0ng!Passw0rd42";
const results = [];
let cookie = "";

function record(name, ok, detail = "") {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`);
}

async function req(method, path, { body, headers = {}, raw = false, noCookie = false } = {}) {
  const h = { ...headers };
  if (!noCookie && cookie) h["Cookie"] = cookie;
  if (body !== undefined && !h["Content-Type"]) h["Content-Type"] = "application/json";
  const res = await fetch(BASE + path, {
    method, headers: h,
    body: body === undefined ? undefined : (typeof body === "string" ? body : JSON.stringify(body)),
    redirect: "manual",
  });
  const setCookie = res.headers.get("set-cookie");
  if (setCookie && setCookie.includes("connect.sid")) cookie = setCookie.split(";")[0];
  let data = null, text = "";
  if (!raw) {
    text = await res.text();
    try { data = JSON.parse(text); } catch { data = null; }
  }
  return { status: res.status, data, text, headers: res.headers };
}

// ── helpers for assertions ──────────────────────────────────────────────────
async function expect(name, method, path, opts, wantStatus, checkFn) {
  try {
    const r = await req(method, path, opts);
    const statuses = Array.isArray(wantStatus) ? wantStatus : [wantStatus];
    if (!statuses.includes(r.status)) {
      record(name, false, `status ${r.status}, expected ${statuses.join("/")} :: ${r.text.slice(0, 140)}`);
      return r;
    }
    if (checkFn) {
      const err = checkFn(r);
      if (err) { record(name, false, err); return r; }
    }
    record(name, true);
    return r;
  } catch (e) {
    record(name, false, `threw: ${e.message}`);
    return null;
  }
}

const main = async () => {
  // ── 0. probes (unauthenticated) ──────────────────────────────────────────
  await expect("GET /api/health unauth 200", "GET", "/api/health", { noCookie: true }, 200,
    r => r.data?.status ? null : "no status field");
  await expect("GET /api/liveness unauth 200", "GET", "/api/liveness", { noCookie: true }, 200,
    r => r.data?.status === "alive" ? null : "status!=alive");
  await expect("GET /api/readiness unauth", "GET", "/api/readiness", { noCookie: true }, [200, 503]);
  await expect("GET /api/auth/setup-status", "GET", "/api/auth/setup-status", { noCookie: true }, 200,
    r => typeof r.data?.firstInstall === "boolean" ? null : "no firstInstall bool");
  await expect("GET /api/setup/status alias", "GET", "/api/setup/status", { noCookie: true }, 200);
  await expect("GET /metrics prometheus text", "GET", "/api/metrics/prometheus", { noCookie: true }, 200,
    r => r.text.includes("exsiem_ingest_dropped_total") ? null : "missing SLO series");
  await expect("GET /api/push/vapid-public-key unauth", "GET", "/api/push/vapid-public-key", { noCookie: true }, 200);

  // ── 1. auth bootstrap ────────────────────────────────────────────────────
  await expect("unauth /api/auth/user -> 401", "GET", "/api/auth/user", { noCookie: true }, 401);
  const reg = await expect("POST /api/auth/register (bootstrap)", "POST", "/api/auth/register",
    { body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD, firstName: "Doc", lastName: "Tester" }, noCookie: true },
    [200, 201, 403]);
  const login = await expect("POST /api/auth/login shape", "POST", "/api/auth/login",
    { body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD }, noCookie: true }, 200,
    r => (r.data?.success === true && r.data?.user?.id && r.data?.user?.role) ? null : `body: ${JSON.stringify(r.data).slice(0, 120)}`);
  await expect("POST register again -> 403", "POST", "/api/auth/register",
    { body: { email: "x@x.io", password: "Str0ng!Passw0rd42", firstName: "a", lastName: "b" }, noCookie: true }, 403);
  await expect("GET /api/auth/user with session", "GET", "/api/auth/user", {}, 200,
    r => r.data?.email === ADMIN_EMAIL ? null : "wrong user");
  await expect("GET /api/auth/me alias", "GET", "/api/auth/me", {}, 200);
  await expect("bad login -> 401", "POST", "/api/auth/login",
    { body: { email: ADMIN_EMAIL, password: "wrong" }, noCookie: true }, [400, 401]);

  // ── 2. live route inventory vs OpenAPI spec ─────────────────────────────
  const inv = await req("GET", "/api/meta/routes");
  if (inv.status !== 200 || !inv.data?.routes) {
    record("GET /api/meta/routes (admin)", false, `status ${inv.status}`);
  } else {
    record("GET /api/meta/routes (admin)", true, `${inv.data.count} live routes`);
    const fs = await import("fs");
    const yaml = fs.readFileSync("docs/openapi-spec.yaml", "utf8");
    // Parse documented (method,path) pairs from the spec: path keys are unindented
    // under paths:, methods are 4-space keys.
    const documented = new Set();
    let curPath = null, inPaths = false;
    for (const line of yaml.split("\n")) {
      if (/^paths:/.test(line)) { inPaths = true; continue; }
      if (inPaths && /^[a-zA-Z]/.test(line)) inPaths = false;
      if (!inPaths) continue;
      const pm = line.match(/^  (\/[^\s:]*):/);
      if (pm) { curPath = pm[1].replace(/\{([^}]+)\}/g, ":$1"); continue; }
      const mm = line.match(/^    (get|post|put|patch|delete):/);
      if (mm && curPath) documented.add(`${mm[1].toUpperCase()} ${curPath}`);
    }
    const live = new Set(inv.data.routes.filter(r => r.path.startsWith("/api")).map(r => `${r.method} ${r.path}`));
    const missingFromDocs = [...live].filter(k => !documented.has(k)).sort();
    const CONDITIONAL = new Set(["GET /api/login", "GET /api/callback", "GET /api/logout"]); // registered only when OIDC SSO is configured
    const phantom = [...documented].filter(k => !live.has(k) && !CONDITIONAL.has(k)).sort();
    record("live routes all documented", missingFromDocs.length === 0,
      missingFromDocs.length ? `${missingFromDocs.length} missing, e.g. ${missingFromDocs.slice(0, 8).join(" | ")}` : `${live.size} live ⊆ ${documented.size} documented`);
    record("no phantom documented routes", phantom.length === 0,
      phantom.length ? `${phantom.length} documented-but-not-served, e.g. ${phantom.slice(0, 8).join(" | ")}` : "");
    fs.writeFileSync(SCRATCH + "/route-diff.json", JSON.stringify({ missingFromDocs, phantom, liveCount: live.size, docCount: documented.size }, null, 2));
  }

  // ── 3. log ingestion ─────────────────────────────────────────────────────
  // agent token: create a log source agent first
  const agent = await expect("POST /api/agents (create, 201)", "POST", "/api/agents",
    { body: { name: "doc-verify-agent-" + Date.now(), type: "fluent-bit", description: "doc verification" } }, 201,
    r => /^exs_[0-9a-f]{64}$/.test(r.data?.apiKey || '') ? null : `apiKey: ${String(r.data?.apiKey).slice(0, 20)}`);
  const agentToken = agent?.data?.token || agent?.data?.apiKey;
  if (agentToken) {
    await expect("endpoint-agent key rejected on /api/logs/ingest (separate token system)", "POST", "/api/logs/ingest",
      { body: [{ message: "x" }], headers: { Authorization: `Bearer ${agentToken}` }, noCookie: true }, 401);
    await expect("POST /api/logs/ingest no auth -> 401", "POST", "/api/logs/ingest",
      { body: [{ message: "x" }], noCookie: true }, 401);
    await expect("HEC rejects endpoint-agent key (401)", "POST", "/api/hec/services/collector/event",
      { body: { event: "x" }, headers: { Authorization: `Splunk ${agentToken}` }, noCookie: true }, 401);
    await expect("HEC health", "GET", "/api/hec/services/collector/health", { noCookie: true }, [200, 400]);
  }

  // ── 4. API keys ──────────────────────────────────────────────────────────
  const key = await expect("POST /api/api-keys shape (key shown once)", "POST", "/api/api-keys",
    { body: { name: "doc-verify-key-" + Date.now(), scopes: ["write:logs"] } }, [200, 201],
    r => { const k = r.data?.key || r.data?.rawKey; return k && /^exsiem_[0-9a-f]{64}$/.test(k) ? null : `key format: ${String(k).slice(0, 24)}`; });
  const apiKey = key?.data?.key || key?.data?.rawKey;
  if (apiKey) {
    await expect("ingest with X-API-Key write:logs", "POST", "/api/logs/ingest",
      { body: [{ message: "api key ingest", level: "info", source: "doc-verify" }], headers: { "X-API-Key": apiKey }, noCookie: true },
      [200, 201]);
    await expect("scoped key denied on unrelated read (403 insufficient_scope)", "GET", "/api/siem/logs",
      { headers: { "X-API-Key": apiKey }, noCookie: true }, [401, 403]);
    await expect("HEC event with API key (Splunk header)", "POST", "/api/hec/services/collector/event",
      { body: { event: "doc verify hec", sourcetype: "test" }, headers: { Authorization: `Splunk ${apiKey}` }, noCookie: true },
      200, r => r.data?.code !== undefined ? null : "no Splunk envelope");
    await expect("ingest response shape (accepted/processed)", "POST", "/api/logs/ingest",
      { body: [{ message: "shape check", level: "info", source: "doc-verify" }], headers: { "X-API-Key": apiKey }, noCookie: true },
      [200, 201], r => (typeof (r.data?.accepted ?? r.data?.processed) === "number") ? null : `body: ${JSON.stringify(r.data).slice(0, 160)}`);
    await expect("GET /api/api-keys/scopes catalog", "GET", "/api/api-keys/scopes", {}, 200,
      r => (Array.isArray(r.data) ? r.data : r.data?.scopes)?.length > 10 ? null : "catalog too small");
  }
  await expect("GET /api/api-keys list", "GET", "/api/api-keys", {}, 200);

  // ── 5. search & ExQL ─────────────────────────────────────────────────────
  await expect("GET /api/exql/syntax", "GET", "/api/exql/syntax", {}, 200,
    r => (r.data?.pipes || r.data?.examples) ? null : "no pipes/examples");
  await expect("POST /api/exql/execute shape", "POST", "/api/exql/execute",
    { body: { query: "logs | head 5" } }, 200,
    r => ("success" in (r.data || {}) && "rows" in (r.data || {})) ? null : `keys: ${Object.keys(r.data || {}).slice(0, 8)}`);
  await expect("POST /api/exql/execute no query -> 400", "POST", "/api/exql/execute", { body: {} }, 400);
  await expect("POST /api/logs/exql alias", "POST", "/api/logs/exql", { body: { query: "logs | head 1" } }, 200);
  await expect("POST /api/logs/search 307 redirect", "POST", "/api/logs/search", { body: { query: "test" }, raw: true }, 307);

  // saved searches
  const ss = await expect("POST /api/saved-searches 201", "POST", "/api/saved-searches",
    { body: { name: "doc-verify-search-" + Date.now(), query: "logs | head 3" } }, 201);
  if (ss?.data?.id) {
    await expect("POST /api/saved-searches/:id/run", "POST", `/api/saved-searches/${ss.data.id}/run`, {}, 200,
      r => r.data?.result ? null : "no result field");
    await expect("GET /api/saved-searches/:id/cached", "GET", `/api/saved-searches/${ss.data.id}/cached`, {}, 200,
      r => "cached" in (r.data || {}) ? null : "no cached field");
    await expect("DELETE /api/saved-searches/:id", "DELETE", `/api/saved-searches/${ss.data.id}`, {}, 200);
  }
  await expect("POST saved-search no name -> 400", "POST", "/api/saved-searches", { body: { query: "x" } }, 400);

  // ── 6. siem: logs, alerts, correlation rules ────────────────────────────
  await expect("GET /api/siem/logs paginated shape", "GET", "/api/siem/logs?limit=5", {}, 200,
    r => (r.data?.logs && "total" in r.data && "totalPages" in r.data) ? null : `keys: ${Object.keys(r.data || {})}`);
  await expect("GET /api/siem/log-sources", "GET", "/api/siem/log-sources", {}, 200);
  const alert = await expect("POST /api/siem/alerts (severity+category required)", "POST", "/api/siem/alerts",
    { body: { title: "Doc verify alert", severity: "high", category: "intrusion", description: "test" } }, [200, 201]);
  await expect("POST alert missing category -> 400", "POST", "/api/siem/alerts",
    { body: { title: "x", severity: "high" } }, 400);
  const alertsList = await expect("GET /api/siem/alerts bare array + X-Total-Count", "GET", "/api/siem/alerts?limit=10", {}, 200,
    r => Array.isArray(r.data) && r.headers.get("x-total-count") !== null ? null : `array=${Array.isArray(r.data)} xtc=${r.headers.get("x-total-count")}`);
  const alertId = alert?.data?.id;
  if (alertId) {
    await expect("POST /api/siem/alerts/:id/acknowledge", "POST", `/api/siem/alerts/${alertId}/acknowledge`, {}, 200);
    await expect("acknowledge again -> 400 (already ack'd)", "POST", `/api/siem/alerts/${alertId}/acknowledge`, {}, 400);
    await expect("resolve without notes -> 400", "POST", `/api/siem/alerts/${alertId}/resolve`, { body: {} }, 400);
    await expect("resolve with resolution", "POST", `/api/siem/alerts/${alertId}/resolve`,
      { body: { resolution: "verified during doc test" } }, 200);
  }
  await expect("GET /api/alerts alias works", "GET", "/api/alerts?limit=2", {}, 200);
  // correlation rules
  const rule = await expect("POST /api/siem/correlation-rules", "POST", "/api/siem/correlation-rules",
    { body: { name: "doc-verify-rule-" + Date.now(), ruleType: "threshold", severity: "medium", conditions: [{ field: "category", operator: "equals", value: "auth" }], timeWindow: 300, threshold: 5 } }, [200, 201]);
  await expect("GET /api/siem/correlation-rules envelope", "GET", "/api/siem/correlation-rules?limit=5", {}, 200,
    r => (r.data?.rules && "total" in r.data) ? null : `keys: ${Object.keys(r.data || {})}`);
  if (rule?.data?.id) await expect("DELETE correlation rule", "DELETE", `/api/siem/correlation-rules/${rule.data.id}`, {}, [200, 204]);
  await expect("regex ReDoS condition rejected 400", "POST", "/api/siem/correlation-rules",
    { body: { name: "redos", conditions: [{ field: "message", operator: "regex", value: "(a+)+$" }] } }, 400);

  // ── 7. offenses & cases ─────────────────────────────────────────────────
  const off = await expect("POST /api/offenses", "POST", "/api/offenses",
    { body: { title: "Doc verify offense", description: "test", severity: "high", status: "open", sourceIp: "10.9.9.9" } }, [200, 201]);
  await expect("GET /api/offenses bare array + X-Total-Count", "GET", "/api/offenses?limit=5", {}, 200,
    r => Array.isArray(r.data) && r.headers.get("x-total-count") !== null ? null : "shape mismatch");
  const offId = off?.data?.id;
  if (offId) {
    await expect("POST offense note", "POST", `/api/offenses/${offId}/notes`,
      { body: { content: "doc verify note", noteType: "investigation" } }, 201,
      r => r.data?.title === "Investigation Update" ? null : `title: ${r.data?.title}`);
    await expect("POST offense artifact", "POST", "/api/offense-artifacts",
      { body: { offenseId: offId, value: "10.9.9.9", artifactType: "ip_address" } }, 201);
    await expect("artifact missing value -> 400", "POST", "/api/offense-artifacts", { body: { offenseId: offId } }, 400);
  }
  // cases
  const kase = await expect("POST /api/cases 201 (status forced open)", "POST", "/api/cases",
    { body: { title: "Doc verify case", priority: "medium" } }, 201,
    r => r.data?.status === "open" ? null : `status: ${r.data?.status}`);
  await expect("POST case no title -> 400", "POST", "/api/cases", { body: {} }, 400);
  await expect("GET /api/cases X-Total-Count", "GET", "/api/cases?limit=5", {}, 200,
    r => r.headers.get("x-total-count") !== null ? null : "no X-Total-Count");
  await expect("GET /api/cases/stats/summary shape", "GET", "/api/cases/stats/summary", {}, 200,
    r => (r.data?.byStatus && r.data?.byPriority) ? null : "missing byStatus/byPriority");
  const caseId = kase?.data?.id;
  if (caseId) {
    await expect("POST case activity", "POST", `/api/cases/${caseId}/activities`, { body: { content: "note" } }, 201);
    await expect("activity no content -> 400", "POST", `/api/cases/${caseId}/activities`, { body: {} }, 400);
    await expect("POST case evidence (title required)", "POST", `/api/cases/${caseId}/evidence`,
      { body: { title: "evidence 1", evidenceType: "note" } }, 201);
    await expect("PATCH case invalid status -> 400", "PATCH", `/api/cases/${caseId}`, { body: { status: "bogus" } }, 400);
    await expect("DELETE case (admin, restorable)", "DELETE", `/api/cases/${caseId}`, {}, 200,
      r => r.data?.restorable === true ? null : "not marked restorable");
    await expect("POST case restore", "POST", `/api/cases/${caseId}/restore`, {}, 200);
  }

  // ── 8. detection ────────────────────────────────────────────────────────
  await expect("GET /api/detection-rules", "GET", "/api/detection-rules", {}, 200);
  const dr = await expect("POST /api/detection-rules 201", "POST", "/api/detection-rules",
    { body: { name: "doc-verify-detection", conditions: [] } }, 201);
  if (dr?.data?.id) {
    await expect("backtest days clamp", "POST", `/api/detection-rules/${dr.data.id}/backtest`, { body: { days: 7 } }, 200,
      r => "wouldHaveFired" in (r.data || {}) ? null : `keys: ${Object.keys(r.data || {}).slice(0, 8)}`);
    await expect("DELETE detection rule", "DELETE", `/api/detection-rules/${dr.data.id}`, {}, 200);
  }
  await expect("GET /api/detection-content/catalog", "GET", "/api/detection-content/catalog", {}, 200,
    r => Array.isArray(r.data) ? null : "not an array");
  await expect("GET /api/gate-rules", "GET", "/api/gate-rules", {}, 200);
  await expect("POST gate rule bad pattern -> 400", "POST", "/api/gate-rules",
    { body: { name: "redos-gate", type: "drop", pattern: "(a+)+$" } }, 400);
  await expect("GET /api/mitre-coverage shape", "GET", "/api/mitre-coverage", {}, 200,
    r => (r.data?.tactics && r.data?.summary) ? null : "no tactics/summary");
  await expect("GET /api/custom-parsers", "GET", "/api/custom-parsers", {}, 200);
  await expect("parser test >20 lines -> 400", "POST", "/api/custom-parsers/test",
    { body: { config: { detectRegex: "x", fieldRules: [] }, sampleLines: Array(21).fill("x") } }, 400);

  // ── 9. hunting / analytics ──────────────────────────────────────────────
  const th = await expect("POST /api/threat-hunts (title req, status draft)", "POST", "/api/threat-hunts",
    { body: { title: "doc verify hunt" } }, 201, r => r.data?.status === "draft" ? null : `status: ${r.data?.status}`);
  await expect("threat-hunt no title -> 400", "POST", "/api/threat-hunts", { body: {} }, 400);
  if (th?.data?.id) await expect("DELETE threat hunt 204", "DELETE", `/api/threat-hunts/${th.data.id}`, {}, 204);
  const hunt = await expect("POST /api/hunts (saved ExQL)", "POST", "/api/hunts",
    { body: { name: "doc-hunt-" + Date.now(), query: "logs | head 2" } }, 201);
  if (hunt?.data?.id) {
    await expect("POST /api/hunts/:id/run shape", "POST", `/api/hunts/${hunt.data.id}/run`, {}, 200,
      r => "resultCount" in (r.data || {}) ? null : "no resultCount");
    await expect("DELETE hunt 204", "DELETE", `/api/hunts/${hunt.data.id}`, {}, 204);
  }
  await expect("GET /api/deception/stats (admin ok)", "GET", "/api/deception/stats", {}, 200);
  await expect("GET /api/zero-trust/assessment", "GET", "/api/zero-trust/assessment", {}, 200);
  await expect("GET /api/supply-chain/stats", "GET", "/api/supply-chain/stats", {}, 200);
  await expect("GET /api/purple-team/scenarios", "GET", "/api/purple-team/scenarios", {}, 200,
    r => r.data?.scenarios ? null : "no scenarios key");
  await expect("GET /api/breach-likelihood (404 until computed ok)", "GET", "/api/breach-likelihood", {}, [200, 404]);
  await expect("GET /api/attack-chains", "GET", "/api/attack-chains", {}, 200,
    r => "chains" in (r.data || {}) ? null : "no chains key");
  await expect("GET /api/soc-metrics/me", "GET", "/api/soc-metrics/me", {}, 200,
    r => (r.data?.metrics && r.data?.rankInfo) ? null : "missing metrics/rankInfo");

  // ── 10. SOAR ────────────────────────────────────────────────────────────
  const pb = await expect("POST /api/soar/playbooks", "POST", "/api/soar/playbooks",
    { body: { name: "doc-verify-playbook-" + Date.now(), triggerType: "manual" } }, 201);
  await expect("run_script step non-superadmin allowed? (admin passes)", "POST", "/api/soar/playbooks",
    { body: { name: "doc-script-pb-" + Date.now(), steps: [{ name: "s", actionType: "run_script" }] } }, [201, 403]);
  await expect("GET /api/soar/metrics shape", "GET", "/api/soar/metrics", {}, 200,
    r => "totalPlaybooks" in (r.data || {}) ? null : "no totalPlaybooks");
  await expect("soar execute bad actionType -> 400", "POST", "/api/soar/execute",
    { body: { actionType: "nuke_everything", target: "1.2.3.4" } }, 400);
  await expect("soar execute no target -> 400", "POST", "/api/soar/execute",
    { body: { actionType: "block_ip" } }, 400);
  if (pb?.data?.id) {
    await expect("POST playbook test (dry run)", "POST", `/api/soar/playbooks/${pb.data.id}/test`, { body: {} }, 200,
      r => r.data?.dryRun === true ? null : "dryRun!=true");
    await expect("DELETE playbook", "DELETE", `/api/soar/playbooks/${pb.data.id}`, {}, [200, 204]);
  }
  await expect("response block-ip no ip -> 400", "POST", "/api/response/block-ip", { body: {} }, 400);
  await expect("response block-ip enforced-or-502", "POST", "/api/response/block-ip",
    { body: { ip: "203.0.113.99", reason: "doc verify" } }, [200, 502],
    r => "enforced" in (r.data || {}) ? null : "no enforced field");

  // ── 11. threat intel, ueba, entities ────────────────────────────────────
  const ioc = await expect("POST /api/iocs", "POST", "/api/iocs",
    { body: { value: "198.51.100." + (Date.now() % 250), type: "ip", severity: "high", description: "doc verify" } }, [200, 201]);
  await expect("GET /api/iocs", "GET", "/api/iocs?limit=5", {}, 200);
  if (ioc?.data?.id) await expect("DELETE ioc", "DELETE", `/api/iocs/${ioc.data.id}`, {}, [200, 204]);
  await expect("GET /api/misp-configs", "GET", "/api/misp-configs", {}, 200);
  await expect("GET /api/ueba/anomalies", "GET", "/api/ueba/anomalies", {}, 200);
  await expect("GET /api/enrich/ip/:ip", "GET", "/api/enrich/ip/8.8.8.8", {}, 200,
    r => r.data?.ip === "8.8.8.8" ? null : "no ip echo");
  await expect("enrich invalid ip -> 400", "GET", "/api/enrich/ip/not-an-ip", {}, 400);
  await expect("GET /api/community/stats", "GET", "/api/community/stats", {}, 200);
  await expect("GET /api/dark-web-mentions", "GET", "/api/dark-web-mentions", {}, 200);

  // ── 12. agents & fleet (operator) ───────────────────────────────────────
  await expect("GET /api/agents list + X-Total-Count", "GET", "/api/agents?limit=5", {}, 200,
    r => r.headers.get("x-total-count") !== null ? null : "no X-Total-Count");
  await expect("GET /api/agents/summary", "GET", "/api/agents/summary", {}, 200);
  await expect("GET /api/agent-version", "GET", "/api/agent-version", {}, 200,
    r => r.data?.version ? null : "no version");
  await expect("GET /api/fleet/health (admin)", "GET", "/api/fleet/health", {}, 200,
    r => (r.data?.counts && r.data?.agents) ? null : "no counts/agents");
  await expect("GET /api/agent-groups", "GET", "/api/agent-groups", {}, 200);
  await expect("GET /api/edr-collectors", "GET", "/api/edr-collectors", {}, 200);
  await expect("EDR SSRF guard: private baseUrl -> 400", "POST", "/api/edr-collectors",
    { body: { name: "x", platform: "crowdstrike", baseUrl: "http://169.254.169.254/latest" } }, 400);

  // machine endpoints with agent token
  if (agentToken) {
    const mh = { Authorization: `Bearer ${agentToken}` };
    await expect("POST /api/agents/heartbeat (machine)", "POST", "/api/agents/heartbeat",
      { body: { queueDepth: 0 }, headers: mh, noCookie: true }, 200, r => r.data?.message === "ok" ? null : `msg: ${r.data?.message}`);
    await expect("GET /api/agents/config (machine)", "GET", "/api/agents/config",
      { headers: mh, noCookie: true }, 200, r => "config" in (r.data || {}) ? null : "no config key");
    await expect("GET /api/agents/threat-rules (machine)", "GET", "/api/agents/threat-rules",
      { headers: mh, noCookie: true }, 200, r => "hashes" in (r.data || {}) ? null : "no hashes key");
    await expect("POST /api/agents/logs 201 shape", "POST", "/api/agents/logs",
      { body: [{ message: "agent machine ingest", level: "info" }], headers: mh, noCookie: true }, 201,
      r => "accepted" in (r.data || {}) ? null : "no accepted");
    await expect("agents/logs unauth 401", "POST", "/api/agents/logs", { body: [{ message: "x" }], noCookie: true }, 401);
    await expect("GET /api/agents/actions/pending (machine)", "GET", "/api/agents/actions/pending",
      { headers: mh, noCookie: true }, 200, r => "actions" in (r.data || {}) ? null : "no actions key");
  }

  // ── 13. platform admin ─────────────────────────────────────────────────
  await expect("GET /api/data-export/webhooks", "GET", "/api/data-export/webhooks", {}, 200,
    r => "webhooks" in (r.data || {}) ? null : "no webhooks envelope");
  await expect("export webhook SSRF -> 400", "POST", "/api/data-export/webhooks",
    { body: { name: "x", url: "http://127.0.0.1:9999/x" } }, 400);
  await expect("GET /api/data-export/hec/config null-when-unset", "GET", "/api/data-export/hec/config", {}, 200,
    r => "config" in (r.data || {}) ? null : "no config key");
  await expect("GET /api/storage/config", "GET", "/api/storage/config", {}, 200);
  await expect("GET /api/storage/usage shape", "GET", "/api/storage/usage", {}, 200,
    r => "totalSize" in (r.data || {}) ? null : "no totalSize");
  await expect("GET /api/retention-policies", "GET", "/api/retention-policies", {}, 200);
  await expect("GET /api/clickhouse/status degrades", "GET", "/api/clickhouse/status", {}, 200,
    r => "enabled" in (r.data || {}) ? null : "no enabled key");
  await expect("GET /api/backups", "GET", "/api/backups", {}, 200);
  await expect("GET /api/storage-info", "GET", "/api/storage-info", {}, 200);
  await expect("GET /api/roles", "GET", "/api/roles", {}, 200);
  await expect("POST role reserved name -> 400", "POST", "/api/roles", { body: { name: "admin" } }, 400);
  await expect("GET /api/tenants (admin)", "GET", "/api/tenants", {}, 200);
  await expect("GET /api/users masked", "GET", "/api/users", {}, 200,
    r => { const u = (Array.isArray(r.data) ? r.data : r.data?.users || [])[0]; return u && !("passwordHash" in u && u.passwordHash) ? null : "passwordHash leaked or no users"; });
  await expect("GET /api/license/status", "GET", "/api/license/status", {}, 200,
    r => r.data?.edition === "community" ? null : `edition: ${r.data?.edition}`);
  await expect("GET /api/executive/risk-summary", "GET", "/api/executive/risk-summary", {}, 200,
    r => "overallRiskScore" in (r.data || {}) ? null : "no overallRiskScore");
  await expect("GET /api/calculated-roi-metrics nulls-until-configured", "GET", "/api/calculated-roi-metrics", {}, 200,
    r => (r.data && r.data.totalRoiUsd === null) ? null : `totalRoiUsd: ${r.data?.totalRoiUsd}`);
  await expect("GET /api/health/detailed (admin)", "GET", "/api/health/detailed", {}, 200);
  await expect("GET /api/performance/system superadmin-only", "GET", "/api/performance/system", {}, [200, 403]);
  await expect("GET /api/enterprise/observability", "GET", "/api/enterprise/observability", {}, 200,
    r => "batchWriter" in (r.data || {}) ? null : "no batchWriter");
  await expect("GET /api/mobile/quick-stats", "GET", "/api/mobile/quick-stats", {}, 200);
  await expect("GET /api/netflow/stats", "GET", "/api/netflow/stats", {}, 200);
  await expect("GET /api/federated/instances", "GET", "/api/federated/instances", {}, 200);
  await expect("GET /api/sso-configs (admin)", "GET", "/api/sso-configs", {}, 200);
  await expect("GET /api/ais/identities", "GET", "/api/ais/identities", {}, 200);
  await expect("GET /api/ais/pubkey", "GET", "/api/ais/pubkey", {}, 200);
  await expect("GET /api/detection-coverage/telemetry", "GET", "/api/detection-coverage/telemetry", {}, 200);
  await expect("GET /api/azure-collectors", "GET", "/api/azure-collectors", {}, 200);
  await expect("GET /api/cloudtrail-collectors", "GET", "/api/cloudtrail-collectors", {}, 200);
  await expect("GET /api/firewall-connectors", "GET", "/api/firewall-connectors", {}, 200);
  await expect("GET /api/file-watch-sources", "GET", "/api/file-watch-sources", {}, 200);

  // MFA flow (documented endpoints exist)
  await expect("POST /api/auth/mfa-generate", "POST", "/api/auth/mfa-generate", { body: {} }, 200,
    r => (r.data?.secret || r.data?.otpauthUrl || r.data?.qrCode) ? null : `keys: ${Object.keys(r.data || {})}`);
  await expect("POST /api/auth/mfa-enable bad code -> 400", "POST", "/api/auth/mfa-enable", { body: { code: "000000" } }, 400);
  await expect("alias /api/auth/mfa/setup", "POST", "/api/auth/mfa/setup", { body: {} }, [200, 400]);
  await expect("GET /api/auth/mfa-status", "GET", "/api/auth/mfa-status", {}, 200);

  // errors: unknown id -> 404 with message key
  await expect("404 unknown offense", "GET", "/api/offenses/00000000-0000-0000-0000-000000000000", {}, 404);
  await expect("404 unknown case", "GET", "/api/cases/00000000-0000-0000-0000-000000000000", {}, 404);

  // ── summary ─────────────────────────────────────────────────────────────
  const pass = results.filter(r => r.ok).length, fail = results.length - pass;
  console.log(`\n===== ${pass}/${results.length} passed, ${fail} failed =====`);
  process.exitCode = fail ? 1 : 0;
  const fs = await import("fs");
  fs.writeFileSync(SCRATCH + "/verify-results.json", JSON.stringify(results, null, 2));
};

main().catch(e => { console.error("HARNESS ERROR:", e); process.exit(1); });
