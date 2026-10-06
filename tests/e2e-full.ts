/**
 * Full end-to-end feature exercise. Boots dist/index.js against a fresh DB,
 * stands up an OpenAI-compatible mock AI, then drives the whole product like a
 * user and records status + latency per call, continuing through failures so
 * the run yields a full defect + performance report.
 *
 * Usage: DATABASE_URL=... npx tsx tests/e2e-full.ts
 */
import { spawn, ChildProcess } from "child_process";
import http from "http";
import crypto from "crypto";

const PORT = 5099, AI_PORT = 5098;
const BASE = `http://127.0.0.1:${PORT}`;

type Res = { method: string; path: string; status: number; ms: number; ok: boolean; detail?: string };
const results: Res[] = [];
let cookie = "";

async function api(method: string, path: string, body?: any) {
  const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
  if (cookie) headers["cookie"] = cookie;
  const t0 = Date.now();
  let status = 0, json: any = null, text = "";
  try {
    const r = await fetch(`${BASE}${path}`, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    status = r.status;
    const sc = (r.headers as any).getSetCookie?.() ?? [];
    if (sc.length) cookie = sc.map((c: string) => c.split(";")[0]).join("; ");
    text = await r.text();
    try { json = JSON.parse(text); } catch {}
  } catch (e: any) { status = -1; text = e?.message ?? String(e); }
  return { status, json, text, ms: Date.now() - t0 };
}

/** Record a call. allow4xx=true means a 4xx is an acceptable outcome (not a server bug). */
async function step(method: string, path: string, body?: any, allow4xx = false) {
  const r = await api(method, path, body);
  const ok = (r.status >= 200 && r.status < 300) || (allow4xx && r.status >= 400 && r.status < 500);
  results.push({ method, path, status: r.status, ms: r.ms, ok, detail: ok ? undefined : `${r.status} ${(r.json?.message || r.json?.error || r.text || "").toString().slice(0, 160)}` });
  return r;
}
const id = (r: any) => r?.json?.id ?? r?.json?.[0]?.id ?? null;

function startMockAI(): http.Server {
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      const content = JSON.stringify({
        summary: "Mock AI analysis: no critical threats.", threats: [], searchTerms: ["mock"],
        filters: {}, riskLevel: "low", severity: "low", recommendation: "Monitor.", confidence: 0.5,
        mitreTechniques: [], conditions: [], actions: [], remediationSteps: [], recommendedPlaybooks: [],
        name: "Mock Rule", iocs: [], analysis: "mock", findings: [],
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        id: "chatcmpl-mock", object: "chat.completion", created: Math.floor(Date.now() / 1000), model: "mock",
        choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
        usage: { prompt_tokens: 100, completion_tokens: 50, total_tokens: 150 },
      }));
    });
  });
  srv.listen(AI_PORT, "127.0.0.1");
  return srv;
}

async function waitForHealth(ms: number) {
  const s = Date.now();
  while (Date.now() - s < ms) { try { if ((await fetch(`${BASE}/api/health`)).ok) return true; } catch {} await new Promise(r => setTimeout(r, 1000)); }
  return false;
}

async function runFeatures(bootstrapToken: string) {
  // ── Auth & bootstrap (as the first user = superadmin) ──
  await step("POST", "/api/auth/register", { email: "admin@e2e.test", password: "E2ePassw0rd!23", firstName: "E2E", lastName: "Admin", bootstrapToken });
  await step("POST", "/api/auth/login", { email: "admin@e2e.test", password: "E2ePassw0rd!23" });
  await step("GET", "/api/auth/user");
  await step("GET", "/api/health");

  // ── Tenants ──
  const tenant = await step("POST", "/api/tenants", { name: "Acme Corp", domain: "acme.test", slug: "acme", contactEmail: "soc@acme.test" }, true);
  const tenantId = id(tenant);
  await step("GET", "/api/tenants");
  if (tenantId) await step("GET", `/api/tenants/${tenantId}`);
  if (tenantId) await step("PATCH", `/api/tenants/${tenantId}`, { name: "Acme Corporation" }, true);

  // ── Create a tenant-scoped admin and switch to it (the realistic operator) ──
  await step("POST", "/api/users", { email: "tadmin@e2e.test", password: "TAdmin!23456", firstName: "Tenant", lastName: "Admin", role: "admin", tenantId }, true);
  // Create a second analyst too
  const user = await step("POST", "/api/users", { email: "analyst@e2e.test", password: "Analyst!23456", firstName: "An", lastName: "Alyst", role: "analyst", tenantId }, true);
  await step("GET", "/api/users");
  await step("GET", "/api/roles");
  await step("POST", "/api/roles", { name: "soc-analyst", description: "SOC analyst", permissions: ["read"] }, true);
  const userId = id(user);
  if (userId) await step("PATCH", `/api/users/${userId}`, { firstName: "Ana" }, true);
  // switch session to the tenant admin so req.tenantId is a real tenant
  cookie = "";
  await step("POST", "/api/auth/login", { email: "tadmin@e2e.test", password: "TAdmin!23456" });

  // ── Log sources & ingestion ──
  const src = await step("POST", "/api/siem/log-sources", { name: "fw-01", type: "syslog", format: "syslog" }, true);
  await step("GET", "/api/siem/log-sources");
  await step("GET", "/log-sources", undefined, true);
  // direct log ingest (agent endpoint may need token; allow 4xx)
  await step("POST", "/api/agents/logs", { logs: [{ message: "Failed password for root from 10.0.0.9 port 22", source: "fw-01", level: "warn" }] }, true);
  await step("POST", "/api/siem/ingest", { message: "action=blocked src=10.0.0.5 dst=8.8.8.8", source: "fw-01" }, true);

  // ── Search / logs / dashboards ──
  await step("GET", "/api/siem/security-logs?limit=10", undefined, true);
  await step("GET", "/api/siem/dashboard/overview", undefined, true);
  await step("GET", "/api/logs?limit=10", undefined, true);
  await step("POST", "/api/logs/search", { query: "failed", limit: 10 }, true);
  await step("GET", "/api/dashboard/stats", undefined, true);
  await step("GET", "/api/dashboards/top?metric=source&limit=5", undefined, true);

  // ── Detection: correlation/detection rules, IOCs ──
  await step("GET", "/api/correlation-rules", undefined, true);
  await step("POST", "/api/correlation-rules", { name: "Brute force", description: "5 failed logins", ruleType: "threshold", severity: "high", conditions: [{ field: "message", operator: "contains", value: "Failed password" }], threshold: 5, windowMinutes: 5, enabled: true }, true);
  await step("GET", "/api/detection-rules", undefined, true);
  const ioc = await step("POST", "/api/iocs", { value: "evil.example.com", type: "domain", threatLevel: "high", source: "e2e" }, true);
  await step("GET", "/api/iocs?limit=20", undefined, true);
  const iocId = id(ioc);
  if (iocId) await step("GET", `/api/iocs/${iocId}`, undefined, true);

  // ── Offenses / alerts / cases ──
  const offenses = await step("GET", "/api/offenses?limit=20", undefined, true);
  await step("GET", "/api/alerts?limit=20", undefined, true);
  const offId = offenses?.json?.[0]?.id ?? offenses?.json?.offenses?.[0]?.id;
  if (offId) {
    await step("GET", `/api/offenses/${offId}`, undefined, true);
    await step("POST", `/api/offenses/${offId}/notes`, { note: "Investigating" }, true);
    await step("PATCH", `/api/offenses/${offId}`, { status: "investigating" }, true);
  }
  const kase = await step("POST", "/api/cases", { title: "Incident 1", description: "e2e case", severity: "medium", priority: "medium" }, true);
  await step("GET", "/api/cases?limit=20", undefined, true);
  const caseId = id(kase);
  if (caseId) await step("GET", `/api/cases/${caseId}`, undefined, true);

  // ── SOAR ──
  await step("GET", "/api/soar/playbooks", undefined, true);
  await step("POST", "/api/soar/playbooks", { name: "Block IP", description: "auto block", trigger: "manual", steps: [{ type: "block_ip", config: {} }], enabled: false }, true);
  await step("GET", "/api/soar/executions", undefined, true);

  // ── UEBA ──
  await step("GET", "/api/ueba/profiles?limit=10", undefined, true);
  await step("GET", "/api/ueba/anomalies?limit=10", undefined, true);
  await step("GET", "/api/ueba/risk-rules", undefined, true);

  // ── Dashboards / saved searches / threat hunts ──
  const dash = await step("POST", "/api/custom-dashboards", { name: "My Dash", layout: [], widgets: [] }, true);
  await step("GET", "/api/custom-dashboards", undefined, true);
  const dashId = id(dash);
  if (dashId) await step("GET", `/api/custom-dashboards/${dashId}`, undefined, true);
  const saved = await step("POST", "/api/saved-searches", { name: "Failed logins", query: "failed password", schedule: null }, true);
  await step("GET", "/api/saved-searches", undefined, true);
  const savedId = id(saved);
  if (savedId) await step("POST", `/api/saved-searches/${savedId}/run`, {}, true);
  const hunt = await step("POST", "/api/threat-hunts", { title: "APT hunt", hypothesis: "lateral movement", status: "active" }, true);
  await step("GET", "/api/threat-hunts", undefined, true);
  await step("POST", "/api/hunts", { name: "ExQL hunt", query: "SELECT * FROM logs LIMIT 5" }, true);
  await step("GET", "/api/hunts", undefined, true);

  // ── AI models + AI features (mock) ──
  const model = await step("POST", "/api/ai-models", { name: "mock-vllm", displayName: "Mock vLLM", modelType: "vllm", endpoint: `http://127.0.0.1:${AI_PORT}/v1`, modelName: "mock", isEnabled: true, priority: 1 }, true);
  await step("GET", "/api/ai-models", undefined, true);
  // AI analyst (drives the mock through the planning/synthesis path)
  await step("POST", "/api/ai-analyst/investigate", { query: "Investigate failed logins from 10.0.0.9" }, true);
  if (offId) await step("POST", "/api/ai/offense-summary", { offenseId: offId, summaryType: "executive" }, true);
  await step("POST", "/api/ai/query", { query: "show me blocked connections" }, true);

  // ── Threat intel / MISP / EDR / integrations / webhooks ──
  await step("GET", "/api/misp-configs", undefined, true);
  await step("POST", "/api/misp-configs", { name: "MISP", url: "https://misp.example.com", apiKey: "k" }, true);
  await step("GET", "/api/edr-collectors", undefined, true);
  await step("POST", "/api/edr-collectors", { name: "CrowdStrike", platform: "crowdstrike", baseUrl: "https://api.crowdstrike.example.com", enabled: false }, true);
  await step("GET", "/api/integrations", undefined, true);
  await step("POST", "/api/integrations", { name: "Slack", provider: "slack", config: { webhookUrl: "https://hooks.slack.example.com/x" } }, true);
  await step("GET", "/api/webhooks", undefined, true);
  await step("GET", "/api/siem/integrations", undefined, true);

  // ── Deception ──
  await step("GET", "/api/deception/honeypots", undefined, true);
  await step("POST", "/api/deception/honeypots", { name: "fake-admin", type: "http", path: "/admin", enabled: true }, true);

  // ── Broad read sweep across remaining feature areas ──
  for (const p of [
    "/api/entity-profiles?limit=10", "/api/supply-chain/risks", "/api/breach-assessments",
    "/api/retention-policies", "/api/storage/stats", "/api/storage-info", "/api/fleet/agents",
    "/api/cluster/nodes", "/api/cluster/status", "/api/system/info", "/api/system-security",
    "/api/performance/metrics", "/api/community/feeds", "/api/ori/instances", "/api/data-export/webhooks",
    "/api/custom-parsers", "/api/data-fields", "/api/soc-metrics/leaderboard", "/api/soc-metrics/me",
    "/api/zero-trust/assessment", "/api/breach-likelihood/history", "/api/threat-intel/feeds",
    "/api/dark-web/findings", "/api/reports/templates", "/api/scheduled-reports", "/api/api-keys",
    "/api/notification-channels", "/api/network-assets", "/api/network-segments", "/api/audit-logs?limit=10",
    "/api/login-events?limit=10", "/api/sso-config", "/api/backups", "/api/asset-risk/scores",
    "/api/causality/paths", "/api/attack-chains", "/api/suppression-rules", "/api/gate-rules",
  ]) await step("GET", p, undefined, true);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  const mock = startMockAI();
  console.log(`Mock AI on :${AI_PORT}. Booting dist/index.js …`);
  const server: ChildProcess = spawn("node", ["dist/index.js"], {
    env: { ...process.env, NODE_ENV: "production", PORT: String(PORT), CLUSTER_WORKERS: "1", WEB_CONCURRENCY: "1", EXSIEM_OFFLINE: "true", COOKIE_SECURE: "false", EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS: "true", SESSION_SECRET: crypto.randomBytes(24).toString("hex"), FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY ?? crypto.randomBytes(32).toString("hex") },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const tail: string[] = [];
  // The whole boot transcript, not just its tail: the first-admin bootstrap
  // token is printed ONCE, at boot, and the seeding that follows would push it
  // out of an 80-chunk window before registration runs.
  let bootLog = "";
  const cap = (b: Buffer) => { const s = b.toString(); tail.push(s); if (tail.length > 80) tail.shift(); if (bootLog.length < 4_000_000) bootLog += s; };
  server.stdout?.on("data", cap); server.stderr?.on("data", cap);
  const shutdown = () => { try { server.kill("SIGTERM"); } catch {} try { mock.close(); } catch {} };
  process.on("exit", shutdown);

  if (!(await waitForHealth(90_000))) { console.error("Server never healthy:\n" + tail.join("")); shutdown(); process.exit(1); }
  // Registering the first admin requires the bootstrap token. The server
  // generates and prints it LAZILY — on the first GET /api/auth/setup-status
  // of a fresh install (what the registration page requests on load) — to
  // console.warn, so it survives NODE_ENV=production's error-only logger.
  // Prime it the way the page does, then read it from the boot transcript
  // (same regex as tests/first-run-journey.mjs; the write can lag the reply).
  await fetch(`${BASE}/api/auth/setup-status`).catch(() => undefined);
  let bootstrapToken: string | undefined;
  for (let i = 0; i < 20 && !bootstrapToken; i++) {
    bootstrapToken = /FIRST-ADMIN BOOTSTRAP TOKEN[^\n]*\n+\s*(\S+)/.exec(bootLog.replace(/\x1b\[[0-9;]*m/g, ""))?.[1];
    if (!bootstrapToken) await new Promise(r => setTimeout(r, 500));
  }
  if (!bootstrapToken) { console.error("No FIRST-ADMIN BOOTSTRAP TOKEN in the server's output — registration cannot proceed:\n" + tail.join("")); shutdown(); process.exit(1); }
  console.log("Healthy. Driving features …\n");
  await runFeatures(bootstrapToken);
  await new Promise(r => setTimeout(r, 1500)); // let async server logs flush
  shutdown();

  const fails = results.filter(r => !r.ok);
  const slow = [...results].sort((a, b) => b.ms - a.ms).slice(0, 15);
  console.log("\n══════════════════════════════════════════════════════");
  console.log(`  E2E: ${results.length - fails.length}/${results.length} passed, ${fails.length} failed`);
  console.log("══════════════════════════════════════════════════════");
  if (fails.length) { console.log("\nFAILURES (5xx or unexpected):"); for (const f of fails) console.log(`  ✗ ${f.method} ${f.path}  —  ${f.detail}`); }
  console.log("\nSLOWEST 15:"); for (const s of slow) console.log(`  ${String(s.ms).padStart(6)}ms  ${s.method} ${s.path}`);
  const errLines = tail.join("").split("\n").filter(l => /\berror\b|unhandled|ECONN|TypeError|is not a function|cannot read/i.test(l)).slice(-25);
  if (errLines.length) { console.log("\nRECENT SERVER ERROR LINES:"); errLines.forEach(l => console.log("  " + l.replace(/\s+/g, " ").slice(0, 200))); }
  process.exit(fails.length > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
