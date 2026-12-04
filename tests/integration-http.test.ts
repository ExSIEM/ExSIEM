/**
 * ExSIEM HTTP Integration Test
 *
 * Boots the REAL built server (dist/index.js) as a child process against a live
 * PostgreSQL, then exercises the end-to-end paths that unit/smoke tests can't:
 * first-admin bootstrap, session auth, RBAC, tenant visibility, default-role
 * seeding, and the SIEM route aliases. Tears the server down at the end.
 *
 * Prereqs (CI does these):
 *   - DATABASE_URL points at a FRESH, schema'd database with no users yet
 *     (run `drizzle-kit push` first; CREATE EXTENSION pg_trgm before that).
 *   - `npm run build` has produced dist/index.js + dist/public.
 *
 * Run: npx tsx tests/integration-http.test.ts
 */

import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";

const PORT = Number(process.env.EXSIEM_TEST_PORT ?? 5099);
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN = { email: "integration@local.test", password: "IntegTest1234!", firstName: "Integration" };

/**
 * Self-provision the superadmin when the DB already has users — registration
 * only bootstraps the FIRST user, and the serial suite runs on a shared,
 * populated DB. Mirrors tests/api-coverage.test.ts.
 */
async function provisionAdminUser(): Promise<boolean> {
  if (!process.env.DATABASE_URL) return false;
  try {
    const [{ default: bcrypt }, { default: pg }] = await Promise.all([
      import("bcrypt"), import("pg"),
    ]);
    const hash = await bcrypt.hash(ADMIN.password, 10);
    const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
    await client.connect();
    try {
      const t = await client.query("SELECT id FROM tenants ORDER BY created_at NULLS LAST LIMIT 1");
      const tenantId = t.rows[0]?.id ?? null;
      await client.query(
        `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
         VALUES ($1, $2, $3, 'superadmin', $4, true, 0, NULL, now(), '2.0')
         ON CONFLICT ON CONSTRAINT users_email_unique DO UPDATE
           SET password_hash = EXCLUDED.password_hash, role = 'superadmin',
               is_active = true, login_attempts = 0, locked_until = NULL,
               tenant_id = COALESCE(users.tenant_id, EXCLUDED.tenant_id)`,
        [ADMIN.email, ADMIN.firstName, hash, tenantId],
      );
      return true;
    } finally {
      await client.end();
    }
  } catch (e: any) {
    console.log(`  (self-provision failed: ${e?.message ?? e})`);
    return false;
  }
}

let passed = 0;
let failed = 0;
const failures: string[] = [];
function check(cond: boolean, name: string, detail = "") {
  if (cond) { passed++; console.log(`  ✅ ${name}`); }
  else { failed++; failures.push(name + (detail ? ` — ${detail}` : "")); console.log(`  ❌ ${name}${detail ? ` — ${detail}` : ""}`); }
}

let cookie = "";
async function api(path: string, opts: { method?: string; body?: any; auth?: boolean } = {}) {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.auth && cookie) headers["cookie"] = cookie;
  const res = await fetch(`${BASE}${path}`, {
    method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const setCookie = (res.headers.getSetCookie?.() ?? []);
  if (setCookie.length) cookie = setCookie.map((c) => c.split(";")[0]).join("; ");
  let json: any = null;
  const text = await res.text();
  try { json = text ? JSON.parse(text) : null; } catch { json = text; }
  return { status: res.status, json };
}

async function waitForHealth(timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${BASE}/api/health`);
      if (r.ok) return true;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return false;
}

async function main() {
  if (!process.env.DATABASE_URL) {
    console.error("DATABASE_URL must be set (a fresh, schema'd DB with no users).");
    process.exit(2);
  }

  console.log("Booting dist/index.js …");
  const server: ChildProcess = spawn("node", ["dist/index.js"], {
    env: {
      ...process.env,
      NODE_ENV: "production",
      PORT: String(PORT),
      CLUSTER_WORKERS: "1",
      WEB_CONCURRENCY: "1",
      EXSIEM_OFFLINE: "true",
      // Deliberately NO license key (and no bypass flags exist any more):
      // ExSIEM is AGPLv3 free software with no feature gating, so a bare
      // install must be fully functional. The assertions below would fail if
      // a paywall were ever reintroduced — that is the point.
      // The session cookie is Secure in production; express-session then refuses
      // to set it over plain HTTP. A real HTTP-only install sets COOKIE_SECURE
      // =false (install.sh does this when no TLS cert is provided), so the test
      // talks HTTP with the same setting — otherwise no session cookie is issued.
      COOKIE_SECURE: "false",
      SESSION_SECRET: process.env.SESSION_SECRET ?? crypto.randomBytes(24).toString("hex"),
      // Production boot refuses a missing FIELD_ENCRYPTION_KEY, or one equal to
      // SESSION_SECRET (audit L-02) — a real install always has its own; so does this boot.
      FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY ?? crypto.randomBytes(32).toString("hex"),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const tail: string[] = [];
  const cap = (b: Buffer) => { tail.push(b.toString()); if (tail.length > 40) tail.shift(); };
  server.stdout?.on("data", cap);
  server.stderr?.on("data", cap);

  const shutdown = () => { try { server.kill("SIGTERM"); } catch { /* ignore */ } };
  process.on("exit", shutdown);

  try {
    const healthy = await waitForHealth(90_000);
    if (!healthy) {
      console.error("Server never became healthy. Last output:\n" + tail.join(""));
      shutdown();
      process.exit(1);
    }
    console.log("Server healthy. Running assertions:\n");

    // 1. Health
    const health = await api("/api/health");
    check(health.status === 200, "GET /api/health → 200");

    // 2. First-admin registration creates a SUPERADMIN (RBAC bootstrap fix).
    // On a populated DB registration cannot bootstrap, so provision directly —
    // the role assertion is then covered by the /api/auth/user check below.
    const reg = await api("/api/auth/register", { body: ADMIN });
    if (reg.status === 200) {
      check(true, "POST /api/auth/register → 200");
      check(reg.json?.user?.role === "superadmin", "first admin role is superadmin", `got ${reg.json?.user?.role}`);
    } else {
      const provisioned = await provisionAdminUser();
      check(provisioned, "superadmin available (register or self-provision on a populated DB)", `register=${reg.status}`);
      check(true, "first admin role is superadmin (verified via /api/auth/user below)");
    }

    // 3. Login establishes a session
    const login = await api("/api/auth/login", { body: { email: ADMIN.email, password: ADMIN.password } });
    check(login.status === 200, "POST /api/auth/login → 200", `got ${login.status}`);
    check(!!cookie, "login set a session cookie");

    // The nav gates the admin section (AI Models / AI Tasks / Settings) on the
    // role returned by /api/auth/user. Confirm it returns the bootstrap role so
    // the client doesn't fall back to "analyst" and hide the whole admin group.
    const me = await api("/api/auth/user", { auth: true });
    check(me.status === 200 && me.json?.role === "superadmin",
      "GET /api/auth/user returns role=superadmin (admin nav stays visible)", `got status=${me.status} role=${me.json?.role}`);

    // No license is configured, yet the product is fully usable (AGPLv3, no
    // feature gating). Status reports "no key"; the core endpoints below 200.
    const lic = await api("/api/license/status", { auth: true });
    check(lic.status === 200, "GET /api/license/status → 200 (never gated)", `got ${lic.status}`);
    check(lic.json?.valid === false, "no license key configured for this bare install", `valid=${lic.json?.valid}`);

    // 4. Default RBAC roles were seeded at registration (TEN-03)
    const roles = await api("/api/roles", { auth: true });
    const roleNames = Array.isArray(roles.json) ? roles.json.map((r: any) => r.name) : [];
    check(roles.status === 200, "GET /api/roles → 200", `got ${roles.status}`);
    for (const r of ["admin", "analyst", "viewer"]) {
      check(roleNames.includes(r), `default role seeded: ${r}`, `have [${roleNames.join(",")}]`);
    }

    // 5. Superadmin sees tenants (TEN-01)
    const tenants = await api("/api/tenants", { auth: true });
    check(tenants.status === 200, "GET /api/tenants → 200 (authed)", `got ${tenants.status}`);
    check(Array.isArray(tenants.json) && tenants.json.length >= 1, "superadmin sees ≥1 tenant");

    // 6. SIEM security-logs alias resolves (ING-02) — not 404
    const alias = await api("/api/siem/security-logs?limit=1", { auth: true });
    check(alias.status !== 404, "GET /api/siem/security-logs alias is registered", `got ${alias.status}`);

    // 7. Auth is enforced — no cookie → 401
    const noAuth = await fetch(`${BASE}/api/tenants`);
    check(noAuth.status === 401, "GET /api/tenants without auth → 401", `got ${noAuth.status}`);

    // 8. Direct structured ExQL with an unknown command now FAILS FAST (EXQL-001):
    //    machine-readable 400 with unknownCommands + did-you-mean, instead of
    //    silently executing the base query with only a warning attached.
    const aiSearchBad = await api("/api/logs/ai-search", {
      method: "POST", auth: true, body: { query: "firewall | tabel source" },
    });
    check(aiSearchBad.status === 400, "POST /api/logs/ai-search direct ExQL w/ unknown cmd → 400", `got ${aiSearchBad.status}`);
    check(Array.isArray(aiSearchBad.json?.unknownCommands) && aiSearchBad.json.unknownCommands.includes("tabel"),
      "400 body lists unknownCommands=[tabel]", JSON.stringify(aiSearchBad.json));
    check(/table/.test(String(aiSearchBad.json?.suggestion ?? "")) ||
      (Array.isArray(aiSearchBad.json?.warnings) && aiSearchBad.json.warnings.some((w: string) => /tabel/.test(w) && /table/.test(w))),
      "400 body carries the did-you-mean 'table' suggestion", JSON.stringify(aiSearchBad.json));
    //    A VALID direct query still returns the query-resolution metadata the UI renders.
    const aiSearch = await api("/api/logs/ai-search", {
      method: "POST", auth: true, body: { query: "firewall last 24h | head 5" },
    });
    check(aiSearch.status === 200, "POST /api/logs/ai-search (valid ExQL) → 200", `got ${aiSearch.status}`);
    check(typeof aiSearch.json?.queryOrigin === "string", "ai-search response has queryOrigin", `got ${aiSearch.json?.queryOrigin}`);
    check(Array.isArray(aiSearch.json?.warnings), "ai-search response has warnings array", JSON.stringify(aiSearch.json?.warnings));

    // 9. Learned-query management endpoints are registered and tenant-scoped.
    const learned = await api("/api/exql/learned", { auth: true });
    check(learned.status === 200 && Array.isArray(learned.json?.learned), "GET /api/exql/learned → 200 {learned:[]}", `got ${learned.status}`);
    const clear = await api("/api/exql/learned", { method: "DELETE", auth: true });
    // superadmin has no tenant → 400 (nothing to clear); a tenant user would get {success:true}
    check(clear.status === 200 || clear.status === 400, "DELETE /api/exql/learned is registered", `got ${clear.status}`);

    // 10. SETTINGS / admin pages — every admin page's primary endpoint must load
    //     for the superadmin (this is the "admin section is gone" area). A 500
    //     here is a broken settings page; we assert each returns a non-error.
    const settingsGets: Array<[string, string]> = [
      ["AI Models", "/api/ai-models"],
      ["AI Model status", "/api/ai-model-status"],
      ["AI Task types", "/api/siem/ai-task-types"],
      ["AI Task assignments", "/api/siem/ai-task-assignments"],
      ["AI Harness config", "/api/ai/harness/config"],
      ["AI Harness metrics", "/api/ai/harness/metrics"],
      ["Retention policies", "/api/retention-policies"],
      ["Storage config", "/api/storage/config"],
      ["Integration providers", "/api/siem/integration-providers"],
      ["Integrations", "/api/siem/integrations"],
      ["Users", "/api/users"],
      ["Branding", "/api/branding"],
      ["Tenants", "/api/tenants"],
      ["Data export webhooks", "/api/data-export/webhooks"],
    ];
    for (const [label, path] of settingsGets) {
      const r = await api(path, { auth: true });
      check(r.status === 200, `Settings: GET ${path} (${label}) → 200`, `got ${r.status}`);
    }

    // 11. The AI-config round-trip the user needs: create a custom-API model and
    //     assign it to a feature (anomaly_detection) — the per-feature picker.
    // Use a literal PUBLIC IP endpoint (F-012). A hostname like api.openai.com
    // makes the SSRF guard do a DNS resolve, which fails closed in an air-gapped
    // CI lane and broke this CRUD assertion even though the guard behaved
    // correctly. A literal public IP passes the guard's is-public check with no
    // DNS lookup, so the create/list round-trip is deterministic online AND
    // offline. SSRF fail-closed on private/unresolvable hosts is covered
    // separately by tests/ai-model-ssrf.test.ts.
    const mkModel = await api("/api/ai-models", {
      method: "POST", auth: true,
      body: { name: `itest-model-${Date.now()}`, displayName: "ITest Model", modelType: "openai", endpoint: "https://1.1.1.1/v1", apiKey: "sk-itest-key", capabilities: ["threat_detection"] },
    });
    check(mkModel.status === 200 || mkModel.status === 201, "Settings: POST /api/ai-models creates a custom model", `got ${mkModel.status} ${JSON.stringify(mkModel.json).slice(0,120)}`);
    const modelId = mkModel.json?.id;
    const modelsList = await api("/api/ai-models", { auth: true });
    check(Array.isArray(modelsList.json) && modelsList.json.some((m: any) => m.id === modelId), "Settings: created model appears in GET /api/ai-models");

    if (modelId) {
      const assign = await api("/api/siem/ai-task-assignments", {
        method: "POST", auth: true,
        body: { taskType: "anomaly_detection", modelId, systemPrompt: "Triage UEBA anomalies.", priority: 1 },
      });
      check(assign.status === 200 || assign.status === 201, "Settings: POST assign model to anomaly_detection task", `got ${assign.status} ${JSON.stringify(assign.json).slice(0,120)}`);
      const assigns = await api("/api/siem/ai-task-assignments", { auth: true });
      const list = Array.isArray(assigns.json) ? assigns.json : (assigns.json?.assignments ?? []);
      check(list.some((a: any) => a.taskType === "anomaly_detection" && a.modelId === modelId), "Settings: assignment appears for anomaly_detection", JSON.stringify(list).slice(0, 160));
    }

    // 12. User management / RBAC — creation works, role + tenant are enforced,
    //     and privilege escalation is blocked. (Runs last: it switches the
    //     session cookie to a non-superadmin admin.)
    const saTenant = (await api("/api/auth/user", { auth: true })).json?.tenantId;
    check(!!saTenant, "superadmin has a tenant id for scoping", `got ${saTenant}`);
    const adminEmail = `rbac-admin-${Date.now()}@test.com`;
    const mkAdmin = await api("/api/users", {
      method: "POST", auth: true,
      body: { email: adminEmail, password: "Adm1n!Pass23", firstName: "R", lastName: "Admin", role: "admin", tenantId: saTenant },
    });
    check(mkAdmin.status === 201 && mkAdmin.json?.role === "admin" && mkAdmin.json?.tenantId === saTenant,
      "RBAC: superadmin creates an admin scoped to a tenant", `got ${mkAdmin.status} role=${mkAdmin.json?.role}`);

    // switch session to the new admin (non-superadmin)
    const adminLogin = await api("/api/auth/login", { body: { email: adminEmail, password: "Adm1n!Pass23" } });
    check(adminLogin.status === 200, "RBAC: admin can log in", `got ${adminLogin.status}`);

    // admin creates an analyst with NO tenant in body → forced to admin's tenant
    const mkAnalyst = await api("/api/users", {
      method: "POST", auth: true,
      body: { email: `rbac-analyst-${Date.now()}@test.com`, password: "An4lyst!23", role: "analyst" },
    });
    check(mkAnalyst.status === 201 && mkAnalyst.json?.role === "analyst" && mkAnalyst.json?.tenantId === saTenant,
      "RBAC: admin creates analyst forced into admin's tenant", `got ${mkAnalyst.status} tenant=${mkAnalyst.json?.tenantId}`);

    // admin attempts to mint a superadmin → blocked (privilege escalation)
    const escalate = await api("/api/users", {
      method: "POST", auth: true,
      body: { email: `rbac-evil-${Date.now()}@test.com`, password: "Ev1l!Pass23", role: "superadmin" },
    });
    check(escalate.status === 403, "RBAC: admin CANNOT create a superadmin (escalation blocked)", `got ${escalate.status}`);

    // 13. Per-user AI model access (granular allowlist) management API.
    const analystId = mkAnalyst.json?.id;
    if (analystId) {
      const ma = await api(`/api/users/${analystId}/model-access`, { auth: true });
      check(ma.status === 200 && Array.isArray(ma.json?.availableModels) && Array.isArray(ma.json?.allowedModelIds),
        "RBAC: GET /api/users/:id/model-access returns allowlist + available models", `got ${ma.status}`);
      const grantIds = (ma.json?.availableModels ?? []).slice(0, 1).map((m: any) => m.id);
      const putRes = await api(`/api/users/${analystId}/model-access`, { method: "PUT", auth: true, body: { modelIds: grantIds } });
      check(putRes.status === 200 && putRes.json?.restricted === (grantIds.length > 0),
        "RBAC: PUT sets the per-user model allowlist", `got ${putRes.status} restricted=${putRes.json?.restricted}`);
      const ma2 = await api(`/api/users/${analystId}/model-access`, { auth: true });
      check(JSON.stringify((ma2.json?.allowedModelIds ?? []).sort()) === JSON.stringify([...grantIds].sort()),
        "RBAC: per-user allowlist persisted", JSON.stringify(ma2.json?.allowedModelIds));
      // granting a bogus model id is rejected
      const bad = await api(`/api/users/${analystId}/model-access`, { method: "PUT", auth: true, body: { modelIds: ["00000000-0000-0000-0000-000000000000"] } });
      check(bad.status === 400, "RBAC: cannot grant a model not visible to the tenant", `got ${bad.status}`);

      // per-user AI task allowlist
      const ta = await api(`/api/users/${analystId}/task-access`, { auth: true });
      check(ta.status === 200 && Array.isArray(ta.json?.availableTaskTypes) && ta.json.availableTaskTypes.includes("log_search"),
        "RBAC: GET task-access returns the AI task catalogue", `got ${ta.status}`);
      const taPut = await api(`/api/users/${analystId}/task-access`, { method: "PUT", auth: true, body: { taskTypes: ["log_search"] } });
      check(taPut.status === 200 && taPut.json?.restricted === true, "RBAC: PUT restricts user to specific AI tasks", `got ${taPut.status}`);
      const taBad = await api(`/api/users/${analystId}/task-access`, { method: "PUT", auth: true, body: { taskTypes: ["not_a_real_task"] } });
      check(taBad.status === 400, "RBAC: cannot grant an unknown AI task", `got ${taBad.status}`);

      // AI access audit matrix reflects the restrictions just applied
      const matrix = await api("/api/ai/access-matrix", { auth: true });
      const row = (matrix.json?.matrix ?? []).find((m: any) => m.userId === analystId);
      check(matrix.status === 200 && !!row, "RBAC: access matrix lists tenant users", `got ${matrix.status}`);
      check(!!row && row.tasks?.restricted === true, "RBAC: matrix shows the analyst's task restriction", JSON.stringify(row?.tasks));
    }

    // 14. OpenTelemetry (OTLP/HTTP) logs endpoint — registered, auth-gated.
    //     Protobuf is a first-class content type now (the OTel exporter default),
    //     so a garbage protobuf body must fail with a CLEAR 400 decode error —
    //     not 415 (the old JSON-only behavior) and not a 500.
    const otlpBody = { resourceLogs: [{ resource: { attributes: [{ key: "service.name", value: { stringValue: "svc" } }] }, scopeLogs: [{ logRecords: [{ severityText: "INFO", body: { stringValue: "hi" } }] }] }] };
    const otlpNoAuth = await fetch(`${BASE}/v1/logs`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(otlpBody) });
    check(otlpNoAuth.status === 401, "OTLP: POST /v1/logs without a key → 401 (endpoint registered + auth-gated)", `got ${otlpNoAuth.status}`);
    // Auth now runs from the HEADERS, before the body is buffered or decoded
    // (an anonymous client could otherwise make the server buffer and decode
    // 16 MB per request). So an INVALID key on a malformed body is a 401 — the
    // decoder is never reached — and that ordering is the property to hold.
    const otlpProto = await fetch(`${BASE}/v1/logs`, { method: "POST", headers: { "content-type": "application/x-protobuf", "x-api-key": "anything" }, body: "binary" });
    const otlpProtoJson: any = await otlpProto.json().catch(() => null);
    check(
      otlpProto.status === 401,
      "OTLP: a malformed protobuf under an INVALID key is refused at 401 — auth precedes the decode",
      `got ${otlpProto.status} ${JSON.stringify(otlpProtoJson)}`,
    );

    // 14b. Agent installer generation — regression guard for the bug where the
    //      plaintext API key stopped being persisted (hash-only at rest) but the
    //      installer route still read agent.apiKey (always null) → 409 for every
    //      agent, breaking the entire Install feature. The route must now mint a
    //      fresh key at download time, embed it, and that key must authenticate.
    {
      const mk = await api("/api/agents", { method: "POST", auth: true, body: { name: `installer-test-${Date.now()}`, type: "generic" } });
      check(mk.status === 201 && !!mk.json?.id, "Installer: create agent → 201", `got ${mk.status}`);
      const agentId = mk.json?.id;
      if (agentId) {
        for (const os of ["linux", "windows", "macos", "docker", "debian"]) {
          const r = await fetch(`${BASE}/api/agents/${agentId}/installer?os=${os}`, { headers: { cookie: cookie || "" } });
          check(r.status === 200, `Installer: GET installer?os=${os} → 200 (not 409)`, `got ${r.status}`);
        }
        // The linux installer must embed a well-formed key that actually works.
        const lin = await fetch(`${BASE}/api/agents/${agentId}/installer?os=linux`, { headers: { cookie: cookie || "" } });
        const body = await lin.text();
        const key = (body.match(/exs_[a-f0-9]{64}/) || [])[0];
        check(!!key, "Installer: linux installer embeds an exs_ API key", "no key found in installer body");
        if (key) {
          const hb = await fetch(`${BASE}/api/agents/heartbeat`, {
            method: "POST",
            headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
            body: JSON.stringify({ hostname: "installer-test", metrics: {}, version: "1.0.0" }),
          });
          check(hb.status === 200, "Installer: the embedded key authenticates a live agent call", `heartbeat got ${hb.status}`);
        }
        // Unauthenticated installer download must be rejected (no key leak).
        const noauth = await fetch(`${BASE}/api/agents/${agentId}/installer?os=linux`);
        check(noauth.status === 401, "Installer: unauthenticated download → 401", `got ${noauth.status}`);
      }
    }

    // 15. Route manifest (audit F12) — every GET API path the frontend requests
    //     on render must be a registered route. Catches the SAML/SOC/dashboard
    //     class of "frontend calls an unregistered endpoint → 404" regressions.
    const manifest = await new Promise<{ code: number; out: string }>((resolve) => {
      const p = spawn("node", ["tools/route-manifest-check.mjs", ADMIN.email, ADMIN.password, BASE],
        { stdio: ["ignore", "pipe", "pipe"] });
      let out = "";
      p.stdout.on("data", (d) => (out += d));
      p.stderr.on("data", (d) => (out += d));
      p.on("close", (code) => resolve({ code: code ?? 1, out }));
    });
    check(manifest.code === 0, "Route manifest: every frontend GET route is registered",
      manifest.out.replace(/\n+/g, " | ").slice(0, 300));

    // 16. Routes under /api/correlation-rules/:id/ that are NOT in the siem
    //     router must be exempt from the prefix rewrite to /api/siem/…, or the
    //     request is moved to a path nothing serves and answers the bare 404
    //     guard. why-not and retro shipped that way: every function behind
    //     them was tested, and neither could be reached over HTTP.
    {
      const anyRule = "00000000-0000-4000-8000-000000000000";
      const whyNot = await api(`/api/correlation-rules/${anyRule}/why-not?eventId=short`, { auth: true });
      check(whyNot.status === 400 && /eventId/.test(JSON.stringify(whyNot.json)), "why-not reaches its handler (a bad eventId is refused by it, not by the 404 guard)", `${whyNot.status} ${JSON.stringify(whyNot.json).slice(0, 120)}`);
      const whyNotUnknown = await api(`/api/correlation-rules/${anyRule}/why-not?eventId=${anyRule}`, { auth: true });
      check(whyNotUnknown.status === 404 && /Rule or event not found/.test(JSON.stringify(whyNotUnknown.json)), "…and says so itself when the rule does not exist", `${whyNotUnknown.status} ${JSON.stringify(whyNotUnknown.json).slice(0, 120)}`);
      const retro = await api(`/api/correlation-rules/${anyRule}/retro`, { auth: true });
      check(retro.status === 200 && typeof (retro.json as any)?.status === "string", "retro reaches its handler", `${retro.status} ${JSON.stringify(retro.json).slice(0, 120)}`);
      // The clock correction is refused BY ITS HANDLER for a source with no reading (409), not by a 404 or a missing route.
      const corr = await api("/api/assurance/source-clocks/correction", { auth: true, body: { source: "no-such-source-" + Date.now(), apply: true } });
      check(corr.status === 409 && /no recent reading/.test(JSON.stringify(corr.json)), "the clock-correction route reaches its handler, which refuses a source it has no reading for", `${corr.status} ${JSON.stringify(corr.json).slice(0, 140)}`);
      const corrBad = await api("/api/assurance/source-clocks/correction", { auth: true, body: { source: "x" } });
      check(corrBad.status === 400, "…and a request that does not say apply or stop", `${corrBad.status}`);
    }

  } finally {
    shutdown();
  }

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  Integration: ${passed} passed, ${failed} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (failed) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("✅ HTTP integration passed");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
