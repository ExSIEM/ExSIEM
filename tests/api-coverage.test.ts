/**
 * ExSIEM API Coverage Test
 *
 * Boots the REAL built server (dist/index.js) against a live PostgreSQL, then:
 *   1. pulls the live route inventory from GET /api/meta/routes,
 *   2. sweeps EVERY parameter-free GET endpoint and asserts none return 5xx and
 *      none return an unexpected 404 (catches server errors + missing/shadowed
 *      routes — the two failure classes the manual audit found),
 *   3. runs CRUD smoke flows (create → read → update → delete) for the core
 *      resource families to exercise the mutation surface.
 *
 * This is the automated form of the manual "check all the APIs" sweep, so those
 * regressions can't come back silently.
 *
 * Prereqs: DATABASE_URL → a schema'd DB; `npm run build`. The DB does NOT have to
 * be pristine: on a fresh DB the test registers the first admin; on a DB that
 * already has users it provisions its own superadmin row directly (bcrypt +
 * upsert on users_email_unique), so it runs green inside the serial suite too.
 * EXSIEM_TEST_EMAIL / EXSIEM_TEST_PASSWORD still override with an existing login.
 *
 * Run: npx tsx tests/api-coverage.test.ts
 */
import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";

/**
 * Self-provision the sweep's admin when the DB already has users (registration
 * only bootstraps the FIRST user, and the serial suite runs against a shared,
 * populated DB). Mirrors what a pristine-DB registration would have created:
 * a superadmin on the oldest tenant, EULA pre-accepted.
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

const PORT = Number(process.env.EXSIEM_TEST_PORT ?? 5098);
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN = {
  email: process.env.EXSIEM_TEST_EMAIL ?? "apicov@local.test",
  password: process.env.EXSIEM_TEST_PASSWORD ?? "ApiCov1234!",
  firstName: "Api",
};

let passed = 0, failed = 0;
const failures: string[] = [];
function check(cond: boolean, name: string, detail = "") {
  if (cond) { passed++; }
  else { failed++; failures.push(name + (detail ? ` — ${detail}` : "")); console.log(`  ❌ ${name}${detail ? ` — ${detail}` : ""}`); }
}

let cookie = "";
async function api(path: string, opts: { method?: string; body?: any; auth?: boolean; timeoutMs?: number } = {}) {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.auth !== false && cookie) headers["cookie"] = cookie;
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 15_000);
  try {
    const res = await fetch(`${BASE}${path}`, {
      method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: ctrl.signal,
    });
    const setCookie = res.headers.getSetCookie?.() ?? [];
    if (setCookie.length) cookie = setCookie.map((c) => c.split(";")[0]).join("; ");
    let json: any = null;
    const text = await res.text();
    try { json = text ? JSON.parse(text) : null; } catch { json = text; }
    return { status: res.status, json };
  } catch (e: any) {
    return { status: e?.name === "AbortError" ? 0 : -1, json: null };
  } finally { clearTimeout(t); }
}

async function waitForHealth(timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { const r = await fetch(`${BASE}/api/health`); if (r.ok) return true; } catch { /* not up */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return false;
}

// Param-free GETs that legitimately return non-2xx (not a defect):
//   - conditional SSO/OIDC routes (only registered when SSO is configured)
//   - server-sent-event streams (hold the connection open → our fetch times out)
//   - validation endpoints requiring a query parameter
const EXPECTED_NON_200 = new Set<string>([
  "/api/login", "/api/logout", "/api/callback",
  "/api/auth/saml", "/api/auth/saml/metadata",
  "/api/security/lockouts",
  // Prometheus scrape endpoint returns 404 by design when metrics are disabled
  // (the default — enabled via METRICS_ENABLED); see server/routes/metrics.ts.
  "/api/metrics/prometheus",
  // A tenant with no enabled SSO configuration: 404, as the same handler
  // answers for a missing ?config= id. It answered 503 here once, which is
  // the class this sweep exists to catch — nothing was down.
  "/api/auth/sso/start",
]);
// Endpoints that legitimately return 5xx when a feature is unconfigured.
const EXPECTED_5XX = new Set<string>([
  "/api/auth/saml", // 503 when SAML/SSO isn't configured
]);
const STREAMING = new Set<string>([
  "/api/logs/live", "/api/stream/ingest-metrics", "/api/stream/threat-map",
  "/api/system/update/stream", "/api/notifications/stream", "/api/events/stream",
]);

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }

  console.log("Booting dist/index.js …");
  const server: ChildProcess = spawn("node", ["dist/index.js"], {
    env: {
      ...process.env, NODE_ENV: "production", PORT: String(PORT),
      CLUSTER_WORKERS: "1", WEB_CONCURRENCY: "1", EXSIEM_OFFLINE: "true",
      COOKIE_SECURE: "false",
      SESSION_SECRET: process.env.SESSION_SECRET ?? crypto.randomBytes(24).toString("hex"),
      // Production boot refuses a missing FIELD_ENCRYPTION_KEY, or one equal to
      // SESSION_SECRET (audit L-02) — a real install always has its own; so does this boot.
      FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY ?? crypto.randomBytes(32).toString("hex"),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const tail: string[] = [];
  // Keep a generous window so a 5xx handler's logged stack (routeLog.error)
  // survives until the sweep finishes and we can dump it for diagnosis.
  const cap = (b: Buffer) => { tail.push(b.toString()); if (tail.length > 600) tail.shift(); };
  server.stdout?.on("data", cap); server.stderr?.on("data", cap);
  const shutdown = () => { try { server.kill("SIGTERM"); } catch { /* ignore */ } };
  process.on("exit", shutdown);

  try {
    if (!(await waitForHealth(120_000))) {
      console.error("Server never became healthy. Last output:\n" + tail.join(""));
      shutdown(); process.exit(1);
    }
    console.log("Server healthy.\n");

    // ── Auth: bootstrap first admin, or log in if the DB already has users ──
    const reg = await api("/api/auth/register", { body: ADMIN });
    if (reg.status !== 200) {
      let login = await api("/api/auth/login", { body: { email: ADMIN.email, password: ADMIN.password } });
      // Populated DB and no override creds: provision our own admin and retry.
      if (login.status !== 200 && !process.env.EXSIEM_TEST_EMAIL) {
        const provisioned = await provisionAdminUser();
        if (provisioned) login = await api("/api/auth/login", { body: { email: ADMIN.email, password: ADMIN.password } });
      }
      check(login.status === 200, "authenticate (register, login or self-provision)", `register=${reg.status} login=${login.status}`);
    } else {
      check(true, "authenticate (registered first admin)");
    }
    await api("/api/auth/accept-eula", { method: "POST", auth: true, body: { version: "2.0" } });
    const me = await api("/api/auth/user", { auth: true });
    check(me.status === 200, "GET /api/auth/user → 200", `got ${me.status}`);
    if (me.status !== 200) { console.log("Cannot authenticate; aborting sweep."); finish(server); return; }

    // ── 1. Route inventory ────────────────────────────────────────────────
    const inv = await api("/api/meta/routes", { auth: true });
    check(inv.status === 200, "GET /api/meta/routes → 200", `got ${inv.status}`);
    const routes: Array<{ method: string; path: string }> = inv.json?.routes ?? [];
    check(routes.length > 700, "route inventory is comprehensive (>700)", `got ${routes.length}`);

    // ── 2. Param-free GET liveness sweep ──────────────────────────────────
    const gets = routes.filter((r) => r.method === "GET" && !r.path.includes(":") && !r.path.includes("*"));
    let swept = 0, ok = 0;
    const fiveXX: string[] = [], badNotFound: string[] = [];
    for (const r of gets) {
      if (STREAMING.has(r.path)) continue;
      swept++;
      const res = await api(r.path, { auth: true, timeoutMs: 12_000 });
      if (res.status >= 500 && !EXPECTED_5XX.has(r.path)) fiveXX.push(`${r.path} (${res.status})`);
      else if (res.status === 404 && !EXPECTED_NON_200.has(r.path)) badNotFound.push(r.path);
      else ok++;
    }
    console.log(`Swept ${swept} param-free GET endpoints: ${ok} ok, ${fiveXX.length} 5xx, ${badNotFound.length} unexpected-404`);
    // Diagnose any 5xx: re-probe each failing endpoint and print its response
    // body, then dump the captured server log (routeLog.error carries the
    // throwing file:line). Without this a bare "500" gives nothing to fix.
    if (fiveXX.length > 0) {
      console.log("\n──— 5xx diagnostics —──");
      for (const entry of fiveXX) {
        const path = entry.replace(/ \(\d+\)$/, "");
        try {
          const res = await api(path, { auth: true, timeoutMs: 12_000 });
          console.log(`  ${path} → ${res.status}: ${JSON.stringify(res.json ?? null).slice(0, 300)}`);
        } catch (e: any) {
          console.log(`  ${path} → re-probe error: ${e?.message ?? e}`);
        }
      }
      console.log("\n──— server log tail —──\n" + tail.join("").split("\n").slice(-120).join("\n"));
    }
    check(fiveXX.length === 0, "no GET endpoint returns 5xx", fiveXX.slice(0, 15).join(", "));
    check(badNotFound.length === 0, "no GET endpoint returns an unexpected 404", badNotFound.slice(0, 15).join(", "));

    // ── 3. CRUD smoke flows (mutation surface) ────────────────────────────
    await crudLogSource();
    await crudIoc();
    await crudCorrelationRule();
    await crudReportTemplate();
    await crudScheduledReport();
    await apiKeyLifecycle();

    finish(server);
  } catch (e: any) {
    console.error("FATAL:", e?.message ?? e);
    shutdown(); process.exit(1);
  }
}

// Create → read → update → delete a log source.
async function crudLogSource() {
  const create = await api("/api/siem/log-sources", { auth: true, body: { name: `apicov-src-${Date.now()}`, sourceType: "webhook" } });
  check(create.status === 201 || create.status === 200, "log-source create", `got ${create.status}`);
  const id = create.json?.id;
  if (!id) return;
  const read = await api(`/api/siem/log-sources/${id}`, { auth: true });
  check(read.status === 200, "log-source get-by-id", `got ${read.status}`);
  check(read.json && !("webhookToken" in read.json), "log-source get-by-id masks webhookToken");
  const upd = await api(`/api/siem/log-sources/${id}`, { method: "PATCH", auth: true, body: { isEnabled: false } });
  check(upd.status === 200, "log-source update", `got ${upd.status}`);
  const del = await api(`/api/siem/log-sources/${id}`, { method: "DELETE", auth: true });
  check(del.status === 200 || del.status === 204, "log-source delete", `got ${del.status}`);
}

async function crudIoc() {
  const create = await api("/api/iocs", { auth: true, body: { type: "ip", value: `203.0.113.${Math.floor(Math.random() * 254) + 1}`, threatLevel: "medium", source: "apicov" } });
  check([200, 201].includes(create.status), "ioc create", `got ${create.status}`);
  const id = create.json?.id ?? create.json?.ioc?.id;
  if (!id) return;
  const read = await api(`/api/iocs/${id}`, { auth: true });
  check(read.status === 200, "ioc get-by-id", `got ${read.status}`);
  const del = await api(`/api/iocs/${id}`, { method: "DELETE", auth: true });
  check([200, 204].includes(del.status), "ioc delete", `got ${del.status}`);
}

async function crudCorrelationRule() {
  const create = await api("/api/siem/correlation-rules", {
    auth: true,
    body: { name: `apicov-rule-${Date.now()}`, description: "coverage test", severity: "medium", enabled: true,
      conditions: { field: "message", operator: "contains", value: "apicov" } },
  });
  // Coverage check: the route must be reachable and validate input (not 404/5xx).
  // A 400 means the endpoint works and rejected our minimal payload — fine here.
  check([200, 201, 400].includes(create.status), "correlation-rule create reachable", `got ${create.status}`);
  const id = create.json?.id;
  if (!id) return;
  const read = await api(`/api/siem/correlation-rules/${id}`, { auth: true });
  check([200, 404].includes(read.status), "correlation-rule get-by-id reachable", `got ${read.status}`);
  const del = await api(`/api/siem/correlation-rules/${id}`, { method: "DELETE", auth: true });
  check([200, 204].includes(del.status), "correlation-rule delete", `got ${del.status}`);
}

// Full lifecycle for report templates — exercises the newly-added single-item
// GET /:id (an API_GAPS backlog closure) end-to-end: create → GET-by-id → delete.
async function crudReportTemplate() {
  const create = await api("/api/report-templates", {
    auth: true,
    body: {
      name: `apicov-tmpl-${Date.now()}`,
      templateType: "technical",
      sections: [{ id: "summary", title: "Summary" }],
      dataQueries: [{ name: "alerts", query: "SELECT 1" }],
    },
  });
  check([200, 201, 400].includes(create.status), "report-template create reachable", `got ${create.status}`);
  const id = create.json?.id;
  if (!id) return;
  const read = await api(`/api/report-templates/${id}`, { auth: true });
  check(read.status === 200 && read.json?.id === id, "report-template get-by-id", `got ${read.status}`);
  const del = await api(`/api/report-templates/${id}`, { method: "DELETE", auth: true });
  check([200, 204].includes(del.status), "report-template delete", `got ${del.status}`);
}

// Full lifecycle for scheduled reports — exercises the newly-added GET /:id.
async function crudScheduledReport() {
  const create = await api("/api/scheduled-reports", {
    auth: true,
    body: { name: `apicov-sched-${Date.now()}`, reportType: "executive", schedule: "0 9 * * 1", format: "pdf" },
  });
  check([200, 201, 400].includes(create.status), "scheduled-report create reachable", `got ${create.status}`);
  const id = create.json?.id;
  if (!id) return;
  const read = await api(`/api/scheduled-reports/${id}`, { auth: true });
  check(read.status === 200 && String(read.json?.id) === String(id), "scheduled-report get-by-id", `got ${read.status}`);
  const del = await api(`/api/scheduled-reports/${id}`, { method: "DELETE", auth: true });
  check([200, 204].includes(del.status), "scheduled-report delete", `got ${del.status}`);
}

// Exercise the enterprise API-key lifecycle + scope enforcement.
async function apiKeyLifecycle() {
  const scopes = await api("/api/api-keys/scopes", { auth: true });
  check(scopes.status === 200 && Array.isArray(scopes.json) && scopes.json.length >= 20,
    "api-key scope catalog", `status=${scopes.status} count=${Array.isArray(scopes.json) ? scopes.json.length : "?"}`);

  const create = await api("/api/api-keys", { auth: true, body: { name: `apicov-key-${Date.now()}`, scopes: ["read:logs"] } });
  check(create.status === 201 && !!create.json?.rawKey, "api-key create returns secret once", `got ${create.status}`);
  check(create.json && !("keyHash" in create.json), "api-key create does not leak hash");
  const id = create.json?.id;
  const rawKey = create.json?.rawKey;
  if (!id || !rawKey) return;

  // Scope enforcement: a read:logs key must be denied an unrelated scope.
  const denied = await fetch(`${BASE}/api/siem/alerts`, { headers: { "x-api-key": rawKey } });
  check(denied.status === 403, "api-key scope enforcement (read:logs → alerts = 403)", `got ${denied.status}`);

  const rotate = await api(`/api/api-keys/${id}/rotate`, { auth: true, body: { graceHours: 0 } });
  check(rotate.status === 201 && !!rotate.json?.rawKey, "api-key rotate issues a new secret", `got ${rotate.status}`);
  // Old secret must be dead after rotation with no grace.
  const oldDead = await fetch(`${BASE}/api/siem/logs`, { headers: { "x-api-key": rawKey } });
  check(oldDead.status === 401, "api-key old secret revoked after rotate", `got ${oldDead.status}`);

  const newId = rotate.json?.id ?? id;
  const del = await api(`/api/api-keys/${newId}`, { method: "DELETE", auth: true });
  check([200, 204].includes(del.status), "api-key revoke", `got ${del.status}`);
}

function finish(server: ChildProcess) {
  try { server.kill("SIGTERM"); } catch { /* ignore */ }
  console.log(`\n=== API coverage: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("✅ All API coverage checks passed.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
