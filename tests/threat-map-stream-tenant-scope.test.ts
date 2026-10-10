/**
 * B54-UX-003 (P1) — the Threat World Map must stream the tenant you selected.
 *
 * `new EventSource(url)` takes a URL and nothing else. It cannot send the
 * `X-Selected-Tenant` header every other call in the client carries, and the
 * server resolves a superadmin request with no selector to the DEFAULT tenant.
 * So the map opened a bare `/api/stream/threat-map`, got Default's events, and
 * rendered them while the shell still said Tenant B was selected: one
 * customer's live attacks, geography and severities shown under another
 * customer's name, with both requests succeeding and nothing to see in the UI.
 *
 * tests/client-tenant-transport.test.ts holds the static half — every
 * EventSource goes through tenantStreamUrl() or is a declared global stream.
 * That proves the client SENDS a selector. This proves the selector actually
 * changes what comes back, end to end, through the real server: the audit's own
 * verification, which is a live comparison of two streams over distinct seeded
 * evidence rather than an inspection of the code that builds the URL.
 *
 * Requires: `pnpm build` (dist/index.js) and a schema'd DATABASE_URL.
 */
import { spawn, type ChildProcess } from "child_process";
import crypto from "crypto";
import { requireLiveDb } from "./_require-live-db";

if (!process.env.DATABASE_URL) {
  // "runs in the db-backed CI job" was not true: no step names this file, it
  // runs through the unwired-gates catch-all. requireLiveDb fails CI rather
  // than reporting a pass for an exercise that did not happen.
  requireLiveDb("the threat-map stream tenant-scope exercise");
  process.exit(0);
}

const PORT = Number(process.env.EXSIEM_TEST_PORT ?? 5107);
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN = { email: "threatmap-scope@local.test", password: "ThreatMapTest1234!", firstName: "ThreatMap" };
const USER = { email: "threatmap-plain@local.test", password: "ThreatMapPlain1234!" };

// Distinct, geolocatable, and deliberately unmistakable: if a frame carries the
// other tenant's address the assertion names exactly which workspace leaked.
const TENANT_B = "b54-threatmap-tenant-b";
const IP_DEFAULT = "1.1.1.1";
const IP_TENANT_B = "8.8.8.8";

let passed = 0, failed = 0;
const failures: string[] = [];
function check(cond: boolean, name: string, detail = "") {
  if (cond) { passed++; console.log(`  ✓ ${name}`); }
  else { failed++; failures.push(name + (detail ? ` — ${detail}` : "")); console.log(`  ✗ FAIL: ${name}${detail ? ` — ${detail}` : ""}`); }
}

let cookie = "";
async function api(path: string, opts: { method?: string; body?: any; auth?: boolean; cookie?: string } = {}) {
  const headers: Record<string, string> = { "X-Requested-With": "XMLHttpRequest" };
  if (opts.body) headers["Content-Type"] = "application/json";
  const jar = opts.cookie ?? (opts.auth === false ? "" : cookie);
  if (jar) headers["cookie"] = jar;
  const res = await fetch(`${BASE}${path}`, {
    method: opts.method ?? (opts.body ? "POST" : "GET"),
    headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const setCookie = (res.headers as any).getSetCookie?.() ?? [];
  const jarOut = setCookie.length ? setCookie.map((c: string) => c.split(";")[0]).join("; ") : "";
  let json: any = null;
  try { json = await res.json(); } catch { /* not JSON */ }
  return { status: res.status, json, jar: jarOut };
}

/**
 * Read the first SSE data frame from a stream, then hang up. The handler builds
 * a frame immediately on connect, so one frame is enough to see the scope.
 */
async function firstFrame(path: string, jar: string, timeoutMs = 20_000): Promise<any> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(`${BASE}${path}`, {
      headers: { cookie: jar, accept: "text/event-stream" },
      signal: ac.signal,
    });
    if (res.status !== 200) return { __status: res.status };
    const reader = res.body!.getReader();
    const dec = new TextDecoder();
    let buf = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      const line = /^data: (.*)$/m.exec(buf);
      if (line) {
        try { const parsed = JSON.parse(line[1]); ac.abort(); return parsed; } catch { /* frame still arriving */ }
      }
    }
    return null;
  } catch { return null; } finally { clearTimeout(timer); }
}

/**
 * Source IPs present in a threat-map frame. The handler emits the address as
 * `source` (`sourceIp` is the security_logs column, not the frame field), and
 * it emits un-geolocatable events too, with lat/lng null — which is the case
 * that matters here, since a test host has no GeoIP database. Reading the wrong
 * field would make every assertion below pass on an empty list.
 */
function ipsIn(frame: any): string[] {
  if (!Array.isArray(frame)) return [];
  return frame.map((e: any) => e?.source ?? e?.sourceIp ?? e?.ip).filter(Boolean);
}

(async () => {
  const { default: pg } = await import("pg");
  const { default: bcrypt } = await import("bcrypt");
  const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await client.connect();

  const { purgeTenantVia } = await import("./_tenant-cleanup");
  const purge = (id: string) => purgeTenantVia((text) => client.query(text), id);

  let server: ChildProcess | null = null;
  const shutdown = () => { try { server?.kill("SIGTERM"); } catch { /* already gone */ } };
  process.on("exit", shutdown);

  try {
    // ── Fixtures: two tenants, one unmistakable event each ──────────────────
    await purge(TENANT_B);
    await client.query(
      `INSERT INTO tenants (id, name, contact_email) VALUES ($1, 'B54 threat-map Tenant B', 'b@test')
       ON CONFLICT (id) DO NOTHING`, [TENANT_B]);
    const defRow = await client.query("SELECT id FROM tenants WHERE id = 'default' LIMIT 1");
    const DEFAULT_ID = defRow.rows[0]?.id ?? "default";

    const hash = await bcrypt.hash(ADMIN.password, 10);
    await client.query(
      `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
       VALUES ($1, $2, $3, 'superadmin', $4, true, 0, NULL, now(), '2.0')
       ON CONFLICT ON CONSTRAINT users_email_unique DO UPDATE
         SET password_hash = EXCLUDED.password_hash, role = 'superadmin', is_active = true,
             login_attempts = 0, locked_until = NULL`,
      [ADMIN.email, ADMIN.firstName, hash, DEFAULT_ID]);
    // A normal tenant user, to prove the selector is not a way in.
    const uhash = await bcrypt.hash(USER.password, 10);
    await client.query(
      `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
       VALUES ($1, 'Plain', $2, 'analyst', $3, true, 0, NULL, now(), '2.0')
       ON CONFLICT ON CONSTRAINT users_email_unique DO UPDATE
         SET password_hash = EXCLUDED.password_hash, role = 'analyst', is_active = true,
             login_attempts = 0, locked_until = NULL, tenant_id = EXCLUDED.tenant_id`,
      [USER.email, uhash, DEFAULT_ID]);

    const seed = (tenant: string, ip: string) => client.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip)
       VALUES (gen_random_uuid(), $1, NOW(), 'b54-threatmap-probe', 'error', 'firewall', $2, $3)`,
      [tenant, `b54 threat-map probe from ${ip}`, ip]);
    await client.query(`DELETE FROM security_logs WHERE source = 'b54-threatmap-probe'`);
    await seed(DEFAULT_ID, IP_DEFAULT);
    await seed(TENANT_B, IP_TENANT_B);

    // ── Boot the real built server ──────────────────────────────────────────
    console.log("\nBooting dist/index.js …");
    server = spawn("node", ["dist/index.js"], {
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
    const cap = (b: Buffer) => { tail.push(b.toString()); if (tail.length > 40) tail.shift(); };
    server.stdout?.on("data", cap);
    server.stderr?.on("data", cap);

    let healthy = false;
    for (let i = 0; i < 90 && !healthy; i++) {
      try { healthy = (await fetch(`${BASE}/api/health`)).status === 200; } catch { /* not up yet */ }
      if (!healthy) await new Promise((r) => setTimeout(r, 1000));
    }
    if (!healthy) {
      console.error("Server never became healthy. Last output:\n" + tail.join(""));
      process.exit(1);
    }

    const login = await api("/api/auth/login", { body: { email: ADMIN.email, password: ADMIN.password }, auth: false });
    cookie = login.jar;
    check(login.status === 200 && !!cookie, "superadmin session established", `status=${login.status}`);

    // ── 1. The defect: a bare stream serves Default, whichever tenant is picked
    console.log("\n=== the bare stream is Default-scoped (this is why the URL must carry the selector) ===");
    const bare = await firstFrame("/api/stream/threat-map", cookie);
    const bareIps = ipsIn(bare);
    check(bareIps.includes(IP_DEFAULT) && !bareIps.includes(IP_TENANT_B),
      `no selector → Default tenant's ${IP_DEFAULT} only`, JSON.stringify(bareIps));

    // ── 2. The fix: the selector the client now sends changes the scope ──────
    console.log("\n=== the selected tenant's stream carries only that tenant's evidence ===");
    const scoped = await firstFrame(`/api/stream/threat-map?tenantId=${encodeURIComponent(TENANT_B)}`, cookie);
    const scopedIps = ipsIn(scoped);
    check(scopedIps.includes(IP_TENANT_B),
      `?tenantId=Tenant B → Tenant B's ${IP_TENANT_B} is present`, JSON.stringify(scopedIps));
    check(!scopedIps.includes(IP_DEFAULT),
      `…and Default's ${IP_DEFAULT} is NOT in the Tenant B frame`, JSON.stringify(scopedIps));

    // The two frames must actually differ — equal frames would mean the
    // selector was ignored and both assertions above passed by coincidence.
    check(JSON.stringify(bareIps.sort()) !== JSON.stringify(scopedIps.slice().sort()),
      "the two streams return different evidence (the selector is doing something)",
      `bare=${JSON.stringify(bareIps)} scoped=${JSON.stringify(scopedIps)}`);

    // ── 3. The selector is not a way in for a normal user ───────────────────
    console.log("\n=== the selector stays an authorization selector, not an identity claim ===");
    const plain = await api("/api/auth/login", { body: { email: USER.email, password: USER.password }, auth: false });
    if (plain.status === 200 && plain.jar) {
      const denied = await firstFrame(`/api/stream/threat-map?tenantId=${encodeURIComponent(TENANT_B)}`, plain.jar);
      check(denied?.__status === 403,
        "a non-superadmin naming another tenant is refused (403)", JSON.stringify(denied)?.slice(0, 120));
      const own = await firstFrame("/api/stream/threat-map", plain.jar);
      const ownIps = ipsIn(own);
      check(!ownIps.includes(IP_TENANT_B),
        "…and their own stream never carries the other tenant's evidence", JSON.stringify(ownIps));
    } else {
      check(false, "normal tenant user session established", `status=${plain.status}`);
    }
  } finally {
    shutdown();
    try {
      await client.query(`DELETE FROM security_logs WHERE source = 'b54-threatmap-probe'`);
      await client.query(`DELETE FROM users WHERE email = ANY($1)`, [[ADMIN.email, USER.email]]);
      await purge(TENANT_B);
    } catch { /* best effort */ }
    await client.end();
  }

  console.log(`\n=== threat-map-stream-tenant-scope: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("✅ The map streams the workspace the operator selected, and only that workspace.");
  process.exit(0);
})().catch((e) => { console.error("crash:", e); process.exit(2); });
