/**
 * SCIM 2.0 provisioning — the REAL server, a REAL database, two tenants.
 *
 * An identity provider (Okta, Entra ID) creates, updates and deactivates
 * ExSIEM users through /scim/v2 with nothing but a bearer token. That is a
 * network-reachable write path into the user directory, so every property
 * that makes it safe is driven here end to end and checked against the
 * database row, not the response alone:
 *
 *   - the surface does not exist until SCIM_ENABLED=true (404), and minting a
 *     token while it is off is refused (503);
 *   - a token is minted by a tenant admin, shown once, listed masked, and
 *     cannot be revoked from another tenant;
 *   - /scim/v2 accepts a bearer only: a session cookie, a missing bearer and
 *     a well-formed unknown token are all 401 with a SCIM error body;
 *   - the role an IdP asks for is CLAMPED to the token's ceiling (the stored
 *     role is asserted), superadmin is refused, and superadmins are invisible;
 *   - `userName eq` (case-insensitively) and `externalId eq` filters work;
 *   - PATCH active=false deactivates AND ends the user's live session: the
 *     session-store row is gone, the cookie is refused, login is refused;
 *   - DELETE deactivates and never removes the row;
 *   - a token from tenant A cannot read or modify tenant B's user (404), and a
 *     token cannot touch an existing user above its ceiling (403);
 *   - a revoked token is 401; the body cap and the per-token limiter hold;
 *   - no secret field (password hash, MFA secret, backup codes, token hash)
 *     appears in ANY SCIM or token response, at any depth;
 *   - token and user events reach the durable audit table.
 *
 * Requires a live Postgres (requireLiveDb: without DATABASE_URL this is a
 * NOT VERIFIED partial run locally and a failure in CI; an unreachable
 * database is likewise a failure in CI, never a green skip).
 *
 * Run: DATABASE_URL=… npx tsx tests/scim-provisioning.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("SCIM provisioning")) process.exit(0);

import { spawn, type ChildProcess } from "child_process";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import pg from "pg";
import { freePort } from "./_free-port";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL!;
// From the kernel, not a literal: two copies of the suite must be able to run
// side by side (tests/tests-bind-ephemeral-ports.test.ts).
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const SCIM = `${BASE}/scim/v2`;
const MARK = crypto.randomBytes(4).toString("hex");
const TENANT_A = `scim-a-${MARK}`;
const TENANT_B = `scim-b-${MARK}`;
const PASS = "Adm1n!Pass23";
const ADMIN_A = `scim-admin-a-${MARK}@example.test`;
const ADMIN_B = `scim-admin-b-${MARK}@example.test`;
const SUPER_A = `scim-super-a-${MARK}@example.test`;
const U1 = `Scim-User1-${MARK}@example.test`;     // mixed case on purpose: matched case-insensitively
const U1_RENAMED = `scim-user1-renamed-${MARK}@example.test`;
const U2 = `scim-user2-${MARK}@example.test`;
const U_SUPER_REQ = `scim-superreq-${MARK}@example.test`;
const EXT_ID = `okta-${MARK}`;
const PER_TOKEN_LIMIT = 60;

const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
const LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const FORBIDDEN_KEYS = ["passwordHash", "password_hash", "mfaSecret", "mfa_secret", "backupCodes", "backup_codes", "tokenHash", "token_hash", "password"];

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
  console.log(`\n${inCi ? "✗ FAIL" : "⚠️  NOT VERIFIED"} — no reachable Postgres at DATABASE_URL (${e?.message ?? e}).\n`);
  process.exit(inCi ? 1 : 0);
}

// ── Server lifecycle ─────────────────────────────────────────────────────────
let child: ChildProcess | null = null;
function killServer(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
  child = null;
}
process.on("exit", killServer);

async function boot(extraEnv: Record<string, string>): Promise<boolean> {
  killServer();
  child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
    cwd: root,
    env: {
      ...process.env,
      DATABASE_URL,
      PORT: String(PORT),
      NODE_ENV: "development",
      FIELD_ENCRYPTION_KEY: "0".repeat(64),
      SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
      SYSLOG_ENABLED: "false",
      SCIM_ENABLED: "",
      ...extraEnv,
    },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,
  });
  for (let i = 0; i < 180; i++) {
    try { if ((await fetch(`${BASE}/api/health`)).ok) return true; } catch { /* not up */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return false;
}
// The old process may still hold the port for a moment after SIGKILL.
async function waitPortFree(): Promise<void> {
  for (let i = 0; i < 30; i++) {
    try { await fetch(`${BASE}/api/health`); } catch { return; }
    await new Promise((r) => setTimeout(r, 500));
  }
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────
/** All bodies seen from /scim/v2 and /api/scim, scanned for secret keys at the end. */
const seenBodies: Array<{ where: string; body: any }> = [];

function makeSession() {
  let cookie = "";
  const api = async (path: string, opts: { method?: string; body?: any; headers?: Record<string, string> } = {}) => {
    const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest", ...(opts.headers ?? {}) };
    if (cookie) headers.cookie = cookie;
    const r = await fetch(`${BASE}${path}`, {
      method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const sc = (r.headers as any).getSetCookie?.() ?? [];
    if (sc.length) cookie = sc.map((c: string) => c.split(";")[0]).join("; ");
    let json: any = null;
    try { json = JSON.parse(await r.text()); } catch { /* not json */ }
    if (path.startsWith("/api/scim")) seenBodies.push({ where: `${opts.method ?? "GET"} ${path}`, body: json });
    return { status: r.status, json };
  };
  return { api, cookie: () => cookie };
}

async function scim(token: string | null, method: string, path: string, body?: any, opts: { contentType?: string; raw?: string; cookie?: string } = {}) {
  const headers: Record<string, string> = {};
  if (token) headers.authorization = `Bearer ${token}`;
  if (opts.cookie) headers.cookie = opts.cookie;
  if (body !== undefined || opts.raw !== undefined) headers["content-type"] = opts.contentType ?? "application/scim+json";
  const r = await fetch(`${SCIM}${path}`, { method, headers, body: opts.raw ?? (body !== undefined ? JSON.stringify(body) : undefined) });
  const text = await r.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  seenBodies.push({ where: `${method} ${path}`, body: json });
  return { status: r.status, json, contentType: r.headers.get("content-type") ?? "", location: r.headers.get("location") };
}

function findForbiddenKeys(v: any, path = "", out: string[] = []): string[] {
  if (Array.isArray(v)) v.forEach((x, i) => findForbiddenKeys(x, `${path}[${i}]`, out));
  else if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      if (FORBIDDEN_KEYS.includes(k)) out.push(`${path}.${k}`);
      findForbiddenKeys(x, `${path}.${k}`, out);
    }
  }
  return out;
}

const isScimError = (r: { status: number; json: any }, status: number) =>
  r.status === status && Array.isArray(r.json?.schemas) && r.json.schemas.includes(ERROR_SCHEMA) && r.json.status === String(status);

// ── Seed: two tenants, two admins, one superadmin ────────────────────────────
const bcrypt = (await import("bcrypt")).default;
const hash = await bcrypt.hash(PASS, 10);
for (const [id, name] of [[TENANT_A, "SCIM tenant A"], [TENANT_B, "SCIM tenant B"]] as const) {
  await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [id, `${name} ${MARK}`, "scim-gate@example.test"]);
}
async function mkUser(email: string, role: string, tenant: string): Promise<string> {
  const r = await client.query(
    `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
     VALUES ($1,'Scim',$2,$3,$4,true,0,NULL,now(),'2.0') RETURNING id`,
    [email, hash, role, tenant]);
  return r.rows[0].id;
}
async function userRow(where: string, param: string): Promise<any> {
  const r = await client.query(`SELECT id, email, first_name, last_name, role, role_id, tenant_id, is_active, password_hash, scim_managed, scim_external_id FROM users WHERE ${where} = $1`, [param]);
  return r.rows[0] ?? null;
}
async function liveSessionCount(userId: string): Promise<number> {
  const r = await client.query(`SELECT COUNT(*)::int AS n FROM sessions WHERE sess->>'nativeUserId' = $1`, [userId]);
  return r.rows[0].n;
}
async function auditEventCount(eventType: string, resourceId?: string): Promise<number> {
  // The durable write is fire-and-forget; give it a moment.
  for (let i = 0; i < 20; i++) {
    const r = await client.query(
      `SELECT COUNT(*)::int AS n FROM security_audit_events WHERE tenant_id = $1 AND event_type = $2 AND ($3::text IS NULL OR resource_id = $3)`,
      [TENANT_A, eventType, resourceId ?? null]);
    if (r.rows[0].n > 0) return r.rows[0].n;
    await new Promise((res) => setTimeout(res, 150));
  }
  return 0;
}

const cleanupEmails = [ADMIN_A, ADMIN_B, SUPER_A, U1, U1_RENAMED, U2, U_SUPER_REQ];
async function cleanup(): Promise<void> {
  for (const t of [TENANT_A, TENANT_B]) {
    await client.query("DELETE FROM session_audit WHERE tenant_id = $1", [t]);
    await client.query("DELETE FROM security_audit_events WHERE tenant_id = $1", [t]);
  }
  const ids = (await client.query(`SELECT id FROM users WHERE tenant_id = ANY($1)`, [[TENANT_A, TENANT_B]])).rows.map((r: any) => r.id);
  if (ids.length) await client.query(`DELETE FROM sessions WHERE sess->>'nativeUserId' = ANY($1)`, [ids]);
  for (const e of cleanupEmails) await client.query("DELETE FROM login_events WHERE email = $1", [e]);
  await client.query(`DELETE FROM users WHERE tenant_id = ANY($1)`, [[TENANT_A, TENANT_B]]);
  for (const t of [TENANT_A, TENANT_B]) await client.query("DELETE FROM tenants WHERE id = $1", [t]); // scim_tokens cascade
}

try {
  const adminAId = await mkUser(ADMIN_A, "admin", TENANT_A);
  await mkUser(ADMIN_B, "admin", TENANT_B);
  const superAId = await mkUser(SUPER_A, "superadmin", TENANT_A);

  // ═══ Phase 0: the feature is off by default ═══════════════════════════════
  console.log("\n── Phase 0: SCIM_ENABLED unset — the surface does not exist ──");
  ok(await boot({}), "the server boots with SCIM disabled (default)");
  {
    const adminA = makeSession();
    ok((await adminA.api("/api/auth/login", { body: { email: ADMIN_A, password: PASS } })).status === 200, "tenant A admin can log in");
    const mint = await adminA.api("/api/scim/tokens", { body: { name: "should not mint" } });
    ok(mint.status === 503 && mint.json?.error === "scim_disabled", `minting a token while disabled is refused with 503 scim_disabled (got ${mint.status})`);
    ok(mint.json?.token === undefined, "…and no token is returned");
    const list = await adminA.api("/api/scim/tokens");
    ok(list.status === 200 && Array.isArray(list.json), "listing tokens still works while disabled (an operator can see what exists)");
    const shaped = `exsiem_scim_${"a".repeat(64)}`;
    const spc = await scim(shaped, "GET", "/ServiceProviderConfig");
    ok(spc.status === 404, `/scim/v2 is a 404 while disabled, even with a well-formed bearer (got ${spc.status})`);
    const tokenRows = await client.query("SELECT COUNT(*)::int AS n FROM scim_tokens WHERE tenant_id = $1", [TENANT_A]);
    ok(tokenRows.rows[0].n === 0, "no scim_tokens row was written");
    ok((await client.query("SELECT to_regclass('public.scim_tokens') AS t")).rows[0].t === "scim_tokens", "boot created scim_tokens (ensureScimSchema ran)");
    const cols = (await client.query("SELECT column_name FROM information_schema.columns WHERE table_name = 'users' AND column_name IN ('scim_managed','scim_external_id')")).rows.length;
    ok(cols === 2, "boot added users.scim_managed and users.scim_external_id");
  }
  killServer();
  await waitPortFree();

  // ═══ Phase 1: enabled ═════════════════════════════════════════════════════
  console.log("\n── Phase 1: SCIM_ENABLED=true ──");
  ok(await boot({ SCIM_ENABLED: "true", SCIM_RATE_LIMIT_PER_MIN: String(PER_TOKEN_LIMIT) }), "the server boots with SCIM enabled");

  const adminA = makeSession();
  const adminB = makeSession();
  ok((await adminA.api("/api/auth/login", { body: { email: ADMIN_A, password: PASS } })).status === 200, "tenant A admin logs in");
  ok((await adminB.api("/api/auth/login", { body: { email: ADMIN_B, password: PASS } })).status === 200, "tenant B admin logs in");

  // ── 1. Token lifecycle ────────────────────────────────────────────────────
  console.log("\n── 1. Tokens: minted once, listed masked, tenant-bound ──");
  const mintA = await adminA.api("/api/scim/tokens", { body: { name: "okta prod", maxRole: "analyst" } });
  ok(mintA.status === 201 && typeof mintA.json?.token === "string", `admin A mints a token (got ${mintA.status}: ${JSON.stringify(mintA.json)?.slice(0, 120)})`);
  const tokenA: string = mintA.json?.token ?? "";
  const tokenAId: string = mintA.json?.id ?? "";
  ok(/^exsiem_scim_[0-9a-f]{64}$/.test(tokenA), "the token has the exsiem_scim_ + 256-bit shape");
  ok(mintA.json?.maxRole === "analyst" && mintA.json?.tenantId === TENANT_A, "the token carries its ceiling and tenant");
  ok(typeof mintA.json?.baseUrl === "string" && mintA.json.baseUrl.endsWith("/scim/v2"), "the response tells the operator the base URL to paste into the IdP");
  {
    const row = (await client.query("SELECT token_hash, token_prefix, max_role FROM scim_tokens WHERE id = $1", [tokenAId])).rows[0];
    ok(row?.token_hash === crypto.createHash("sha256").update(tokenA).digest("hex"), "only the SHA-256 of the token is stored");
    ok(row?.token_hash !== tokenA && !row?.token_prefix.includes(tokenA.slice(20)), "neither column holds the raw secret");
  }
  const mintSuper = await adminA.api("/api/scim/tokens", { body: { name: "too high", maxRole: "superadmin" } });
  ok(mintSuper.status === 400, `a superadmin ceiling is refused (got ${mintSuper.status})`);
  const mintB = await adminB.api("/api/scim/tokens", { body: { name: "entra", maxRole: "admin" } });
  ok(mintB.status === 201, "admin B mints a token for tenant B (ceiling admin)");
  const tokenB: string = mintB.json?.token ?? "";
  const mintC = await adminA.api("/api/scim/tokens", { body: { name: "limiter probe", maxRole: "viewer" } });
  const tokenC: string = mintC.json?.token ?? "";
  ok(mintC.status === 201, "admin A mints a second token (for the limiter probe)");

  const listA = await adminA.api("/api/scim/tokens");
  ok(listA.status === 200 && Array.isArray(listA.json), "admin A lists tokens");
  const listIds = new Set((listA.json ?? []).map((t: any) => t.id));
  ok(listIds.has(tokenAId) && listIds.has(mintC.json?.id) && !listIds.has(mintB.json?.id), "the list holds tenant A's tokens and not tenant B's");
  ok((listA.json ?? []).every((t: any) => t.token === undefined && t.tokenHash === undefined && typeof t.tokenPrefix === "string"), "the list is masked: prefix only, never the token or its hash");
  const crossRevoke = await adminB.api(`/api/scim/tokens/${tokenAId}`, { method: "DELETE" });
  ok(crossRevoke.status === 404, `admin B cannot revoke tenant A's token (got ${crossRevoke.status})`);
  ok((await client.query("SELECT revoked_at FROM scim_tokens WHERE id = $1", [tokenAId])).rows[0]?.revoked_at === null, "…and it is not revoked");

  // ── 2. Bearer only ────────────────────────────────────────────────────────
  console.log("\n── 2. /scim/v2 accepts a bearer and nothing else ──");
  {
    const noAuth = await scim(null, "GET", "/Users");
    ok(isScimError(noAuth, 401), `no bearer → 401 with a SCIM error body (got ${noAuth.status})`);
    const cookieOnly = await scim(null, "GET", "/Users", undefined, { cookie: adminA.cookie() });
    ok(isScimError(cookieOnly, 401), `an admin session cookie alone → 401 (got ${cookieOnly.status})`);
    const unknown = await scim(`exsiem_scim_${"b".repeat(64)}`, "GET", "/Users");
    ok(isScimError(unknown, 401), `a well-formed unknown token → 401 (got ${unknown.status})`);
    const garbage = await scim("not-a-token", "GET", "/Users");
    ok(isScimError(garbage, 401), `a malformed bearer → 401 (got ${garbage.status})`);
    const spc = await scim(tokenA, "GET", "/ServiceProviderConfig");
    ok(spc.status === 200 && spc.json?.patch?.supported === true && spc.json?.bulk?.supported === false, "ServiceProviderConfig advertises PATCH and no bulk");
    ok(spc.contentType.includes("application/scim+json"), `responses are application/scim+json (got ${spc.contentType})`);
    ok((await scim(tokenA, "GET", "/ResourceTypes")).json?.Resources?.[0]?.id === "User", "ResourceTypes lists User");
    ok((await scim(tokenA, "GET", "/Schemas")).json?.Resources?.[0]?.id === USER_SCHEMA, "Schemas lists the core User schema");
    ok((await scim(tokenA, "GET", "/Groups")).status === 404, "an unknown /scim path is a 404, not the SPA");
  }

  // ── 3. Create, with the ceiling ──────────────────────────────────────────
  console.log("\n── 3. Create: the requested role is clamped to the token's ceiling ──");
  const create = await scim(tokenA, "POST", "/Users", {
    schemas: [USER_SCHEMA], userName: U1, externalId: EXT_ID, active: true,
    name: { givenName: "Sam", familyName: "Idp" },
    emails: [{ value: `ignored-${MARK}@example.test`, type: "work", primary: true }],
    roles: [{ value: "admin", primary: true }],
  });
  ok(create.status === 201 && typeof create.json?.id === "string", `POST /Users answers 201 (got ${create.status}: ${JSON.stringify(create.json)?.slice(0, 160)})`);
  const u1Id: string = create.json?.id ?? "";
  ok(typeof create.location === "string" && create.location.endsWith(`/Users/${u1Id}`), "…with a Location header");
  ok(create.json?.roles?.[0]?.value === "analyst", `the response role is the CEILING, not the request (got ${create.json?.roles?.[0]?.value})`);
  ok(create.json?.userName === U1 && create.json?.externalId === EXT_ID && create.json?.active === true, "userName / externalId / active round-trip");
  {
    const row = await userRow("id", u1Id);
    ok(row?.role === "analyst", `the STORED role is analyst (clamped from admin) (got ${row?.role})`);
    ok(row?.tenant_id === TENANT_A, "the user is in the token's tenant");
    ok(row?.scim_managed === true && row?.scim_external_id === EXT_ID, "the row is marked SCIM-managed with the IdP's externalId");
    ok(row?.password_hash === null, "no password was generated");
    ok(row?.email === U1, "the email is stored as the IdP sent it (emails[] was ignored)");
    ok(row?.first_name === "Sam" && row?.last_name === "Idp", "name parts landed");
  }
  const createSuper = await scim(tokenA, "POST", "/Users", { schemas: [USER_SCHEMA], userName: U_SUPER_REQ, roles: [{ value: "superadmin" }] });
  ok(isScimError(createSuper, 400) && createSuper.json?.scimType === "invalidValue", `asking for superadmin is refused with 400 invalidValue (got ${createSuper.status})`);
  ok((await userRow("email", U_SUPER_REQ)) === null, "…and no row was created");
  const dup = await scim(tokenA, "POST", "/Users", { schemas: [USER_SCHEMA], userName: U1.toLowerCase() });
  ok(isScimError(dup, 409) && dup.json?.scimType === "uniqueness", `a duplicate userName (any case) is 409 uniqueness (got ${dup.status})`);
  const create2 = await scim(tokenA, "POST", "/Users", { schemas: [USER_SCHEMA], userName: U2 }, { contentType: "application/json" });
  ok(create2.status === 201 && create2.json?.roles?.[0]?.value === "viewer", `a plain application/json body is parsed too; no roles → viewer (got ${create2.status}, ${create2.json?.roles?.[0]?.value})`);
  const _u2Id: string = create2.json?.id ?? "";
  const bad = await scim(tokenA, "POST", "/Users", { schemas: [USER_SCHEMA], userName: "not-an-email" });
  ok(isScimError(bad, 400), "a userName that is not an email is 400");

  // ── 4. Filters and pagination ────────────────────────────────────────────
  console.log("\n── 4. Filters ──");
  {
    const byName = await scim(tokenA, "GET", `/Users?filter=${encodeURIComponent(`userName eq "${U1.toUpperCase()}"`)}`);
    ok(byName.status === 200 && byName.json?.totalResults === 1 && byName.json?.Resources?.[0]?.id === u1Id, `userName eq (case-insensitive) finds exactly the user (got ${byName.status}, total ${byName.json?.totalResults})`);
    ok(byName.json?.schemas?.includes(LIST_SCHEMA) && byName.json?.startIndex === 1 && byName.json?.itemsPerPage === 1, "…as a ListResponse");
    const byExt = await scim(tokenA, "GET", `/Users?filter=${encodeURIComponent(`externalId eq "${EXT_ID}"`)}`);
    ok(byExt.json?.totalResults === 1 && byExt.json?.Resources?.[0]?.id === u1Id, "externalId eq finds the user");
    const none = await scim(tokenA, "GET", `/Users?filter=${encodeURIComponent(`userName eq "nobody-${MARK}@example.test"`)}`);
    ok(none.json?.totalResults === 0 && none.json?.Resources?.length === 0, "an unknown userName is an empty list, not an error");
    const unsupported = await scim(tokenA, "GET", `/Users?filter=${encodeURIComponent('title eq "x"')}`);
    ok(isScimError(unsupported, 400) && unsupported.json?.scimType === "invalidFilter", "an unsupported filter is 400 invalidFilter, never the whole directory");
    const all = await scim(tokenA, "GET", "/Users?count=200");
    const emails = new Set((all.json?.Resources ?? []).map((r: any) => r.userName));
    ok(all.json?.totalResults >= 3 && emails.has(U1) && emails.has(U2) && emails.has(ADMIN_A), "the unfiltered list holds tenant A's users");
    ok(!emails.has(ADMIN_B), "…and NOT tenant B's");
    ok(!emails.has(SUPER_A), "…and NOT the superadmin, who is invisible to SCIM");
    const page = await scim(tokenA, "GET", "/Users?startIndex=2&count=1");
    ok(page.json?.startIndex === 2 && page.json?.itemsPerPage === 1 && page.json?.Resources?.length === 1, "startIndex/count paginate");
    const one = await scim(tokenA, "GET", `/Users/${u1Id}`);
    ok(one.status === 200 && one.json?.id === u1Id && one.json?.meta?.resourceType === "User", "GET /Users/:id returns the resource");
  }

  // ── 5. Deactivate through PATCH — and the session dies with it ───────────
  console.log("\n── 5. PATCH active=false deactivates AND ends the live session ──");
  await client.query("UPDATE users SET password_hash = $1, eula_accepted_at = now(), eula_version = '2.0' WHERE id = $2", [hash, u1Id]);
  const u1 = makeSession();
  ok((await u1.api("/api/auth/login", { body: { email: U1, password: PASS } })).status === 200, "the provisioned user (given a password out of band) can log in");
  ok((await u1.api("/api/auth/user")).status === 200, "…and has a working session");
  ok((await liveSessionCount(u1Id)) >= 1, "…backed by a session-store row");
  {
    const patch = await scim(tokenA, "PATCH", `/Users/${u1Id}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "replace", value: { active: false } }] });
    ok(patch.status === 200 && patch.json?.active === false, `PATCH replace {active:false} answers 200 active=false (got ${patch.status})`);
    ok((await userRow("id", u1Id))?.is_active === false, "the row is deactivated");
    ok((await liveSessionCount(u1Id)) === 0, "the user's session-store rows are gone");
    const audit = await client.query(`SELECT COUNT(*)::int AS n FROM session_audit WHERE user_id = $1 AND revoked_at IS NOT NULL`, [u1Id]);
    ok(audit.rows[0].n >= 1, "the session-audit row is marked revoked");
    const stale = await u1.api("/api/auth/user");
    ok(stale.status === 401 || stale.status === 403, `the old cookie is refused (got ${stale.status})`);
    const relogin = await makeSession().api("/api/auth/login", { body: { email: U1, password: PASS } });
    ok(relogin.status === 403, `a fresh login is refused as deactivated (got ${relogin.status})`);
  }
  {
    // Entra's spelling: capitalised op, path form, string boolean.
    const react = await scim(tokenA, "PATCH", `/Users/${u1Id}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "Replace", path: "active", value: "True" }] });
    ok(react.status === 200 && react.json?.active === true, "Entra-style {op:'Replace', path:'active', value:'True'} reactivates");
    ok((await userRow("id", u1Id))?.is_active === true, "…in the row");
    const back = await makeSession().api("/api/auth/login", { body: { email: U1, password: PASS } });
    ok(back.status === 200, "…and the user can log in again");
    const name = await scim(tokenA, "PATCH", `/Users/${u1Id}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "replace", path: "name.givenName", value: "Samantha" }] });
    ok(name.status === 200 && (await userRow("id", u1Id))?.first_name === "Samantha", "PATCH name.givenName lands in the row");
    const promote = await scim(tokenA, "PATCH", `/Users/${u1Id}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "add", path: "roles", value: [{ value: "admin", primary: true }] }] });
    ok(promote.status === 200 && promote.json?.roles?.[0]?.value === "analyst" && (await userRow("id", u1Id))?.role === "analyst", "a PATCH promotion above the ceiling is clamped (stored role stays analyst)");
    const badPath = await scim(tokenA, "PATCH", `/Users/${u1Id}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "replace", path: "tenantId", value: TENANT_B }] });
    ok(isScimError(badPath, 400) && badPath.json?.scimType === "invalidPath", "a PATCH to an attribute SCIM does not own (tenantId) is 400 invalidPath");
    ok((await userRow("id", u1Id))?.tenant_id === TENANT_A, "…and the tenant is untouched");
  }

  // ── 6. PUT replaces what the IdP manages, and leaves the role alone ──────
  console.log("\n── 6. PUT ──");
  {
    const put = await scim(tokenA, "PUT", `/Users/${u1Id}`, { schemas: [USER_SCHEMA], userName: U1_RENAMED, name: { givenName: "Sam", familyName: "Renamed" }, externalId: `${EXT_ID}-2`, active: true });
    ok(put.status === 200 && put.json?.userName === U1_RENAMED, `PUT answers 200 with the new userName (got ${put.status})`);
    const row = await userRow("id", u1Id);
    ok(row?.email === U1_RENAMED && row?.last_name === "Renamed" && row?.scim_external_id === `${EXT_ID}-2`, "the row carries the replaced attributes");
    ok(row?.role === "analyst", "a PUT without roles does not change the role");
  }

  // ── 7. Tenant isolation ──────────────────────────────────────────────────
  console.log("\n── 7. A tenant B token cannot see or touch tenant A's user ──");
  {
    const before = await userRow("id", u1Id);
    ok(isScimError(await scim(tokenB, "GET", `/Users/${u1Id}`), 404), "GET /Users/:id from tenant B is 404");
    ok(isScimError(await scim(tokenB, "PATCH", `/Users/${u1Id}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "replace", value: { active: false } }] }), 404), "PATCH from tenant B is 404");
    ok(isScimError(await scim(tokenB, "PUT", `/Users/${u1Id}`, { schemas: [USER_SCHEMA], userName: U1_RENAMED, active: false }), 404), "PUT from tenant B is 404");
    ok(isScimError(await scim(tokenB, "DELETE", `/Users/${u1Id}`), 404), "DELETE from tenant B is 404");
    const after = await userRow("id", u1Id);
    ok(after?.is_active === true && after?.email === before?.email && after?.role === before?.role, "…and nothing about the user changed");
    const lookup = await scim(tokenB, "GET", `/Users?filter=${encodeURIComponent(`userName eq "${U1_RENAMED}"`)}`);
    ok(lookup.status === 200 && lookup.json?.totalResults === 0, "a tenant B lookup by userName finds nothing");
    const listB = await scim(tokenB, "GET", "/Users?count=200");
    const emailsB = new Set((listB.json?.Resources ?? []).map((r: any) => r.userName));
    ok(emailsB.has(ADMIN_B) && !emailsB.has(U1_RENAMED) && !emailsB.has(ADMIN_A), "tenant B's list is tenant B only");
  }

  // ── 8. The ceiling also protects EXISTING users, and superadmins are invisible
  console.log("\n── 8. Ceiling on existing users; superadmins invisible ──");
  {
    const delAdmin = await scim(tokenA, "DELETE", `/Users/${adminAId}`);
    ok(isScimError(delAdmin, 403), `an analyst-ceiling token cannot deactivate the tenant admin (got ${delAdmin.status})`);
    const demote = await scim(tokenA, "PATCH", `/Users/${adminAId}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "replace", value: { active: false } }] });
    ok(isScimError(demote, 403), "…nor PATCH them inactive");
    ok((await userRow("id", adminAId))?.is_active === true, "the admin is still active");
    ok((await adminA.api("/api/auth/user")).status === 200, "…and the admin's session still works");
    ok(isScimError(await scim(tokenA, "GET", `/Users/${superAId}`), 404), "a superadmin in the tenant is a 404 by id");
    ok(isScimError(await scim(tokenA, "PATCH", `/Users/${superAId}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "replace", value: { active: false } }] }), 404), "…and cannot be modified");
    ok((await userRow("id", superAId))?.is_active === true, "the superadmin is untouched");
    // Tenant B's admin-ceiling token CAN manage its own admin — the ceiling is a ceiling, not a ban.
    const adminBId = (await userRow("email", ADMIN_B))?.id;
    const touchB = await scim(tokenB, "PATCH", `/Users/${adminBId}`, { schemas: [PATCH_SCHEMA], Operations: [{ op: "replace", path: "name.familyName", value: "Managed" }] });
    ok(touchB.status === 200 && (await userRow("id", adminBId))?.last_name === "Managed", "an admin-ceiling token may edit an admin in its own tenant");
  }

  // ── 9. DELETE deactivates, never deletes ─────────────────────────────────
  console.log("\n── 9. DELETE deactivates ──");
  {
    const u1b = makeSession();
    ok((await u1b.api("/api/auth/login", { body: { email: U1_RENAMED, password: PASS } })).status === 200, "the user logs in once more");
    const del = await scim(tokenA, "DELETE", `/Users/${u1Id}`);
    ok(del.status === 204, `DELETE /Users/:id answers 204 (got ${del.status})`);
    const row = await userRow("id", u1Id);
    ok(row !== null, "the row still exists");
    ok(row?.is_active === false, "…deactivated");
    ok((await liveSessionCount(u1Id)) === 0, "…with its sessions revoked");
    const after = await scim(tokenA, "GET", `/Users/${u1Id}`);
    ok(after.status === 200 && after.json?.active === false, "GET /Users/:id still resolves, active=false");
    ok((await makeSession().api("/api/auth/login", { body: { email: U1_RENAMED, password: PASS } })).status === 403, "login is refused");
  }

  // ── 10. Body cap and per-token limiter ───────────────────────────────────
  console.log("\n── 10. Body cap and rate limit ──");
  {
    const big = await scim(tokenA, "POST", "/Users", undefined, { raw: JSON.stringify({ schemas: [USER_SCHEMA], userName: U2, pad: "x".repeat(70 * 1024) }) });
    ok(big.status === 413, `a 70 KB body is refused with 413 (got ${big.status})`);
    // Aligned one-minute windows: do not start a burst right before a boundary.
    const intoWindow = Date.now() % 60_000;
    if (intoWindow > 50_000) await new Promise((r) => setTimeout(r, 60_000 - intoWindow + 200));
    const statuses: number[] = [];
    for (let i = 0; i < PER_TOKEN_LIMIT + 5; i++) statuses.push((await scim(tokenC, "GET", "/ServiceProviderConfig")).status);
    const first429 = statuses.indexOf(429);
    ok(statuses.slice(0, 10).every((s) => s === 200), "the probe token's first requests succeed");
    ok(first429 !== -1 && first429 >= PER_TOKEN_LIMIT - 2 && statuses.slice(first429).every((s) => s === 429),
      `the per-token limiter trips at ~${PER_TOKEN_LIMIT} requests/min and stays tripped (first 429 at #${first429 + 1})`);
    const last = await scim(tokenC, "GET", "/ServiceProviderConfig");
    ok(isScimError(last, 429) && last.json?.scimType === "tooMany", "a 429 is a SCIM error body with scimType tooMany");
    ok((await scim(tokenA, "GET", "/ServiceProviderConfig")).status === 200, "…and another token in the same tenant is unaffected");
  }

  // ── 11. Revocation ───────────────────────────────────────────────────────
  console.log("\n── 11. A revoked token is 401 ──");
  {
    const revoke = await adminA.api(`/api/scim/tokens/${tokenAId}`, { method: "DELETE" });
    ok(revoke.status === 200 && revoke.json?.success === true, `admin A revokes the token (got ${revoke.status})`);
    const afterRevoke = await scim(tokenA, "GET", "/Users");
    ok(isScimError(afterRevoke, 401), `the revoked token is 401 with a SCIM error body (got ${afterRevoke.status})`);
    const again = await adminA.api(`/api/scim/tokens/${tokenAId}`, { method: "DELETE" });
    ok(again.status === 200, "revoking twice is idempotent");
    const listAfter = await adminA.api("/api/scim/tokens");
    ok((listAfter.json ?? []).find((t: any) => t.id === tokenAId)?.revokedAt != null, "the list shows it revoked");
  }

  // ── 12. Audit ────────────────────────────────────────────────────────────
  console.log("\n── 12. Durable audit rows ──");
  ok((await auditEventCount("scim_token_created")) >= 2, "scim_token_created reached security_audit_events");
  ok((await auditEventCount("scim_token_revoked", tokenAId)) >= 1, "scim_token_revoked reached security_audit_events with the token as resource");
  ok((await auditEventCount("scim_user_created", u1Id)) >= 1, "scim_user_created reached security_audit_events with the user as resource");
  ok((await auditEventCount("scim_user_deactivated", u1Id)) >= 1, "scim_user_deactivated reached security_audit_events");
  ok((await auditEventCount("scim_user_updated", u1Id)) >= 1, "scim_user_updated reached security_audit_events");

  // ── 13. No secret anywhere ───────────────────────────────────────────────
  console.log("\n── 13. No secret field in any SCIM or token response ──");
  {
    const leaks = seenBodies.flatMap(({ where, body }) => findForbiddenKeys(body).map((k) => `${where}: ${k}`));
    ok(seenBodies.length > 60, `${seenBodies.length} response bodies were captured`);
    ok(leaks.length === 0, `no response carried a secret field${leaks.length ? ` — ${leaks.slice(0, 5).join("; ")}` : ""}`);
    const raw = JSON.stringify(seenBodies.map((b) => b.body));
    ok(!raw.includes(hash), "no response carried a password hash value");
    ok(!raw.includes(crypto.createHash("sha256").update(tokenA).digest("hex")), "no response carried a token hash value");
  }
} finally {
  killServer();
  try { await cleanup(); } catch (e: any) { console.log(`  (cleanup: ${e?.message ?? e})`); }
  await client.end();
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  SCIM provisioning gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("Failures:");
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
console.log("✅ SCIM provisioning is bearer-only, tenant-bound, ceiling-clamped, deactivate-not-delete, and leaks nothing.");
process.exit(0);
