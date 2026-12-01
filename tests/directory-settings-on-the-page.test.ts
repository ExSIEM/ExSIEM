/** ExSIEM — release regression test. */
/**
 * The on-premises directory (LDAP) and the SCIM switch are set on the Single
 * sign-on page, not in .env — and the page's "Sync" works.
 *
 * WHAT WAS WRONG (2.1405.0):
 *   - "Sync Users from LDAP" 400'd on every click. The page sent port 389 in
 *     the body, which counted as naming a target, and the server then asked
 *     for a password the page never sends.
 *   - The page told admins to set LDAP_BIND_PW and LDAP_ENABLED. The server
 *     reads LDAP_BIND_PASSWORD and nothing reads LDAP_ENABLED, so following
 *     the page left the bind password empty.
 *   - LDAP and SCIM could only be changed by editing .env and restarting.
 *
 * WHAT THIS DRIVES. The real route handlers (registerRoutes) against a real
 * database, as a tenant admin and a superadmin, plus the page source for what
 * it sends. The saved directory points at 127.0.0.1:1, where nothing listens:
 * a sync reaches the directory code and reports a connection error, and no
 * real directory is touched. Whatever LDAP / SCIM settings the database held
 * before are put back afterwards.
 *
 * Run: DATABASE_URL=… npx tsx tests/directory-settings-on-the-page.test.ts
 */
import express from "express";
import pg from "pg";
import { readFileSync } from "node:fs";
import { randomBytes, randomUUID } from "node:crypto";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route handlers against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
// This gate decides where the directory and SCIM come from; the runner's own
// environment must not.
for (const k of Object.keys(process.env)) if (k.startsWith("LDAP_")) delete process.env[k];
delete process.env.SCIM_ENABLED;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenant = `dir-${S}`;
const admin = randomUUID();
const superUser = randomUUID();
const SECRET = `gate-bind-secret-${S}`;
const KEYS = ["directory.ldap", "directory.scim.enabled"];
let SESSION: Record<string, any> | null = null;

console.log("\n=== the page ===");
{
  const page = readFileSync(new URL("../client/src/pages/sso-config.tsx", import.meta.url), "utf8");
  ok(!/LDAP_BIND_PW\b/.test(page) && !/LDAP_ENABLED/.test(page), "the page no longer names LDAP_BIND_PW or LDAP_ENABLED (nothing reads either)");
  ok(/send\("\/api\/ldap\/sync", "POST", \{\}\)/.test(page), "Sync sends an empty body, so the server uses the saved connection");
  const syncCall = page.slice(page.indexOf('"/api/ldap/sync"') - 200, page.indexOf('"/api/ldap/sync"') + 60);
  ok(!/port:\s*389/.test(syncCall), "…and no port, which would make the server demand a password the page never sends");
  // (PUBLIC_BASE_URL is still an .env setting, and the SSO wizard rightly says so.)
  ok(!/SCIM_ENABLED=true<\/code> to the server/.test(page) && !/LDAP is set in the server's environment/.test(page) && !/LDAP config is read from environment variables/.test(page),
    "neither the LDAP nor the SCIM card tells the admin to edit .env and restart");
  ok(/send\("\/api\/ldap\/config", "PUT"/.test(page) && /apiJson\("\/api\/scim\/status", "PUT"/.test(page), "the page saves the directory and switches SCIM itself");
  ok(!/SSO \/ LDAP Configuration/.test(page), "the page is titled Single sign-on, not SSO / LDAP Configuration");
}

console.log("\n=== validation ===");
{
  const { validateLdapSettings } = await import("../server/directorySettings");
  const empty = validateLdapSettings({});
  ok(empty.errors.length >= 3 && empty.errors.some((e) => /host/.test(e)) && empty.errors.some((e) => /base DN/.test(e)) && empty.errors.some((e) => /service account/.test(e)),
    `an empty form names the three missing fields in the admin's terms  [${empty.errors.length}]`);
  ok(validateLdapSettings({ useSsl: true, host: "dc", baseDn: "b", bindDn: "c" }).settings.port === 636, "LDAPS with no port uses 636");
  ok(validateLdapSettings({ host: "ldaps://dc01.example.com/", baseDn: "b", bindDn: "c" }).settings.host === "dc01.example.com", "a pasted ldaps:// URL is reduced to its host");
  ok(validateLdapSettings({ host: "dc", baseDn: "b", bindDn: "c", userFilter: "objectClass=user" }).errors.some((e) => /user filter/.test(e)), "a filter without parentheses is refused");
}

async function main() {
  const prior = await pool.query(`SELECT key, value FROM system_settings WHERE key = ANY($1)`, [KEYS]);
  await pool.query(`DELETE FROM system_settings WHERE key = ANY($1)`, [KEYS]);

  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (who: string | null, method: string, path: string, body?: unknown) => {
    SESSION = who ? { nativeUserId: who, loginAt: Date.now() } : null;
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any = {};
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: res.status, body: json, text };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `Directory settings gate ${S}`, `${tenant}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Tenant','Admin',$3,'admin')`, [admin, `dir-admin-${S}@example.test`, tenant]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Platform','Operator',$3,'superadmin')`, [superUser, `dir-super-${S}@example.test`, tenant]);

    console.log("\n=== LDAP: saved on the page ===");
    const none = await api(admin, "GET", "/api/ldap/config");
    ok(none.status === 200 && none.body?.source === "none", `with nothing saved and no LDAP_* set, the source is none  [${none.status} ${none.body?.source}]`);

    const target = { host: "127.0.0.1", port: 1, useSsl: false, baseDn: "DC=gate,DC=example", bindDn: "CN=svc,DC=gate,DC=example" };
    const saved = await api(superUser, "PUT", "/api/ldap/config", { ...target, bindPassword: SECRET });
    ok(saved.status === 200 && saved.body?.source === "database" && saved.body?.bindPasswordSet === true, `a superadmin saves the directory on the page  [${saved.status} ${saved.body?.message ?? ""}]`);
    ok(!saved.text.includes(SECRET) && !("bindPassword" in (saved.body ?? {})), "…and the password is not in the answer");
    const read = await api(admin, "GET", "/api/ldap/config");
    ok(read.status === 200 && read.body?.host === "127.0.0.1" && !read.text.includes(SECRET), `an admin reads it back without the password  [${read.status}]`);
    const row = await pool.query(`SELECT value FROM system_settings WHERE key = 'directory.ldap'`);
    ok(row.rowCount === 1 && !String(row.rows[0].value).includes(SECRET) && /"bindPasswordEnc":"[0-9a-f]+:/.test(row.rows[0].value), "the stored row holds the password encrypted, never in clear");

    const tenantSave = await api(admin, "PUT", "/api/ldap/config", { ...target, bindPassword: "x" });
    ok(tenantSave.status === 403, `a tenant admin cannot change the directory  [${tenantSave.status}]`);

    // The defect: the page's Sync 400'd on every click.
    const sync = await api(superUser, "POST", "/api/ldap/sync", {});
    ok(sync.status === 200 && Array.isArray(sync.body?.errors), `Sync with the page's empty body runs against the saved directory  [${sync.status} ${JSON.stringify(sync.body).slice(0, 140)}]`);
    ok(!/bindPassword is required/.test(sync.text), "…instead of asking for a password the page never sends");

    console.log("\n=== LDAP: the saved password stays with its server ===");
    const moved = await api(superUser, "PUT", "/api/ldap/config", { ...target, host: "203.0.113.9" });
    ok(moved.status === 400 && /bind password again/.test(JSON.stringify(moved.body)), `changing the host with a blank password is refused  [${moved.status}]`);
    const kept = await api(superUser, "PUT", "/api/ldap/config", { ...target, userFilter: "(objectClass=person)" });
    ok(kept.status === 200 && kept.body?.bindPasswordSet === true && kept.body?.userFilter === "(objectClass=person)", `editing other fields with a blank password keeps it  [${kept.status}]`);
    const adminTest = await api(admin, "POST", "/api/ldap/test", { ...target });
    ok(adminTest.status === 400 && /Enter the bind password/.test(adminTest.body?.message ?? ""), `a tenant admin's test cannot borrow the saved password  [${adminTest.status}]`);
    const otherTest = await api(superUser, "POST", "/api/ldap/test", { ...target, bindDn: "CN=someone-else,DC=gate,DC=example" });
    ok(otherTest.status === 400 && /Enter the bind password/.test(otherTest.body?.message ?? ""), `a superadmin's test against another bind DN cannot borrow it either  [${otherTest.status}]`);
    const sameTest = await api(superUser, "POST", "/api/ldap/test", { ...target });
    ok(sameTest.status !== 400, `a superadmin's test of the saved server uses the saved password  [${sameTest.status} ${sameTest.body?.message ?? ""}]`);

    console.log("\n=== LDAP: the environment is the fallback ===");
    const cleared = await api(superUser, "DELETE", "/api/ldap/config");
    ok(cleared.status === 200 && cleared.body?.source === "none", `Remove saved settings forgets it  [${cleared.status} ${cleared.body?.source}]`);
    process.env.LDAP_HOST = "ldap.env.example";
    process.env.LDAP_BASE_DN = "DC=env";
    process.env.LDAP_BIND_DN = "CN=env";
    const env = await api(admin, "GET", "/api/ldap/config");
    ok(env.body?.source === "env" && env.body?.host === "ldap.env.example", `with LDAP_* set and nothing saved, the page reports the environment  [${env.body?.source}]`);
    for (const k of ["LDAP_HOST", "LDAP_BASE_DN", "LDAP_BIND_DN"]) delete process.env[k];

    console.log("\n=== SCIM: a switch on the page ===");
    const off = await api(admin, "GET", "/api/scim/status");
    ok(off.status === 200 && off.body?.enabled === false && off.body?.canToggle === false, `SCIM is off by default, and a tenant admin cannot switch it  [${off.status} ${JSON.stringify(off.body)}]`);
    ok((await api(null, "GET", "/scim/v2/ServiceProviderConfig")).status === 404, "while off, the SCIM surface does not exist (404)");
    const tenantOn = await api(admin, "PUT", "/api/scim/status", { enabled: true });
    ok(tenantOn.status === 403, `a tenant admin cannot turn it on  [${tenantOn.status}]`);
    const on = await api(superUser, "PUT", "/api/scim/status", { enabled: true });
    ok(on.status === 200 && on.body?.enabled === true && on.body?.source === "database", `a superadmin turns it on, no restart  [${on.status} ${JSON.stringify(on.body)}]`);
    ok((await api(null, "GET", "/scim/v2/ServiceProviderConfig")).status === 401, "…and the surface answers at once (401 without a token, not 404)");
    const backOff = await api(superUser, "PUT", "/api/scim/status", { enabled: false });
    ok(backOff.status === 200 && backOff.body?.enabled === false, `…and turns it off again  [${backOff.status}]`);
    ok((await api(null, "GET", "/scim/v2/ServiceProviderConfig")).status === 404, "…which removes the surface again");
    process.env.SCIM_ENABLED = "true";
    const forced = await api(superUser, "PUT", "/api/scim/status", { enabled: false });
    ok(forced.status === 409, `SCIM_ENABLED=true in .env is not overruled by the page  [${forced.status}]`);
    delete process.env.SCIM_ENABLED;
  } finally {
    server.close();
    try {
      await pool.query(`DELETE FROM system_settings WHERE key = ANY($1)`, [KEYS]);
      for (const r of prior.rows) await pool.query(`INSERT INTO system_settings (key, value, updated_at) VALUES ($1, $2, now())`, [r.key, r.value]);
    } catch { /* best effort */ }
    try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
    await pool.end();
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} directory-settings-on-the-page: ${passed} passed, ${failed} failed`);
    if (failed) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
    process.exit(0);
  });
