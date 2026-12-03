/** ExSIEM — release regression test. */
/**
 * Platform and trust administration writes need the `admin` scope on an API key
 * (fleet enrollment tokens and the deployment shape: `manage:config`).
 *
 * WHAT IT PINS. These write routes had no rule on the API-key write floor
 * (apiKeyService.keyAllowsWriteToPath), so they fell to the catch-all where a key
 * holding ANY write-ish scope passes. Most are admin-role routes, so the reach
 * was an admin-owned narrow key — an ingest key scoped ["write:logs"] — seeding
 * or purging synthetic data, minting a cluster enrollment token, registering a
 * federated peer, inviting a user, firing a honeypot test, parsing through the
 * debug endpoint, minting fleet enrollment tokens or changing the deployment
 * shape. Now:
 *   admin          /api/api-keys, /api/apikeys, /api/cluster, /api/onboarding/invite,
 *                  /api/federated/instances, /api/tenant-hierarchy, /api/demo,
 *                  /api/integration/full-seed, /api/_debug, /api/deception/test
 *   manage:config  /api/agent-enrollment-tokens, /api/deployment-shape
 * An unscoped key passes, as it does everywhere on this floor (bounded by its
 * owner's role). /api/api-keys and /api/tenant-hierarchy already refused every
 * API key at the route; the floor now refuses them first as well.
 *
 * THE ROUTE LIST IS DERIVED: the server's routes are registered on a bare
 * express app as tools/route-inventory.ts does, the router stack is walked, and
 * every non-GET route under those prefixes is checked — a route added there
 * later is covered without editing this file.
 *
 * Over HTTP every key is owned by a VIEWER, and ids are random, so no handler
 * does anything whichever way the floor decides: write:logs and manage:rules
 * keys must get 403 insufficient_scope; a key with the accepted scope must get
 * past the floor (some other refusal, never insufficient_scope). Routes that do
 * not run isAuthenticated (cluster node transport, mTLS) never meet the floor
 * and are checked at the floor function only.
 *
 * RED-PROOF: delete the two rules from WRITE_PATH_RULES in server/apiKeyService.ts
 * ("Platform and trust administration" and the enrollment-token/deployment-shape
 * rule) and parts 2 and 3 go red.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/api-key-platform-admin-routes-need-admin-scope.test.ts
 */
if (!process.env.DATABASE_URL) {
  console.error("✗ FAIL: this gate drives the real route stack against Postgres and needs DATABASE_URL. Not reporting a pass for a run that never happened.");
  process.exit(1);
}
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "test-field-encryption-key-32-chars-long-xx";

import express from "express";
import net from "node:net";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import pg from "pg";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ADMIN_ONLY = ["/api/api-keys", "/api/apikeys", "/api/cluster", "/api/onboarding/invite",
  "/api/federated/instances", "/api/tenant-hierarchy", "/api/demo", "/api/integration/full-seed",
  "/api/_debug", "/api/deception/test"];
const MANAGE_CONFIG = ["/api/agent-enrollment-tokens", "/api/deployment-shape"];
const under = (p: string, list: string[]) => list.some((n) => p === n || p.startsWith(n + "/"));
const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

async function main() {
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  const { BOOT_REGISTRARS } = await import("../tools/route-inventory");
  const { registerRoutes } = await import("../server/routes");
  const { isAuthenticated } = await import("../server/auth");
  const { apiLimiter, enforceTenantIsolation } = await import("../server/security");
  const extras = [isAuthenticated, enforceTenantIsolation, apiLimiter];
  const registrarFailures: string[] = [];
  const apply = async (list: [string, string][]) => {
    for (const [name, mod] of list) {
      try {
        const m: any = await import(mod);
        const fn = m[name];
        if (typeof fn !== "function") { registrarFailures.push(`${name}: not exported`); continue; }
        await fn(app, ...(fn.length > 1 ? extras : []));
      } catch (e: any) { registrarFailures.push(`${name}: ${e?.message ?? e}`); }
    }
  };
  await apply(BOOT_REGISTRARS.before);
  await registerRoutes(app as any);
  await apply(BOOT_REGISTRARS.after);

  const routes: Array<{ method: string; path: string; chain: string[] }> = [];
  const join2 = (a: string, b: string) => (!a || a === "/" ? b : !b || b === "/" ? a : `${a.replace(/\/+$/, "")}/${b.replace(/^\/+/, "")}`);
  const mountPath = (layer: any): string => {
    const src = String(layer.regexp ?? "");
    if (src === "/^\\/?(?=\\/|$)/i") return "/";
    const m = /^\/\^\\\/(.*?)\\\/\?\(\?=/.exec(src);
    return m ? "/" + m[1].replace(/\\\//g, "/").replace(/\\\./g, ".") : "/";
  };
  const walk = (stack: any[], prefix: string) => {
    for (const layer of stack) {
      if (layer.route) {
        const paths: unknown[] = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
        const chain = (layer.route.stack ?? []).map((s: any) => s.name || "<anonymous>");
        for (const m of Object.keys(layer.route.methods).filter((k) => layer.route.methods[k])) {
          for (const p of paths) routes.push({ method: m.toUpperCase(), path: join2(prefix, String(p)), chain });
        }
      } else if (layer.handle && Array.isArray(layer.handle.stack)) {
        const mp = mountPath(layer);
        walk(layer.handle.stack, mp === "/" ? prefix : join2(prefix, mp));
      }
    }
  };
  walk((app as any)._router?.stack ?? [], "");

  const { keyAllowsWriteToPath, canonicalScopePath } = await import("../server/apiKeyService");
  const targets = routes
    .filter((r) => WRITE_METHODS.has(r.method))
    .map((r) => ({ ...r, canon: canonicalScopePath(r.path) }))
    .filter((r) => under(r.canon, ADMIN_ONLY) || under(r.canon, MANAGE_CONFIG))
    .map((r) => ({ ...r, need: under(r.canon, MANAGE_CONFIG) ? "manage:config" : "admin" }));
  const concrete = (p: string) => p.replace(/:[A-Za-z_]\w*(\([^)]*\))?/g, () => randomUUID());

  console.log("\n1. the write routes under these prefixes, read off the live router");
  ok(registrarFailures.length === 0, `every boot registrar ran  [${registrarFailures.join("; ") || "none failed"}]`);
  ok(routes.length > 1000, `the route table was actually collected (${routes.length} method×path entries)`);
  for (const pre of [...ADMIN_ONLY.filter((p) => p !== "/api/apikeys"), ...MANAGE_CONFIG]) {
    ok(targets.some((t) => under(t.canon, [pre])), `at least one write route found under ${pre}`);
  }
  console.log(`  (${targets.length} routes: ${targets.map((t) => `${t.method} ${t.path}`).join(", ")})`);

  console.log("\n2. the write floor itself, per derived route, both floor modes");
  for (const strict of ["", "true"]) {
    if (strict) process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR = strict; else delete process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR;
    const mode = strict ? "strict" : "default";
    for (const t of targets) {
      const p = t.path.replace(/:[A-Za-z_]\w*(\([^)]*\))?/g, "x");
      ok(keyAllowsWriteToPath(["write:logs"], p) === false, `${mode}: write:logs refused ${t.method} ${p}`);
      ok(keyAllowsWriteToPath(["manage:rules"], p) === false, `${mode}: manage:rules refused ${t.method} ${p}`);
      if (t.need === "admin") {
        ok(keyAllowsWriteToPath(["manage:config", "manage:users", "manage:tenants"], p) === false, `${mode}: no manage:* scope short of admin passes ${t.method} ${p}`);
      } else {
        ok(keyAllowsWriteToPath(["manage:config"], p) === true, `${mode}: manage:config passes ${t.method} ${p}`);
      }
      ok(keyAllowsWriteToPath(["admin"], p) === true, `${mode}: admin passes ${t.method} ${p}`);
      ok(keyAllowsWriteToPath([], p) === true, `${mode}: an unscoped key passes the floor (its owner's role governs) ${t.method} ${p}`);
    }
  }
  delete process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR;

  console.log("\n3. over HTTP, with real API keys owned by a viewer");
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const S = randomUUID().slice(0, 8);
  const tenant = randomUUID();
  const viewer = randomUUID();
  const admin = randomUUID();
  const mint = async (name: string, userId: string, scopes: string[]) => {
    const raw = `exsiem_${randomBytes(32).toString("hex")}`;
    await pool.query(
      `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active) VALUES ($1,$2,$3,$4,$5,$6,true)`,
      [tenant, userId, `platadm-${name}-${S}`, createHash("sha256").update(raw).digest("hex"), raw.slice(0, 14) + "…", scopes],
    );
    return raw;
  };
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
  const send = async (method: string, path: string, key: string) => {
    const r = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
      body: JSON.stringify({}),
    });
    let j: any = null; try { j = await r.json(); } catch { /* not JSON */ }
    return { status: r.status, body: j };
  };
  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `platadm-${S}`, `platadm-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Vi','Ewer',$3,'viewer'), ($4,$5,'Ad','Min',$3,'admin')`,
      [viewer, `viewer-${S}@example.test`, tenant, admin, `admin-${S}@example.test`],
    );
    const keys = {
      ingest: await mint("ingest", viewer, ["write:logs"]),
      rules: await mint("rules", viewer, ["manage:rules"]),
      config: await mint("config", viewer, ["manage:config"]),
      admin: await mint("admin", viewer, ["admin"]),
    };
    const httpTargets = targets.filter((t) => t.chain.includes("isAuthenticated") || !t.chain.includes("enforceClusterTransport"));
    const skipped = targets.filter((t) => !httpTargets.includes(t));
    console.log(`  (${skipped.length} route(s) never meet the floor — node transport, no isAuthenticated: ${skipped.map((t) => `${t.method} ${t.path}`).join(", ") || "none"})`);
    for (const t of httpTargets) {
      const p = concrete(t.path);
      const a = await send(t.method, p, keys.ingest);
      ok(a.status === 403 && a.body?.error === "insufficient_scope", `write:logs key → ${t.method} ${t.path}: 403 insufficient_scope  [got ${a.status} ${JSON.stringify(a.body)?.slice(0, 120)}]`);
      const b = await send(t.method, p, keys.rules);
      ok(b.status === 403 && b.body?.error === "insufficient_scope", `manage:rules key → ${t.method} ${t.path}: 403 insufficient_scope  [got ${b.status}]`);
      const c = await send(t.method, p, t.need === "admin" ? keys.admin : keys.config);
      ok(c.body?.error !== "insufficient_scope", `${t.need} key → ${t.method} ${t.path}: past the floor (refused, if at all, by the route's own guard)  [got ${c.status} ${JSON.stringify(c.body)?.slice(0, 120)}]`);
    }
    // The reported escalation: an admin-owned ingest key minting a key. The
    // route already refused API keys; now the floor refuses it first.
    const adminIngest = await mint("admin-ingest", admin, ["write:logs"]);
    const d = await send("POST", "/api/api-keys", adminIngest);
    ok(d.status === 403, `admin-owned write:logs key → POST /api/api-keys: 403  [got ${d.status} ${JSON.stringify(d.body)?.slice(0, 120)}]`);
    const n = await pool.query(`SELECT count(*)::int AS n FROM api_keys WHERE tenant_id=$1`, [tenant]);
    ok(n.rows[0].n === 5, `…and no key was minted  [${n.rows[0].n} keys in the tenant, 5 minted by this gate]`);
  } finally {
    server.close();
    await pool.query(`DELETE FROM api_keys WHERE tenant_id=$1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM users WHERE tenant_id=$1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id=$1`, [tenant]).catch(() => {});
    await pool.end().catch(() => {});
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { for (const f of fails) console.log(`  - ${f}`); }
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
