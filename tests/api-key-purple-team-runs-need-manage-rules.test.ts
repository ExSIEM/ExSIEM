/** ExSIEM — release regression test. */
/**
 * Purple-team and detection-validation runs need `manage:rules` on an API key.
 *
 * WHAT IT PINS. POST /api/purple-team/run and POST /api/detection-validation/run
 * inject fabricated attack telemetry into the tenant's live pipeline, where it
 * raises alerts, opens offenses and can fire SOAR playbooks. Neither namespace
 * had a rule on the API-key write floor (apiKeyService.keyAllowsWriteToPath), so
 * both fell to the coarse catch-all where ANY write-ish scope passes: a leaked
 * ingest key scoped only ["write:logs"] could flood a tenant with fake attacks.
 * They now take `manage:rules` ("Create, edit, test, and delete detection
 * content"), or `admin`, or an unscoped key bounded by its owner's role.
 *
 * THE ROUTE LIST IS DERIVED, not written down: the server's routes are
 * registered on a bare express app exactly as tools/route-inventory.ts does
 * (registerRoutes plus the boot registrars index.ts calls either side of it),
 * the router stack is walked, and every non-GET route under /api/purple-team or
 * /api/detection-validation is checked. A new schedule/cancel/run route there is
 * covered the day it lands. A source scan also refuses a call to the
 * simulation entry points (runSimulation / runDetectionValidation) from any
 * route module other than server/purpleTeamRoutes.ts, so an "execute" route
 * cannot appear under some other namespace unnoticed.
 *
 * Over HTTP, every key is owned by a VIEWER, so no handler ever runs a
 * simulation in this gate whichever way the floor decides:
 *   - write:logs key  → 403 insufficient_scope (the floor). With the rule
 *     removed, the floor lets it through and requireAnalyst answers instead.
 *   - manage:rules key → past the floor, then 403 from requireAnalyst (the
 *     session-side analyst-or-above check, which already existed).
 * One analyst-owned key per scope is sent to /api/purple-team/run with an
 * invalid body: write:logs is 403 insufficient_scope, manage:rules reaches the
 * handler's body validation (400) and nothing is run.
 *
 * RED-PROOF: delete the "/api/purple-team", "/api/detection-validation" rule from
 * WRITE_PATH_RULES in server/apiKeyService.ts and parts 2 and 3 go red.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/api-key-purple-team-runs-need-manage-rules.test.ts
 */
if (!process.env.DATABASE_URL) {
  console.error("✗ FAIL: this gate drives the real route stack against Postgres and needs DATABASE_URL. Not reporting a pass for a run that never happened.");
  process.exit(1);
}
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "test-field-encryption-key-32-chars-long-xx";

import express from "express";
import net from "node:net";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import pg from "pg";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const NAMESPACES = ["/api/purple-team", "/api/detection-validation"];
const under = (p: string) => NAMESPACES.some((n) => p === n || p.startsWith(n + "/"));
const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

async function main() {
  // ── Build the server's route table the way the route inventory does ────────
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

  const routes: Array<{ method: string; path: string }> = [];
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
        for (const m of Object.keys(layer.route.methods).filter((k) => layer.route.methods[k])) {
          for (const p of paths) routes.push({ method: m.toUpperCase(), path: join2(prefix, String(p)) });
        }
      } else if (layer.handle && Array.isArray(layer.handle.stack)) {
        const mp = mountPath(layer);
        walk(layer.handle.stack, mp === "/" ? prefix : join2(prefix, mp));
      }
    }
  };
  walk((app as any)._router?.stack ?? [], "");

  const { keyAllowsWriteToPath, canonicalScopePath } = await import("../server/apiKeyService");
  const targets = routes.filter((r) => WRITE_METHODS.has(r.method) && under(canonicalScopePath(r.path)));
  const concrete = (p: string) => p.replace(/:[A-Za-z_]\w*(\([^)]*\))?/g, "x");

  console.log("\n1. the purple-team / detection-validation write routes, read off the live router");
  ok(registrarFailures.length === 0, `every boot registrar ran  [${registrarFailures.join("; ") || "none failed"}]`);
  ok(routes.length > 1000, `the route table was actually collected (${routes.length} method×path entries)`);
  ok(targets.some((t) => t.method === "POST" && t.path === "/api/purple-team/run")
    && targets.some((t) => t.method === "POST" && t.path === "/api/detection-validation/run"),
    `both known run routes are among the derived set  [${targets.map((t) => `${t.method} ${t.path}`).join(", ")}]`);

  // Anything that executes a simulation must live in the module whose namespaces are gated.
  const callers: string[] = [];
  const scan = (dir: string) => {
    for (const f of readdirSync(dir)) {
      const full = join(dir, f);
      if (statSync(full).isDirectory()) { if (f !== "node_modules" && f !== "rules") scan(full); continue; }
      if (!/\.ts$/.test(f)) continue;
      const src = readFileSync(full, "utf8");
      if (/\b(runSimulation|runDetectionValidation)\s*\(/.test(src)) callers.push(relative(ROOT, full));
    }
  };
  scan(join(ROOT, "server"));
  const ENGINE = new Set(["server/purpleTeamEngine.ts", "server/detectionValidation.ts", "server/purpleTeamRoutes.ts"]);
  const strays = callers.filter((c) => !ENGINE.has(c));
  ok(strays.length === 0, `no module outside the purple-team engine/routes starts a simulation  [${strays.join(", ") || "none"}]`);

  console.log("\n2. the write floor itself, per derived route, both floor modes");
  for (const strict of ["", "true"]) {
    if (strict) process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR = strict; else delete process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR;
    const mode = strict ? "strict" : "default";
    for (const t of targets) {
      const p = concrete(t.path);
      for (const spelling of [p, p.replace(/^\/api\//, "/api/v1/")]) {
        ok(keyAllowsWriteToPath(["write:logs"], spelling) === false, `${mode}: write:logs is refused ${t.method} ${spelling}`);
        ok(keyAllowsWriteToPath(["write:alerts", "use:ai", "respond:actions"], spelling) === false, `${mode}: unrelated write scopes are refused ${t.method} ${spelling}`);
        ok(keyAllowsWriteToPath(["manage:search"], spelling) === false, `${mode}: an unrelated manage:* scope is refused ${t.method} ${spelling}`);
        ok(keyAllowsWriteToPath(["manage:rules"], spelling) === true, `${mode}: manage:rules passes ${t.method} ${spelling}`);
        ok(keyAllowsWriteToPath(["admin"], spelling) === true && keyAllowsWriteToPath([], spelling) === true, `${mode}: admin and unscoped keys pass ${t.method} ${spelling}`);
      }
    }
  }
  delete process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR;

  console.log("\n3. over HTTP, with real API keys");
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const S = randomUUID().slice(0, 8);
  const tenant = randomUUID();
  const viewer = randomUUID();
  const analyst = randomUUID();
  const mint = async (name: string, userId: string, scopes: string[]) => {
    const raw = `exsiem_${randomBytes(32).toString("hex")}`;
    await pool.query(
      `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active) VALUES ($1,$2,$3,$4,$5,$6,true)`,
      [tenant, userId, `purple-${name}-${S}`, createHash("sha256").update(raw).digest("hex"), raw.slice(0, 14) + "…", scopes],
    );
    return raw;
  };
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
  const send = async (method: string, path: string, key: string, body: unknown) => {
    const r = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
      body: JSON.stringify(body),
    });
    let j: any = null; try { j = await r.json(); } catch { /* not JSON */ }
    return { status: r.status, body: j };
  };
  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `purple-${S}`, `purple-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Vi','Ewer',$3,'viewer'), ($4,$5,'An','Alyst',$3,'analyst')`,
      [viewer, `viewer-${S}@example.test`, tenant, analyst, `analyst-${S}@example.test`],
    );
    const viewerIngest = await mint("v-ingest", viewer, ["write:logs"]);
    const viewerRules = await mint("v-rules", viewer, ["manage:rules"]);
    const analystIngest = await mint("a-ingest", analyst, ["write:logs"]);
    const analystRules = await mint("a-rules", analyst, ["manage:rules"]);

    for (const t of targets) {
      const p = concrete(t.path);
      const a = await send(t.method, p, viewerIngest, {});
      ok(a.status === 403 && a.body?.error === "insufficient_scope", `write:logs key → ${t.method} ${p}: 403 insufficient_scope  [got ${a.status} ${JSON.stringify(a.body)}]`);
      const b = await send(t.method, p, viewerRules, {});
      ok(b.status === 403 && b.body?.error !== "insufficient_scope" && /Required role/.test(String(b.body?.message)),
        `manage:rules key (viewer owner) → ${t.method} ${p}: past the floor, refused by the analyst-or-above check  [got ${b.status} ${JSON.stringify(b.body)}]`);
    }
    // An analyst-owned key with an invalid body: reaches validation, runs nothing.
    const bad = { scenarioIds: 42 };
    const c = await send("POST", "/api/purple-team/run", analystIngest, bad);
    ok(c.status === 403 && c.body?.error === "insufficient_scope", `analyst's write:logs key → POST /api/purple-team/run: 403 insufficient_scope  [got ${c.status} ${JSON.stringify(c.body)}]`);
    const d = await send("POST", "/api/purple-team/run", analystRules, bad);
    ok(d.status === 400, `analyst's manage:rules key → POST /api/purple-team/run reaches the handler (400 on the invalid body, nothing run)  [got ${d.status}]`);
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
