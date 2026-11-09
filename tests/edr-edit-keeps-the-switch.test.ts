/**
 * Editing an EDR collector keeps its enabled switch.
 *
 * WHAT WAS WRONG. edr-integrations.tsx built one body for create and edit,
 * and that body carried enabled:true. PUT /api/edr-collectors/:id honours
 * `enabled`, so renaming a collector the admin had switched off started it
 * polling again, with the toast reading "Integration updated".
 *
 * WHAT THIS PINS, live: a collector created, switched off, then edited with
 * the body the dialog now sends (no `enabled`) stays off; a create still
 * starts enabled. Source: the page sends enabled only on create.
 *
 * Run: DATABASE_URL=… npx tsx tests/edr-edit-keeps-the-switch.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const admin = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: admin, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const H = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, { method, headers: H, body: body === undefined ? undefined : JSON.stringify(body) });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, json };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `edr-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'admin')`, [admin, `ada-${S}@example.test`, tenantA]);

    console.log("\n=== 1. create, switch off, edit without touching the switch ===");
    const created = await call("POST", "/api/edr-collectors", { name: `edr ${S}`, platform: "crowdstrike", clientId: "ci", clientSecret: "cs", pollInterval: 120, enabled: true });
    const id = created.json?.id;
    ok(created.status === 201 && !!id && created.json?.enabled === true, `a new collector starts enabled  [got ${created.status}, enabled=${created.json?.enabled}]`);
    const off = await call("PUT", `/api/edr-collectors/${id}`, { enabled: false });
    ok(off.status === 200 && off.json?.enabled === false, `the switch turns it off  [got ${off.status}, enabled=${off.json?.enabled}]`);
    // The body the dialog now sends on an edit: name/platform/pollInterval, no `enabled`.
    const edited = await call("PUT", `/api/edr-collectors/${id}`, { name: `edr ${S} renamed`, platform: "crowdstrike", pollInterval: 300, extraConfig: {} });
    ok(edited.status === 200 && edited.json?.name === `edr ${S} renamed` && edited.json?.pollInterval === 300, `the edit lands  [got ${edited.status}, name="${edited.json?.name}", poll=${edited.json?.pollInterval}]`);
    ok(edited.json?.enabled === false, `…and the collector stays OFF  [got enabled=${edited.json?.enabled}]`);
    const row = await pool.query(`SELECT enabled FROM edr_collectors WHERE id = $1`, [id]);
    ok(row.rows[0]?.enabled === false, `…in the database too  [got ${row.rows[0]?.enabled}]`);
    // The old body, for the record: it would have flipped it back on.
    const oldBody = await call("PUT", `/api/edr-collectors/${id}`, { name: `edr ${S} renamed`, platform: "crowdstrike", pollInterval: 300, enabled: true });
    ok(oldBody.json?.enabled === true, "(the route honours enabled when it IS sent — which is why the dialog must not send it on an edit)");

    console.log("\n=== 2. source ===");
    const page = read("client/src/pages/edr-integrations.tsx");
    ok(/const body: Record<string, unknown> = \{ name: form\.name, platform: formPlatform, pollInterval: Number\(form\.pollInterval \?\? 120\) \};\s*if \(!editingId\) body\.enabled = true;/.test(page), "the dialog sends enabled only on create");
    ok(!/pollInterval: Number\(form\.pollInterval \?\? 120\), enabled: true \}/.test(page), "…and the one-body-for-both literal is gone");
    ok(/Editing a collector keeps its enabled switch as it was/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 3. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  edr-edit-keeps-the-switch: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) process.stdout.write(`  ✗ ${f}\n`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
