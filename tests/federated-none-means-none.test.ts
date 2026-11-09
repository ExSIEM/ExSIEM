/**
 * Federated Search: "None" means none.
 *
 * WHAT WAS WRONG. The page's Deselect All emptied the selection, and Search
 * then substituted every instance for the empty set; the server's
 * federatedSearch() reads an empty id list the same way. An analyst who
 * scoped the query to nobody had it fanned out to every partner.
 *
 * WHAT THIS PINS, live: POST /api/federated/search with an empty
 * instanceIds is refused with 400 (and with a junk list too), and a real id
 * list is still accepted. Source: the page refuses and disables Search on an
 * empty selection instead of substituting everything.
 *
 * Run: DATABASE_URL=… npx tsx tests/federated-none-means-none.test.ts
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
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const ada = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { registerFederatedRoutes } = await import("../server/federatedSearch");
  await registerRoutes(app as any);
  registerFederatedRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const post = async (body: unknown) => {
    const res = await fetch(`${base}/api/federated/search`, { method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify(body) });
    return { status: res.status, json: await res.json().catch(() => null) as any };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `fed-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);

    console.log("\n=== 1. an empty selection is refused, not widened ===");
    const none = await post({ query: `beacon-${S}`, resultType: "all", instanceIds: [] });
    ok(none.status === 400 && /at least one instance/i.test(String(none.json?.error)), `instanceIds: [] → 400 "Select at least one instance"  [got ${none.status}, ${JSON.stringify(none.json)}]`);
    const missing = await post({ query: `beacon-${S}`, resultType: "all" });
    ok(missing.status === 400, `no instanceIds at all → 400  [got ${missing.status}]`);
    const junk = await post({ query: `beacon-${S}`, resultType: "all", instanceIds: [42, "", null] });
    ok(junk.status === 400, `a list with no usable ids → 400  [got ${junk.status}]`);

    console.log("\n=== 2. a real selection is still a search ===");
    const some = await post({ query: `beacon-${S}`, resultType: "all", instanceIds: [randomUUID()] });
    ok(some.status === 200 && Array.isArray(some.json?.results), `one (unknown) instance id → 200 with a results array (no partners configured, so empty)  [got ${some.status}]`);

    console.log("\n=== 3. source ===");
    const srv = read("server/federatedSearch.ts");
    ok(/if \(ids\.length === 0\) return res\.status\(400\)\.json\(\{ error: "Select at least one instance to search" \}\);/.test(srv), "the route refuses an empty id list before fanning out");
    const page = read("client/src/pages/federated-search.tsx");
    ok(/if \(selectedInstances\.size === 0\) \{\s*toast\(\{ title: "No instances selected"/.test(page) && /const ids = Array\.from\(selectedInstances\);/.test(page), "the page refuses an empty selection and never substitutes every instance");
    ok(!/: instances\.map\(\(i\) => i\.id\);/.test(page), "…the substitution is gone");
    ok(/disabled=\{searching \|\| !searchQuery\.trim\(\) \|\| selectedInstances\.size === 0\}/.test(page), "…and Search is disabled while nothing is selected");
    ok(/"None" means none/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  federated-none-means-none: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
