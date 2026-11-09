/**
 * A federated search reports what happened to EVERY instance it was asked to
 * search — a partial failure can no longer read as "no results".
 *
 * WHAT WAS WRONG. server/federatedSearch.ts fetched only active instances
 * (an inactive one the analyst selected vanished from the answer), the SSRF
 * guard returned [] with no error entry, and a remote failure became an
 * empty list. The page grouped whatever came back by instance, so three
 * partners down rendered as "No results found for …".
 *
 * WHAT IS TRUE NOW. The route answers with `instances`: one status per
 * selected instance — searched (with a count), zero, error (with why) or
 * skipped (with why) — and the page leads with that receipt, claiming "no
 * results" only when every selected instance was actually searched.
 *
 * HOW IT IS CHECKED. The real route over HTTP against a real database. The
 * instances are seeded directly: one inactive, one active whose URL ends in
 * `.internal` (refused by the guard before any DNS or network), plus an id
 * that no instance has. No partner is contacted.
 *
 * Run: DATABASE_URL=… npx tsx tests/federated-search-reports-every-instance.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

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
const inactive = randomUUID();
const blocked = randomUUID();
const unknown = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const fed = await import("../server/federatedSearch");
  await registerRoutes(app as any);
  fed.registerFederatedRoutes(app as any);
  await fed.ensureFederatedTables();
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const post = async (body: unknown) => {
    const res = await fetch(`${base}/api/federated/search`, { method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify(body) });
    return { status: res.status, json: await res.json().catch(() => null) as any };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `fedst-${S}`, `fedst-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `fedst-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO federated_instances (id, tenant_id, name, base_url, api_key, is_active)
       VALUES ($1,$2,'Inactive partner','https://inactive.example.com','k',false),
              ($3,$2,'Blocked partner','https://peer.internal','k',true)`,
      [inactive, tenantA, blocked]);

    console.log("\n=== 1. every selected instance gets a status, and a partial failure is not 'no results' ===");
    {
      const r = await post({ query: `mimikatz ${S}`, instanceIds: [inactive, blocked, unknown] });
      ok(r.status === 200 && Array.isArray(r.json?.results) && Array.isArray(r.json?.instances), `200 with results AND instances  [${r.status}]`);
      const st = (r.json?.instances ?? []) as Array<{ instanceId: string; instanceName: string; status: string; reason?: string; count: number }>;
      ok(st.length === 3, `three selected instances → three statuses  [${st.length}]`);
      const byId = new Map(st.map((s) => [s.instanceId, s]));
      const i = byId.get(inactive), b = byId.get(blocked), u = byId.get(unknown);
      ok(i?.status === "skipped" && /inactive/i.test(i.reason ?? ""), `the inactive instance is SKIPPED with the reason  [${i?.status}: ${i?.reason}]`);
      ok(b?.status === "error" && /blocked/i.test(b.reason ?? ""), `the guard-blocked instance is an ERROR with the reason  [${b?.status}: ${b?.reason}]`);
      ok(u?.status === "skipped" && /unknown/i.test(u.reason ?? ""), `an id with no instance is SKIPPED as unknown  [${u?.status}: ${u?.reason}]`);
      ok(st.map((s) => s.instanceId).join(",") === [inactive, blocked, unknown].join(","), "…in the order they were selected");
      ok(r.json.count === 0 && r.json.results.length === 0, `no pseudo-result rides in results for a failed instance  [count ${r.json.count}]`);
      ok(i?.instanceName === "Inactive partner" && b?.instanceName === "Blocked partner", "statuses carry the instance names the page shows");
    }

    console.log("\n=== 2. the page leads with the receipt ===");
    {
      const page = read("client/src/pages/federated-search.tsx");
      ok(/setInstanceStatuses\(data\.instances \?\? \[\]\);/.test(page), "the page keeps the server's per-instance statuses");
      ok(/data-testid="federated-instance-statuses"/.test(page) && /of \{instanceStatuses\.length\} selected instance/.test(page), "…and renders N of M searched above the results");
      ok(/`failed: \$\{s\.reason \?\? "unknown error"\}`/.test(page) && /`skipped: \$\{s\.reason \?\? "not searched"\}`/.test(page), "…with the reason for each failed or skipped instance");
      ok(/could not be searched \(see above\), so this is not a fleet-wide "nothing matched"/.test(page), "…and 'no results' is qualified when some instance was not searched");
      const srv = read("server/federatedSearch.ts");
      ok(!/eq\(federatedInstances\.isActive, true\),\s*instanceIds\.length > 0/.test(srv), "the server no longer drops inactive instances before it can report them");
    }

    console.log("\n=== 3. README ===");
    ok(/says what happened to each selected instance/.test(read("README.md")), "README's Federated Search row says each selected instance gets a status");

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, tenantA);
    const residue = await tenantResidue(pool as any, tenantA);
    ok(residue.total === 0, `no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, tenantA).catch(() => {});
    server.close();
    await pool.end();
  }

  console.log(`\n=== federated-search-reports-every-instance: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
