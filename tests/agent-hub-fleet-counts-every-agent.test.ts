/**
 * Agent Hub's fleet tiles count every enrolled agent, not just the first 1000.
 *
 * WHAT WAS WRONG. GET /api/agents/vulnerability-status built its fleet tiles
 * (online/stale/offline/never, inventory, assessed, findings) by folding
 * assembleAgentVulnerabilityStatus over storage.getAgents(tenantId,
 * { limit: 1000 }) — a DISPLAY-PAGE size, not a fleet size. Only fleet.total
 * was patched against the real getAgentCount(); every other tile silently
 * undercounted on a tenant with more than 1000 agents. Worse, the fetch was
 * ordered oldest-heartbeat-first (worst-first), so on a fleet split between a
 * large offline population and a smaller online one, the capped 1000 could
 * be entirely offline agents — the tiles would report ZERO online agents that
 * are, in fact, online.
 *
 * WHAT THIS PINS. Live: seed 1,200 agents for one tenant — 1,100 offline
 * (heartbeat 30 days old — sorted first by the route's own oldest-first
 * fetch order) and 100 online (heartbeat seconds old — sorted last). Under
 * the old code this is the worst case: the capped 1000-row fetch would be
 * ALL offline agents and NONE of the online ones. Drive the real GET
 * /api/agents/vulnerability-status; fleet.total/online/offline/stale/never
 * match the seeded counts exactly, not what a 1000-row cap would have shown;
 * the per-agent row LIST returned for display is still capped (truncated,
 * ≤1000 rows) — the cap moved off the fetch and onto the output. Source: the
 * route imports getAllAgentsForTenant from its own bounded module
 * (server/agentFleetQuery.ts, kept off storage.ts for the module-size
 * ratchet), not storage.getAgents({ limit: 1000 }).
 *
 * Run: DATABASE_URL=… npx tsx tests/agent-hub-fleet-counts-every-agent.test.ts
 *
 * #StumpIndustriesLLC;)
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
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

const N_OFFLINE = 1100; // > the old 1000-row cap, all alone
const N_ONLINE = 100;
const N_TOTAL = N_OFFLINE + N_ONLINE; // 1200 > the old cap

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const get = async (path: string) => {
    const res = await fetch(`${base}${path}`, { headers: { "x-requested-with": "XMLHttpRequest" } });
    return { status: res.status, json: (await res.json().catch(() => null)) as any };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `agent-hub-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);

    const now = Date.now();
    const offlineAt = (i: number) => new Date(now - 30 * 86_400_000 - i * 1000); // 30d+ old → offline
    const onlineAt = (i: number) => new Date(now - 10_000 - i * 10); // seconds old → online

    type Row = { name: string; heartbeat: Date };
    const rows: Row[] = [];
    for (let i = 0; i < N_OFFLINE; i++) rows.push({ name: `offline-${i}-${S}`, heartbeat: offlineAt(i) });
    for (let i = 0; i < N_ONLINE; i++) rows.push({ name: `online-${i}-${S}`, heartbeat: onlineAt(i) });

    for (let i = 0; i < rows.length; i += 150) {
      const chunk = rows.slice(i, i + 150);
      const values = chunk.map((_, k) => `($${k * 5 + 1},'${tenantA}',$${k * 5 + 2},'endpoint',$${k * 5 + 3},'active',$${k * 5 + 4},$${k * 5 + 5})`).join(",");
      await pool.query(
        `INSERT INTO agents (id, tenant_id, name, type, api_key_hash, status, last_heartbeat_at, last_seen) VALUES ${values}`,
        chunk.flatMap((r) => [randomUUID(), r.name, `h-${randomUUID()}`, r.heartbeat, r.heartbeat]),
      );
    }

    console.log("\n=== 1. the real route counts every agent, not the first 1000 ===");
    const res = await get("/api/agents/vulnerability-status");
    ok(res.status === 200 && res.json?.fleet, `the route answers 200 with a fleet block  [got ${res.status}]`);
    const fleet = res.json.fleet;
    ok(fleet.total === N_TOTAL, `fleet.total is every seeded agent  [got ${fleet.total}, expected ${N_TOTAL}]`);
    ok(fleet.online === N_ONLINE, `fleet.online counts all ${N_ONLINE} online agents — a 1000-row oldest-first cap would have shown 0  [got ${fleet.online}]`);
    ok(fleet.offline === N_OFFLINE, `fleet.offline counts all ${N_OFFLINE} offline agents — a 1000-row cap would have shown at most 1000  [got ${fleet.offline}]`);
    ok(fleet.stale === 0, `no agent falls in the stale window we didn't seed  [got ${fleet.stale}]`);
    ok(fleet.never === 0, `every seeded agent has a heartbeat  [got ${fleet.never}]`);

    console.log("\n=== 2. the per-agent row list is still capped for display, honestly flagged ===");
    ok(res.json.truncated === true, "truncated is true — the row list does not hold all 1,200 agents");
    ok(Array.isArray(res.json.agents) && res.json.agents.length === 1000, `the displayed row list is capped at 1,000  [got ${res.json.agents?.length}]`);
    ok(res.json.agents.length < fleet.total, "…fewer rows than the fleet total, proving the cap is on the OUTPUT, not the fold");

    console.log("\n=== 3. source ===");
    const routes = read("server/routes.ts");
    ok(/import \{ getAllAgentsForTenant \} from "\.\/agentFleetQuery";/.test(routes), "the route imports the unbounded fleet query");
    ok(/getAllAgentsForTenant\(tenantId\),/.test(routes), "…and calls it to fetch every agent for the fold");
    ok(!/storage\.getAgents\(tenantId, \{ limit: 1000 \}\)/.test(routes), "…and no longer folds a 1000-row display page");
    const fleetQuery = read("server/agentFleetQuery.ts");
    ok(/export async function getAllAgentsForTenant\(tenantId: string\): Promise<Agent\[\]>/.test(fleetQuery), "getAllAgentsForTenant is its own bounded module (module-size ratchet), not folded into storage.ts");
    const hub = read("server/agentHubStatus.ts");
    ok(/agents: rows\.slice\(0, displayLimit\)/.test(hub), "the display cap slices the already-folded, sorted rows");
    ok(/const rowsCapped = rows\.length > displayLimit;/.test(hub), "…and truncated reflects that, not the input length");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const residue = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(residue.total === 0, `the scratch tenant is gone  [residue ${residue.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  agent-hub-fleet-counts-every-agent: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
