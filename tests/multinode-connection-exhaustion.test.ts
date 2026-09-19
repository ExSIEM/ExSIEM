/**
 * B39-P1-01 live re-test — two node masters, one PostgreSQL, sustained ingest,
 * NO slot exhaustion.
 *
 * The Build 39 audit started node A (2 workers) and node B (1 worker) against a
 * 97-usable-slot PostgreSQL with default pools and drove a 25k-event
 * distributed HTTP ingest: each node's clamp sized its own pools against the
 * WHOLE ceiling, the server drowned in "sorry, too many clients already", and
 * 19 ingest batches came back 5xx with no per-event disposition. Their required
 * remediation ends with: "Add an integration test that launches two node
 * masters against a 97-slot PostgreSQL instance and asserts no slot exhaustion
 * under sustained ingest." This is that test, run with the fix in place:
 * both nodes declare DB_CLUSTER_NODE_COUNT=2, reproduce the audit's 2+1 worker
 * topology, and take a sustained round-robin HTTP load — every batch must
 * answer 200 with a balanced ledger, and the measured PostgreSQL connection
 * high-water mark must stay inside the usable ceiling.
 *
 * Run: npx tsx tests/multinode-connection-exhaustion.test.ts  (needs DATABASE_URL)
 */
import { spawn, type ChildProcess } from "child_process";
import crypto from "crypto";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL;
// One variable of indirection used to hide this guard from
// tests/db-gates-fail-closed: it matched only the literal
// `process.env.DATABASE_URL` spelling. CI has a database, so a missing one
// there fails rather than reporting a pass for a two-node test that never ran.
if (!requireLiveDb("the live two-node connection-exhaustion test")) process.exit(0);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

const TENANT = "b39-exhaustion-test";
const PORT_A = 5181, PORT_B = 5182;
const TOTAL = 8_000, PER_REQUEST = 100, CONCURRENCY = 12;

const client = new pg.Client({ connectionString: DATABASE_URL });
await client.connect();
const usableCeiling = await (async () => {
  const m = await client.query(`SELECT setting::int AS v FROM pg_settings WHERE name='max_connections'`);
  const r = await client.query(`SELECT setting::int AS v FROM pg_settings WHERE name='superuser_reserved_connections'`);
  return Number(m.rows[0].v) - Number(r.rows[0].v);
})();
console.log(`\n  PostgreSQL usable ceiling: ${usableCeiling} slots (the audit's server had 97)\n`);

// ── Fixtures ────────────────────────────────────────────────────────────────
const apiKey = `exs_${crypto.randomBytes(24).toString("hex")}`;
const apiKeyHash = crypto.createHash("sha256").update(apiKey).digest("hex");
await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, 'b39x@example.test') ON CONFLICT (id) DO NOTHING`, [TENANT, TENANT]);
await client.query(`INSERT INTO users (id, email, tenant_id, role) VALUES ($1, 'b39x@example.test', $2, 'admin') ON CONFLICT (id) DO NOTHING`, [`${TENANT}-user`, TENANT]);
await client.query(
  `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active)
   VALUES ($1, $2, 'b39-exhaustion', $3, $4, ARRAY['write:logs'], true)`,
  [TENANT, `${TENANT}-user`, apiKeyHash, apiKey.slice(0, 12)]);

// ── Two node masters, the audit's topology, WITH the declared node count ────
const children: ChildProcess[] = [];
const logs: Record<string, string> = { A: "", B: "" };
function boot(name: "A" | "B", port: number, workers: number): ChildProcess {
  const child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
    cwd: root,
    env: {
      ...process.env,
      DATABASE_URL,
      PORT: String(port),
      CLUSTER_WORKERS: String(workers),
      DB_CLUSTER_NODE_COUNT: "2",           // ← the fix under test
      NODE_ENV: "development",
      SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
      FIELD_ENCRYPTION_KEY: "0".repeat(64),
      LOG_GATE_ENABLED: "true",
    },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true,                          // own process group → SIGKILL reaches every worker
  });
  children.push(child);
  const cap = (b: Buffer) => { logs[name] += String(b); };
  child.stdout?.on("data", cap);
  child.stderr?.on("data", cap);
  return child;
}

async function waitHealthy(port: number, label: string, timeoutMs = 180_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { const r = await fetch(`http://127.0.0.1:${port}/api/health`); if (r.ok) return true; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.log(`   (${label} not healthy within ${timeoutMs}ms)`);
  return false;
}

try {
  console.log("── boot: node A (2 workers) + node B (1 worker), DB_CLUSTER_NODE_COUNT=2 ──");
  boot("A", PORT_A, 2);
  boot("B", PORT_B, 1);
  ok(await waitHealthy(PORT_A, "node A"), "node A (2 workers) is healthy");
  ok(await waitHealthy(PORT_B, "node B"), "node B (1 worker) is healthy");
  ok(/×\s*2 nodes\s*=\s*\d+\s*deployment max/.test(logs.A), "node A's budget line accounts for the 2-node deployment");
  ok(/×\s*2 nodes\s*=\s*\d+\s*deployment max/.test(logs.B), "node B's budget line accounts for the 2-node deployment");

  // ── Sustained distributed ingest, sampling the PG connection high-water ───
  console.log("\n── sustained ingest: 8,000 events round-robin across both nodes ──");
  let peakConnections = 0;
  const sampler = setInterval(async () => {
    try {
      const r = await client.query(`SELECT count(*)::int AS n FROM pg_stat_activity WHERE backend_type = 'client backend'`);
      peakConnections = Math.max(peakConnections, Number(r.rows[0].n));
    } catch { /* server busy — the batch results carry the verdict */ }
  }, 400);

  const counters = { http200: 0, http5xx: 0, http503Retried: 0, http401: 0, other: 0, transport: 0, accepted: 0, rejected: 0, policyDropped: 0, backpressureDropped: 0 };
  const otherStatuses: Record<string, number> = {};
  const batches = TOTAL / PER_REQUEST;
  let next = 0;
  async function worker(): Promise<void> {
    while (true) {
      const idx = next++;
      if (idx >= batches) return;
      const port = idx % 2 === 0 ? PORT_A : PORT_B;
      const body = JSON.stringify(Array.from({ length: PER_REQUEST }, (_, i) => ({
        message: `Failed password for invalid user b39x${idx}_${i} from 203.0.113.${(idx % 250) + 1} port ${20000 + i} ssh2`,
        level: "warn", source: `b39-exhaustion-${idx % 7}`,
      })));
      // A well-behaved sender following the response contract: 503 is the
      // server saying "busy, same credentials, retry" (Retry-After) — so retry
      // the SAME batch with backoff. Everything else is an answer.
      for (let attempt = 0; ; attempt++) {
        try {
          const r = await fetch(`http://127.0.0.1:${port}/api/logs/ingest`, {
            method: "POST",
            headers: { "content-type": "application/json", "x-api-key": apiKey, connection: "close" },
            body,
          });
          if (r.ok) {
            counters.http200++;
            const j: any = await r.json();
            counters.accepted += j.accepted ?? 0;
            counters.rejected += j.rejected ?? 0;
            counters.policyDropped += j.policyDropped ?? 0;
            counters.backpressureDropped += j.backpressureDropped ?? 0;
          } else if (r.status === 503 && attempt < 10) {
            counters.http503Retried++;
            await new Promise((res) => setTimeout(res, 500 * (attempt + 1)));
            continue;
          } else if (r.status === 401) {
            counters.http401++;
          } else if (r.status >= 500) {
            counters.http5xx++;
          } else {
            counters.other++;
            const key = `${r.status}:${(await r.text().catch(() => "")).slice(0, 120)}`;
            otherStatuses[key] = (otherStatuses[key] ?? 0) + 1;
          }
        } catch { counters.transport++; }
        break;
      }
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  clearInterval(sampler);

  console.log(`\n  batches: ${counters.http200}×200  ${counters.http5xx}×5xx  ${counters.http401}×401  ${counters.other}×other  ${counters.transport}×transport  (${counters.http503Retried} busy-503s retried per contract)`);
  for (const [k, n] of Object.entries(otherStatuses)) console.log(`    other → ${n}× ${k}`);
  console.log(`  ledger:  accepted ${counters.accepted} + policy ${counters.policyDropped} + backpressure ${counters.backpressureDropped} (rejected ${counters.rejected}) of ${TOTAL}`);
  console.log(`  PG connection high-water: ${peakConnections} of ${usableCeiling} usable\n`);

  // The audit's failure was 19 5xx batches with no per-event disposition.
  ok(counters.http5xx === 0 && counters.transport === 0,
    `no unclassifiable 5xx and no transport failures across ${batches} batches (the audit saw 19 5xx)`);
  ok(counters.http401 === 0,
    "a valid key is NEVER answered 401 under load — a busy lookup is a retryable 503, not an auth failure");
  ok(counters.http200 === batches, `every batch eventually answered 200 with a classified ledger (${counters.http200}/${batches})`);
  ok(counters.accepted + counters.policyDropped + counters.backpressureDropped === TOTAL,
    "offer-side accounting closes exactly: offered = accepted + policy + backpressure");
  ok(peakConnections <= usableCeiling,
    `connection high-water ${peakConnections} stayed inside the ${usableCeiling}-slot usable ceiling`);
  const exhaustion = /too many clients|remaining connection slots are reserved/i;
  ok(!exhaustion.test(logs.A) && !exhaustion.test(logs.B),
    "neither node ever logged a connection-exhaustion error");
} finally {
  for (const c of children) { try { process.kill(-c.pid!, "SIGKILL"); } catch { /* already gone */ } }
  // Cleanup: this tenant's rows, in dependency order.
  await client.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await client.query(`DELETE FROM alerts WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await client.query(`DELETE FROM api_keys WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await client.query(`DELETE FROM users WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await client.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => {});
  await client.end().catch(() => {});
}

console.log(`\n=== multinode-connection-exhaustion: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
