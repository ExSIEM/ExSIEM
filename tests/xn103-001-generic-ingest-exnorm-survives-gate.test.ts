/**
 * XN103-001 (ExNorm Live Retest, 2026-10-03, severity High, evidence grade
 * live-reproduced) — the generic machine-ingest endpoint discarded ExNorm's
 * structured payload after the log-gate stage.
 *
 * WHAT THIS REPRODUCED. POST /api/logs/ingest built its row's normalizedPayload
 * from pushedLogRow(obj, normalizeLog(obj), …) — the ExNorm tree: host, process,
 * url, … — then LATER replaced it wholesale with `normalizedPayload:
 * gate.normalizedPayload` (the gate's own re-parse of the TEXT message), erasing
 * every ExNorm leaf the structured JSON carried. A live event kept its typed
 * source_ip column (healthy-looking HTTP 200) but stored empty host/process/url
 * fields and was invisible to `logs | where host.name = "…"`, while the
 * identical shape sent through the per-source ingest and webhook routes (which
 * never overwrite the ExNorm tree) stayed fully searchable. XN103-002: the
 * existing ExNorm gate (tests/exnorm-model.test.ts, DB-free) only checked that
 * the JSON branch CALLS pushedLogRow — never that the result survives the
 * subsequent gate-stage merge — so a 103-assertion green gate missed this.
 *
 * THE FIX (server/lib/pushIngestRow.ts + server/routes.ts): a new
 * mergeNormalizedPayload(parserPayload, exnormPayload) does a RECURSIVE
 * plain-object merge — not a shallow spread, which would still lose an entire
 * family like `host` the moment both sides set it — with every ExNorm leaf
 * retained and the gate's parse filling in only what ExNorm left empty. The
 * generic route's entry now reads
 * `normalizedPayload: mergeNormalizedPayload(gate.normalizedPayload,
 * log.normalizedPayload)` instead of a flat `gate.normalizedPayload`.
 *
 * HOW THIS IS CHECKED. A real write:logs API key POSTs the audit's own
 * reproduction payload (nested source/destination/host/process/url) to the
 * real route over HTTP, the real batch writer persists it to a real Postgres,
 * and this asserts: the stored row's normalized_payload carries host.ip,
 * host.name, process.name and url.original intact, AND the real ExQL search
 * route (`logs | where host.name = "…"`) returns exactly that row — the same
 * analyst-visible contract the per-source and webhook routes already met.
 *
 * Run: DATABASE_URL=… npx tsx tests/xn103-001-generic-ingest-exnorm-survives-gate.test.ts
 */
import express from "express";
import { randomUUID, createHash, randomBytes } from "node:crypto";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: DATABASE_URL });

const S = randomUUID().slice(0, 8);
const tenantId = randomUUID();
const userId = randomUUID();
const MARKER = `XN103-001-${S}`;
const apiKey = `exs_${randomBytes(24).toString("hex")}`;
const apiKeyHash = createHash("sha256").update(apiKey).digest("hex");

async function cleanup() {
  try { await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [tenantId]); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM api_keys WHERE tenant_id = $1`, [tenantId]); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM users WHERE id = $1`, [userId]); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenantId]); } catch { /* best effort */ }
}

async function waitFor<T>(label: string, fn: () => Promise<T | null>, timeoutMs = 10_000): Promise<T | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const r = await fn();
    if (r) return r;
    await new Promise((r2) => setTimeout(r2, 200));
  }
  console.log(`  (timed out waiting for: ${label})`);
  return null;
}

async function main() {
  // registerRoutes() alone does not start the batch writer's lane timers —
  // only server/index.ts's bootstrap does that. Without this, an enqueued
  // entry sits in its lane buffer forever and this test hangs waiting for a
  // row that is never flushed, regardless of whether the fix under test works.
  const { batchLogWriter } = await import("../server/batchLogWriter");
  batchLogWriter.start();

  const app = express();
  app.use(express.json());
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantId, `xn103-${S}`, `${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'XN','Tester',$3,'admin')`,
      [userId, `xn103-user-${S}@example.test`, tenantId]);
    // Same seven-column shape tests/ingest-node-live-acceptance.test.ts already
    // proves works against the real API-key auth path (write:logs, unrestricted).
    await pool.query(
      `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active)
       VALUES ($1,$2,'xn103-gate',$3,$4,ARRAY['write:logs'],true)`,
      [tenantId, userId, apiKeyHash, apiKey.slice(0, 12)]);

    // The audit's own reproduction payload (XN103-001's "Reproduction" section),
    // marker swapped in so this row is unambiguous in a shared test database. The
    // message is realistic security-event text, not a bare marker — the gate's
    // own noise/suppression score (LOG_GATE_MIN_SCORE) drops an unparseable
    // string as noise before it ever reaches the normalizedPayload merge this
    // test exists to check.
    const payload = {
      message: `Failed password for invalid user admin from 203.0.113.103 port 22 ssh2 ${MARKER}`,
      source: { ip: "203.0.113.103" },
      destination: { ip: "203.0.113.104" },
      host: { ip: ["198.51.100.103", "fd00::103"], name: "endpoint-generic-103" },
      process: { name: "powershell.exe" },
      url: { full: "https://generic-103.example.test/collect" },
    };

    console.log("\n=== 1. the generic route accepts the structured event ===");
    let acceptBody: any;
    {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ingest`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": apiKey },
        body: JSON.stringify(payload),
      });
      acceptBody = await res.json().catch(() => ({}));
      ok(res.status === 200, `HTTP 200 (got ${res.status}: ${JSON.stringify(acceptBody).slice(0, 200)})`);
      ok(acceptBody?.accepted === 1 && acceptBody?.rejected === 0, `accepted:1, rejected:0 (got ${JSON.stringify(acceptBody)})`);
    }

    console.log("\n=== 2. the persisted row's ExNorm structure survives the gate ===");
    const row = await waitFor("the row to land in security_logs", async () => {
      const r = await pool.query(
        `SELECT source_ip, normalized_payload FROM security_logs WHERE tenant_id = $1 AND message LIKE $2 LIMIT 1`,
        [tenantId, `%${MARKER}%`]);
      return r.rows[0] ?? null;
    });
    ok(!!row, "the row is persisted (the batch writer flushed it)");
    if (row) {
      ok(row.source_ip === "203.0.113.103", `source_ip is the typed column from source.ip (got "${row.source_ip}")`);
      const np = row.normalized_payload ?? {};
      ok(JSON.stringify(np.host?.ip) === JSON.stringify(["198.51.100.103", "fd00::103"]),
        `host.ip survives as the full list (got ${JSON.stringify(np.host?.ip)}) — this is XN103-001's defect: it used to be empty`);
      ok(np.host?.name === "endpoint-generic-103", `host.name survives (got "${np.host?.name}")`);
      ok(np.process?.name === "powershell.exe", `process.name survives (got "${np.process?.name}")`);
      ok(np.url?.original === "https://generic-103.example.test/collect", `url.original survives (got "${np.url?.original}")`);
      ok(np.destination?.ip === "203.0.113.104", `destination.ip is retained alongside the other ExNorm leaves (got "${np.destination?.ip}")`);
    }

    console.log("\n=== 3. the stored generic record is searchable by host.name through ExQL — the analyst-visible contract ===");
    {
      const SESSION = { nativeUserId: userId, loginAt: Date.now() };
      const app2 = express();
      app2.use(express.json());
      app2.use((req: any, _res, next) => {
        req.session = { ...SESSION, destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
        next();
      });
      await registerRoutes(app2 as any);
      const server2 = app2.listen(0);
      await new Promise<void>((r) => server2.once("listening", () => r()));
      const port2 = (server2.address() as any).port;
      try {
        const res = await fetch(`http://127.0.0.1:${port2}/api/logs/ai-search`, {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ query: `logs | where host.name = "endpoint-generic-103" and message:"${MARKER}" | head 20` }),
        });
        const body = await res.json().catch(() => ({}));
        ok(res.status === 200, `the ExQL search succeeds (got ${res.status}: ${JSON.stringify(body).slice(0, 200)})`);
        ok((body.totalCount ?? 0) >= 1 && (body.logs ?? []).some((l: any) => typeof l.message === "string" && l.message.includes(MARKER)),
          `the generic-ingest row IS returned by host.name — previously 0 rows while per-source/webhook returned 1 each (got totalCount=${body.totalCount})`);
      } finally {
        server2.close();
      }
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    const residue = await pool.query(`SELECT count(*)::int AS c FROM security_logs WHERE tenant_id = $1`, [tenantId]);
    ok((residue.rows[0]?.c ?? 0) === 0, `no residue in security_logs (got ${residue.rows[0]?.c})`);
  } finally {
    await cleanup().catch(() => {});
    batchLogWriter.stop();
    server.close();
    await pool.end();
  }

  console.log(`\n=== xn103-001-generic-ingest-exnorm-survives-gate: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
