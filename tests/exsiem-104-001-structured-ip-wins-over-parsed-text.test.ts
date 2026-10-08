/** ExSIEM — release regression test. */
/**
 * EXSIEM-104-001 (2.1359.0 Differential Retest, High, evidence grade
 * live-reproduced) — a conflicting IP in a structured event's free-text
 * message overrode the structured event's own typed source/destination IP
 * column on the generic machine-ingest endpoint.
 *
 * WHAT THIS REPRODUCED. The 2.1358.0 fix (XN103-001) made the generic
 * /api/logs/ingest route MERGE the ExNorm tree into `normalized_payload`
 * instead of discarding it, so `normalized_payload.source.ip` held the
 * structured, authoritative address. But the route separately assigned the
 * typed, INDEXED `source_ip`/`destination_ip` columns with parser-first
 * precedence and, for every field but sourceIp, no fallback to the
 * structured value at all:
 *
 *   sourceIp:      gate.parsedFields.sourceIp ?? log.sourceIp,
 *   destinationIp: gate.parsedFields.destinationIp,
 *   user:          gate.parsedFields.user,
 *   action:        gate.parsedFields.action,
 *   port:          gate.parsedFields.port,
 *   protocol:      gate.parsedFields.protocol,
 *
 * ExQL's `sourceIp`/`destinationIp` filters read those typed columns, not
 * the JSON tree — so an incidental IP in the message text (the thing the
 * gate's text parser extracts) silently won the typed column over a VALID
 * structured `source.ip`, and a structured `destination.ip` with no IP
 * mentioned in the text was simply dropped (no fallback existed for it at
 * all). An analyst searching `sourceIp = "<structured IP>"` got zero rows
 * for a real event, while `sourceIp = "<incidental text IP>"` returned it.
 *
 * THE FIX (server/lib/pushIngestRow.ts + server/routes.ts): a new
 * preferStructuredIp(structuredIp, parsedIp) keeps the structured value
 * whenever it is present and a well-formed IP (net.isIP), falling back to
 * the parser's extraction only when structured is absent or malformed — so
 * a garbage `source.ip` from a broken adapter never silently blanks the
 * column when the parser found a real address in the text. The same
 * structured-wins precedence, without IP validation (a free-text scalar has
 * no format to validate against), now applies to user/action/port/protocol
 * too, each of which previously had NO fallback to the structured value.
 *
 * HOW THIS IS CHECKED. A real write:logs API key POSTs the audit's own
 * reproduction shape (conflicting source IP in structured JSON vs. message
 * text, plus a structured-only destination IP) to the real route over HTTP;
 * the real batch writer persists it to a real Postgres; this asserts the
 * stored row's source_ip/destination_ip columns are the STRUCTURED values,
 * and that the real ExQL search route finds the event by the structured
 * source IP and NOT by the incidental text IP — the exact query matrix the
 * audit's own report specifies. A fast, DB-free pass first exercises
 * preferStructuredIp directly against the audit's "malformed adapter value"
 * concern.
 *
 * Run: DATABASE_URL=… npx tsx tests/exsiem-104-001-structured-ip-wins-over-parsed-text.test.ts
 */
import express from "express";
import { randomUUID, createHash, randomBytes } from "node:crypto";
import { preferStructuredIp } from "../server/lib/pushIngestRow";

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
const MARKER = `EXSIEM_104_001_${S}`;
const apiKey = `exs_${randomBytes(24).toString("hex")}`;
const apiKeyHash = createHash("sha256").update(apiKey).digest("hex");

const STRUCTURED_SOURCE_IP = "203.0.113.104";
const STRUCTURED_DEST_IP = "203.0.113.105";
const PARSED_TEXT_IP = "198.51.100.201"; // the audit's own reproduction IP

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
  console.log("\n=== 0. preferStructuredIp — the audit's own adversarial cases, DB-free ===");
  ok(preferStructuredIp(STRUCTURED_SOURCE_IP, PARSED_TEXT_IP) === STRUCTURED_SOURCE_IP,
    "a valid structured IP wins over a conflicting parsed one");
  ok(preferStructuredIp(undefined, PARSED_TEXT_IP) === PARSED_TEXT_IP,
    "the parser fills in when structured is absent");
  ok(preferStructuredIp("not-an-ip", PARSED_TEXT_IP) === PARSED_TEXT_IP,
    "a malformed structured value (a broken adapter's garbage) falls back to the parser rather than blanking the column");
  ok(preferStructuredIp(STRUCTURED_SOURCE_IP, undefined) === STRUCTURED_SOURCE_IP,
    "structured alone is kept when the parser extracted nothing");
  ok(preferStructuredIp(undefined, undefined) === undefined, "both absent resolves to undefined, not a thrown error");
  ok(preferStructuredIp("2001:db8::1", PARSED_TEXT_IP) === "2001:db8::1", "a valid IPv6 structured address also wins");

  // registerRoutes() alone does not start the batch writer's lane timers —
  // only server/index.ts's bootstrap does that (see XN103-001's own gate).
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
      [tenantId, `exsiem104-${S}`, `${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'ExSIEM','Tester',$3,'admin')`,
      [userId, `exsiem104-user-${S}@example.test`, tenantId]);
    await pool.query(
      `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active)
       VALUES ($1,$2,'exsiem104-gate',$3,$4,ARRAY['write:logs'],true)`,
      [tenantId, userId, apiKeyHash, apiKey.slice(0, 12)]);

    // The audit's own EXSIEM-104-001 reproduction payload: the structured
    // source.ip conflicts with an IP incidentally present in the free-text
    // message, and destination.ip appears ONLY in the structured JSON (the
    // text has no "to <ip>" the parser could ever extract).
    const payload = {
      message: `Failed password for invalid user admin from ${PARSED_TEXT_IP} port 22 ssh2 ${MARKER}`,
      source: { ip: STRUCTURED_SOURCE_IP },
      destination: { ip: STRUCTURED_DEST_IP },
      host: { name: `exsiem-precedence-${S}` },
      process: { name: "powershell.exe" },
    };

    console.log("\n=== 1. the generic route accepts the conflicting structured event ===");
    {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ingest`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": apiKey },
        body: JSON.stringify(payload),
      });
      const body = await res.json().catch(() => ({}));
      ok(res.status === 200, `HTTP 200 (got ${res.status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(body?.accepted === 1 && body?.rejected === 0, `accepted:1, rejected:0 (got ${JSON.stringify(body)})`);
    }

    console.log("\n=== 2. the typed, indexed columns carry the STRUCTURED values, not the text's ===");
    const row = await waitFor("the row to land in security_logs", async () => {
      const r = await pool.query(
        `SELECT source_ip, destination_ip, normalized_payload FROM security_logs WHERE tenant_id = $1 AND message LIKE $2 LIMIT 1`,
        [tenantId, `%${MARKER}%`]);
      return r.rows[0] ?? null;
    });
    ok(!!row, "the row is persisted (the batch writer flushed it)");
    if (row) {
      ok(row.source_ip === STRUCTURED_SOURCE_IP,
        `source_ip is the structured address, not the message's incidental IP (got "${row.source_ip}", conflicting text IP was "${PARSED_TEXT_IP}")`);
      ok(row.destination_ip === STRUCTURED_DEST_IP,
        `destination_ip survives from structured JSON alone — previously had NO fallback and was dropped entirely (got "${row.destination_ip}")`);
      const np = row.normalized_payload ?? {};
      ok(np.source?.ip === STRUCTURED_SOURCE_IP, `normalized_payload.source.ip is still the structured address (got "${np.source?.ip}")`);
    }

    console.log("\n=== 3. ExQL finds the event by the structured IP, never by the incidental text IP ===");
    // executeExQL directly, not the /api/logs/ai-search route: that route layers
    // an UNRELATED zero-result "evidence store" fallback on top (server/searchConsistency.ts,
    // from a different audit, B50-UI-002) that — by design — keyword-probes the raw
    // message for a query's quoted literals whenever the structured query returns 0,
    // to catch indexing lag. Since this test's message intentionally contains the
    // conflicting IP as text (the audit's own reproduction shape), that probe finds
    // it and reports a "match", which would make a true negative here look like a
    // false one. executeExQL is the exact function the route calls for the real
    // query; this isolates the precedence fix from that orthogonal feature.
    {
      const { executeExQL } = await import("../server/exqlEngine");
      const structuredHit = await executeExQL(`logs | where sourceIp = "${STRUCTURED_SOURCE_IP}" and message:"${MARKER}"`, tenantId);
      ok((structuredHit.totalCount ?? 0) >= 1,
        `sourceIp = structured address finds the event — this was the audit's reproduction: previously 0 rows (got totalCount=${structuredHit.totalCount})`);

      const parsedTextMiss = await executeExQL(`logs | where sourceIp = "${PARSED_TEXT_IP}" and message:"${MARKER}"`, tenantId);
      ok((parsedTextMiss.totalCount ?? 0) === 0,
        `sourceIp = the incidental text IP does NOT find this event — previously 1 row (got totalCount=${parsedTextMiss.totalCount})`);

      const destHit = await executeExQL(`logs | where destinationIp = "${STRUCTURED_DEST_IP}" and message:"${MARKER}"`, tenantId);
      ok((destHit.totalCount ?? 0) >= 1,
        `destinationIp = structured address finds the event — previously dropped entirely, no fallback existed (got totalCount=${destHit.totalCount})`);
    }

    console.log("\n=== 4. the real authenticated /api/logs/ai-search route reaches the same result end to end ===");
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
          body: JSON.stringify({ query: `logs | where sourceIp = "${STRUCTURED_SOURCE_IP}" and message:"${MARKER}" | head 20` }),
        });
        const body = await res.json().catch(() => ({}));
        ok(res.status === 200, `the authenticated route succeeds (got ${res.status}: ${JSON.stringify(body).slice(0, 200)})`);
        ok((body.totalCount ?? 0) >= 1, `the authenticated route also finds the event by the structured IP (got totalCount=${body.totalCount})`);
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

  console.log(`\n=== exsiem-104-001-structured-ip-wins-over-parsed-text: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
