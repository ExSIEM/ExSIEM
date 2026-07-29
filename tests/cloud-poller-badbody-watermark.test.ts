/**
 * Round 400 Lane B — cloud API poller degradation under a malformed vendor response.
 *
 * Drives the REAL server/cloudApiPoller.pollSourceById against a REAL local HTTP
 * origin + REAL Postgres. Only the network endpoint is under our control; the
 * parser, watermark logic, and DB writes are the production code.
 *
 * Faults injected:
 *   1. TRUNCATED JSON body (200 OK, body ends mid-object) — a page cut off
 *      mid-stream. The poller must throw-and-skip: mark the source error and
 *      HOLD the poll cursor (never advance past events it could not parse).
 *   2. HTTP 200 with an ERROR body ({"error": ...}) where a list was expected —
 *      the poller must NOT wrongly advance the watermark (data past the cursor
 *      would be skipped forever). Treating it as "zero events" is acceptable
 *      ONLY if the cursor is held.
 *   3. Positive control: a VALID page advances the cursor — proving "held" in
 *      the fault cases is a real, load-bearing distinction.
 *
 * DB-dependent: requires DATABASE_URL (uses the `default` tenant). Sets
 * EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS so the SSRF guard permits the 127.0.0.1
 * test origin (production endpoints are public; this only relaxes the host check
 * for the loopback test server, exactly as the SSRF guard documents).
 *
 * Run: npx tsx tests/cloud-poller-badbody-watermark.test.ts
 */

process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";

import http from "http";
import { AddressInfo } from "net";
import { db } from "../server/db";
import { logIngestionSources, securityLogs } from "@shared/schema";
import { eq } from "drizzle-orm";
import { pollSourceById } from "../server/cloudApiPoller";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${msg}\n`); }
  else { failed++; failures.push(msg); process.stdout.write(`  ❌ ${msg}\n`); }
}

// ── Mode-switchable local origin ────────────────────────────────────────────
type Mode = "truncated" | "errorbody" | "valid";
let mode: Mode = "truncated";

const server = http.createServer((req, res) => {
  if (mode === "truncated") {
    // 200 OK, but the JSON body is cut off mid-object (simulates a connection
    // that delivered a partial page). Content-Type says JSON; body won't parse.
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"events":[{"id":"evt-1","timestamp":"2026-01-01T00:00:00Z","message":"hi"},{"id":"evt-2","tim');
  } else if (mode === "errorbody") {
    // 200 OK, but the body is an error object where a list was expected.
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "rate limited", code: 429, message: "slow down" }));
  } else {
    // A clean page of one event under eventsPath "events".
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ events: [{ id: "evt-100", timestamp: "2026-01-01T00:00:00Z", message: "real event" }] }));
  }
});

const SENTINEL = "SENTINEL_CURSOR_V1";
const TENANT = "default";
let sourceId = "";

async function readSource() {
  const [row] = await db.select().from(logIngestionSources).where(eq(logIngestionSources.id, sourceId)).limit(1);
  return row as any;
}

async function resetSource(endpoint: string) {
  await db.update(logIngestionSources).set({
    apiEndpoint: endpoint,
    pollCursor: SENTINEL,
    status: "active",
    errorMessage: null,
    eventsReceived: 0,
  } as any).where(eq(logIngestionSources.id, sourceId));
}

async function main() {
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as AddressInfo).port;
  const endpoint = `http://127.0.0.1:${port}/events`;

  // Create the source row.
  const [row] = await db.insert(logIngestionSources).values({
    tenantId: TENANT,
    name: `__test_cloud_badbody_${Date.now()}`,
    sourceType: "cloud_api",
    apiEndpoint: endpoint,
    isEnabled: true,
    pollCursor: SENTINEL,
    pollIntervalMinutes: 5,
    pollCredentials: { authType: "none", eventsPath: "events" },
    status: "active",
  } as any).returning({ id: logIngestionSources.id });
  sourceId = (row as any).id;

  try {
    // ── Fault 1: truncated JSON ──────────────────────────────────────────────
    console.log("\n── Fault 1: truncated JSON mid-stream ──");
    mode = "truncated";
    await resetSource(endpoint);
    const r1 = await pollSourceById(sourceId, TENANT);
    const s1 = await readSource();
    ok(r1.ingested === 0, "truncated: reports 0 ingested");
    ok(!!r1.error, `truncated: surfaces an error to the caller (got: ${r1.error ?? "<none>"})`);
    ok(s1.status === "error", `truncated: source marked status=error (got: ${s1.status})`);
    ok(s1.pollCursor === SENTINEL, `truncated: poll cursor HELD at sentinel — no advance past unparsed page (got: ${JSON.stringify(s1.pollCursor)})`);
    ok((s1.eventsReceived ?? 0) === 0, "truncated: no events credited");

    // ── Fault 2: HTTP 200 error body ─────────────────────────────────────────
    console.log("\n── Fault 2: HTTP 200 with an error body (list expected) ──");
    mode = "errorbody";
    await resetSource(endpoint);
    const r2 = await pollSourceById(sourceId, TENANT);
    const s2 = await readSource();
    ok(r2.ingested === 0, "errorbody: reports 0 ingested");
    ok(s2.pollCursor === SENTINEL, `errorbody: poll cursor HELD — watermark NOT wrongly advanced past unseen events (got: ${JSON.stringify(s2.pollCursor)})`);
    ok((s2.eventsReceived ?? 0) === 0, "errorbody: no phantom events credited");

    // ── Positive control: valid page advances the cursor ─────────────────────
    console.log("\n── Positive control: a valid page advances the watermark ──");
    mode = "valid";
    await resetSource(endpoint);
    await pollSourceById(sourceId, TENANT);
    const s3 = await readSource();
    ok(s3.pollCursor === "evt-100", `valid: cursor advanced to last event id (got: ${JSON.stringify(s3.pollCursor)})`);
    ok(s3.status === "active", `valid: source active (got: ${s3.status})`);
  } finally {
    // Cleanup: remove the source row and any ingested rows for it.
    try {
      const s = await readSource();
      if (s?.name) await db.delete(securityLogs).where(eq(securityLogs.source, s.name));
    } catch { /* best effort */ }
    await db.delete(logIngestionSources).where(eq(logIngestionSources.id, sourceId)).catch(() => {});
    await new Promise<void>((r) => server.close(() => r()));
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Cloud-poller bad-body watermark: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Malformed vendor responses never advance the poll watermark.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
