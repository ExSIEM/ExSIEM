/** ExSIEM — release regression test. */
/**
 * An ingest receiver says "delivered" only for events the writer retained, and
 * a refused event can always be delivered again (audit 110 ING-01, ING-02,
 * ING-03, ING-15, ING-18, ING-19).
 *
 * Driven through the REAL routes (registerRoutes + registerHecRoutes on a real
 * express app, over a real socket), the REAL gate and dedup LRU, and the REAL
 * shared pipeline (processIngestedLogs). The only stubs are the persistence
 * seams — batchLogWriter.enqueue, the durable queue's pool — and the storage
 * reads that resolve a credential. Failures are injected at those seams:
 *
 *   · writer refusal (lane saturated, spool off)          → ING-01/02/03
 *   · durable-queue DB write failure (INSERT throws)       → ING-01
 *   · a crash inside the persist step (enqueue throws)     → ack must not be given
 *   · credential store outage                              → ING-15
 *
 * and after each, the sender's replay is shown to be stored exactly once — no
 * acknowledged event is lost, no refused event is suppressed as a "duplicate",
 * and no retained event is stored twice (the store stub is keyed by row id,
 * which is what the writer's ON CONFLICT (id) DO NOTHING does).
 *
 * DB-free: the database URL points at a closed port, so every tenant-rule read
 * fails closed to "no rules".
 *
 * RED-PROOF (each verified by reintroducing the defect):
 *   · logGate.ts — open the dedup window on the duplicate CHECK again (i.e.
 *     call openDedupWindow inside the `dupKey !== undefined` check) or make
 *     releaseDedupReservation a no-op → the "replay is stored" cases go red.
 *   · routes.ts processIngestedLogs — `const logId = log.id ?? randomUUID()`
 *     → the "stored exactly once" cases go red.
 *   · routes.ts /api/agents/logs and /api/fluentbit/logs — drop the
 *     `backpressureDropped > 0` 503 block → the 503 cases go red (201).
 *   · hecReceiver.ts resolveHecTenant — return 401 when lookupFailed → red.
 *
 * Usage: npx tsx tests/ingest-ack-follows-retention.test.ts
 */
process.env.DATABASE_URL = "postgresql://gate:gate@127.0.0.1:1/ingest_ack_gate_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.FIELD_ENCRYPTION_KEY ||= "0000000000000000000000000000000000000000000000000000000000000000";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error";
process.env.INGEST_AUTH_CACHE_TTL_MS = "0";

import express from "express";
import { createHash } from "node:crypto";

// This file pins what the gate does when volume reduction is switched ON
// (LOG_GATE_REDUCTION=on). Off — the default — the gate's own heuristics drop
// nothing; tests/the-gate-keeps-every-accepted-log.test.ts pins that.
process.env.LOG_GATE_REDUCTION = "on";


let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const { batchLogWriter } = await import("../server/batchLogWriter");
const { storage } = await import("../server/storage");
const { copyPool } = await import("../server/db");
const { _resetDedupForTest } = await import("../server/logGate");
const { otlpLogsToEntries } = await import("../server/otlpIngest");
const { hashForwarderSecret } = await import("../server/forwarderAuth");

// ── The persistence seam: a store keyed by row id (ON CONFLICT (id) DO NOTHING) ──
type Mode = "retain" | "refuse" | "throw";
let plan: Mode[] = [];          // per-call verdicts, consumed in order; default retain
const store = new Map<string, any>();
let enqueueCalls = 0;
(batchLogWriter as any).enqueue = (entry: any) => {
  enqueueCalls++;
  const mode = plan.shift() ?? "retain";
  if (mode === "throw") throw new Error("injected: writer crashed inside the persist step");
  if (mode === "refuse") return false;
  if (!entry.id) throw new Error("row reached the writer without an id");
  if (!store.has(entry.id)) store.set(entry.id, { ...entry });
  return true;
};
const storedMessages = () => [...store.values()].map((e) => e.message);
// A header-less auth line is stored as the headed form is: the program name becomes
// the source and the message is the sentence after it. Count by the sentence.
const countOf = (needle: string) => { const said = needle.replace(/^[\w-]+(?:\[\d+\])?:\s+/, ""); return storedMessages().filter((m) => String(m).includes(said)).length; };

// ── Credential reads ─────────────────────────────────────────────────────────
const AGENT_KEY = "agent-key-ingest-ack-gate";
const FB_AGENT = "11111111-2222-4333-8444-555555555555";
const FB_SECRET = "fb-secret-ingest-ack-gate";
(storage as any).getAgentByApiKey = async (k: string) =>
  k === AGENT_KEY ? { id: "00000000-0000-4000-8000-0000000000a1", name: "ack-gate-agent", tenantId: "ack-tenant", status: "active" } : undefined;
(storage as any).updateAgentLastSeen = async () => {};
(storage as any).getTenantByFluentbitAgentId = async (id: string) =>
  id === FB_AGENT ? { id: "ack-tenant", name: "ack", forwarderSecretHash: hashForwarderSecret(FB_SECRET) } : undefined;
(storage as any).createUploadedFile = async () => ({ id: "file-1" });
let tokenStoreDown = false;
(storage as any).getApiKeyByHash = async () => { if (tokenStoreDown) throw new Error("injected: credential store unavailable"); return undefined; };
(storage as any).getAgentByTokenHash = async (h: string) => {
  if (tokenStoreDown) throw new Error("injected: credential store unavailable");
  return h === createHash("sha256").update("hec-token-ack-gate").digest("hex") ? { tenantId: "ack-tenant" } : undefined;
};

// ── The real routes ─────────────────────────────────────────────────────────
const app = express();
app.use("/api/fluentbit", express.raw({ type: () => true, limit: "10mb" }));
const { HEC_PATH_PREFIXES, hecRawBody, hecAuthBeforeBody, registerHecRoutes } = await import("../server/hecReceiver");
app.use(HEC_PATH_PREFIXES, (req, res, next) => { hecAuthBeforeBody(req, res, next).catch(next); }, hecRawBody);
app.use(express.json({ limit: "10mb" }));
app.use(express.text({ type: ["text/plain", "application/x-ndjson", "application/nd-json", "application/ndjson"], limit: "10mb" }));
const { registerRoutes, processIngestedLogs } = await import("../server/routes");
await registerRoutes(app as any);
registerHecRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const base = `http://127.0.0.1:${(server.address() as any).port}`;

async function post(path: string, body: string, headers: Record<string, string>) {
  const r = await fetch(base + path, { method: "POST", headers, body });
  let j: any = null; try { j = await r.json(); } catch { /* not JSON */ }
  return { status: r.status, retryAfter: r.headers.get("retry-after"), body: j };
}

let n = 0;
// Low score (an ordinary auth line): dedup-eligible. Unique per call.
const lowLine = (tag: string) => `sshd[${++n}]: Accepted publickey for ${tag}${n} from 10.20.${n % 250}.7 port 22`;
// High score (≥ 6): bypasses dedup, so only the row id can prevent duplicates.
const highLine = (tag: string) => `ransomware malware exploit backdoor detected ${tag}${++n} on host srv${n}`;

try {
  console.log("\n── 1. ING-01: a refused event's retry is stored, not dropped as a duplicate ──");
  {
    _resetDedupForTest();
    const msg = lowLine("dedup-refuse");
    const ev = () => [{ timestamp: new Date(1_750_000_000_000), source: "dedup-src", level: "info" as const, category: "auth", message: msg, rawPayload: { a: 1 } }];
    plan = ["refuse"];
    const first = await processIngestedLogs(ev(), "ack-tenant", "b1", "splunk_hec");
    ok(first.backpressureDropped === 1 && first.accepted === 0, `first attempt: writer refused → backpressureDropped 1 (${JSON.stringify(first)})`);
    const replay = await processIngestedLogs(ev(), "ack-tenant", "b2", "splunk_hec");
    ok(replay.accepted === 1 && replay.policyDropped === 0, `replay after recovery is ACCEPTED, not policy-dropped as a duplicate (${JSON.stringify(replay)})`);
    ok(countOf(msg) === 1, `the event is stored exactly once (${countOf(msg)})`);
    const again = await processIngestedLogs(ev(), "ack-tenant", "b3", "splunk_hec");
    ok(again.policyDropped === 1 && countOf(msg) === 1, "exact dedup still holds once the event IS retained: a third copy is a duplicate");
  }
  {
    _resetDedupForTest();
    const msg = lowLine("dedup-same-batch");
    const two = [0, 1].map(() => ({ timestamp: new Date(), source: "dedup-src", level: "info" as const, category: "auth", message: msg, rawPayload: {} }));
    const r = await processIngestedLogs(two, "ack-tenant", "b4", "splunk_hec");
    ok(r.accepted === 1 && r.policyDropped === 1 && countOf(msg) === 1, `two identical low-score lines in one batch collapse to one (${JSON.stringify(r)})`);
  }

  console.log("\n── 2. ING-01: durable-queue DB write failure → nothing acked, replay stored ──");
  {
    _resetDedupForTest();
    process.env.INGEST_QUEUE_MODE = "pg";
    const realQuery = (copyPool as any).query;
    const realConnect = (copyPool as any).connect;
    const queued: any[] = [];
    let dbDown = true;
    (copyPool as any).query = async (sql: string, args?: any[]) => {
      if (dbDown) throw new Error("injected: connection to Postgres refused");
      if (/INSERT INTO ingest_queue/.test(sql)) { for (const id of args![0]) if (!queued.includes(id)) queued.push(id); return { rowCount: args![0].length, rows: [] }; }
      return { rowCount: 0, rows: [] };
    };
    (copyPool as any).connect = async () => {
      if (dbDown) throw new Error("injected: connection to Postgres refused");
      return { query: async () => ({ rowCount: 0, rows: [] }), release() {} };
    };
    const msg = lowLine("queue-fail");
    const ev = () => [{ timestamp: new Date(1_750_000_000_001), source: "q-src", level: "info" as const, category: "auth", message: msg, rawPayload: {} }];
    let threw = false;
    try { await processIngestedLogs(ev(), "ack-tenant", "q1", "splunk_hec"); } catch { threw = true; }
    ok(threw, "a failed durable-queue INSERT propagates (the receiver answers non-2xx: no ack)");
    dbDown = false;
    const replay = await processIngestedLogs(ev(), "ack-tenant", "q2", "splunk_hec");
    ok(replay.accepted === 1 && queued.length === 1, `the replay is queued, not dropped as a duplicate of the failed attempt (${JSON.stringify(replay)}, queued ${queued.length})`);
    (copyPool as any).query = realQuery;
    (copyPool as any).connect = realConnect;
    delete process.env.INGEST_QUEUE_MODE;
  }

  console.log("\n── 3. crash inside the persist step: no ack, and the replay loses nothing and duplicates nothing ──");
  {
    _resetDedupForTest();
    const tag = `crash${++n}`;
    const lines = [lowLine(tag), highLine(tag), lowLine(tag)];
    const body = lines.map((l, i) => JSON.stringify({ time: 1_750_000_100 + i, event: l, sourcetype: "linux:auth" })).join("\n");
    const hdr = { authorization: "Splunk hec-token-ack-gate", "content-type": "application/json" };
    plan = ["retain", "throw"];
    const crashed = await post("/services/collector/event", body, hdr);
    ok(crashed.status >= 500, `HEC answers non-2xx when the persist step crashes mid-batch (got ${crashed.status})`);
    const replay = await post("/services/collector/event", body, hdr);
    ok(replay.status === 200 && replay.body?.code === 0, `the sender's replay is acknowledged (${replay.status} ${JSON.stringify(replay.body)})`);
    for (const l of lines) ok(countOf(l) === 1, `…"${l.slice(0, 44)}…" stored exactly once (${countOf(l)})`);
  }

  console.log("\n── 4. ING-18: a whole-batch retry of a partly retained HIGH-severity batch adds no copies ──");
  {
    const tag = `hi${++n}`;
    const a = highLine(tag), b = highLine(tag);
    // level:error keeps the gate score ≥ 6, i.e. past the dedup LRU — only the row id can stop a copy.
    const body = JSON.stringify({ time: 1_750_000_200, event: a, level: "error" }) + JSON.stringify({ time: 1_750_000_201, event: b, level: "error" });
    const hdr = { authorization: "Splunk hec-token-ack-gate", "content-type": "application/json" };
    plan = ["retain", "refuse"];
    const first = await post("/services/collector/event", body, hdr);
    ok(first.status === 503 && first.body?.code === 9 && first.retryAfter, `partial retention → 503 code 9 + Retry-After (${first.status})`);
    const retry = await post("/services/collector/event", body, hdr);
    ok(retry.status === 200, `retry acknowledged (${retry.status})`);
    ok(countOf(a) === 1 && countOf(b) === 1, `each event stored once after the retry (a=${countOf(a)} b=${countOf(b)})`);
  }
  {
    // Two genuinely identical high-severity events inside ONE request stay two rows.
    const tag = `twin${++n}`;
    const l = highLine(tag);
    const ev = () => [0, 1].map(() => ({ timestamp: new Date(1_750_000_300_000), source: "twin", level: "error" as const, category: "malware", message: l, rawPayload: { x: 1 } }));
    await processIngestedLogs(ev(), "ack-tenant", "t1", "otlp");
    ok(countOf(l) === 2, `two identical events in one request are two rows (${countOf(l)})`);
    await processIngestedLogs(ev(), "ack-tenant", "t2", "otlp");
    ok(countOf(l) === 2, `…and re-sending that request adds none (${countOf(l)})`);
  }

  console.log("\n── 5. ING-02: the agent is never told 201 for events the writer did not retain ──");
  {
    const auth = { authorization: `Bearer ${AGENT_KEY}`, "content-type": "application/json" };
    const tag = `agent${++n}`;
    const batch = [
      { message: highLine(tag), category: "security", level: "error", timestamp: "2025-06-15T10:00:00Z" },
      { message: highLine(tag), category: "security", level: "error", timestamp: "2025-06-15T10:00:01Z" },
    ];
    plan = ["retain", "refuse"];
    const r = await post("/api/agents/logs", JSON.stringify(batch), auth);
    ok(r.status === 503 && r.retryAfter && r.body?.backpressureDropped === 1, `writer refused 1 of 2 → 503 + Retry-After (${r.status} ${JSON.stringify(r.body)})`);
    const again = await post("/api/agents/logs", JSON.stringify(batch), auth);
    ok(again.status === 201, `the agent's re-send is acknowledged (${again.status})`);
    ok(countOf(batch[0].message) === 1 && countOf(batch[1].message) === 1, "…and each event is stored once");
    // Gate-bypassed telemetry (FIM) is refused the same way.
    const fim = [{ message: `file modified /etc/shadow ${tag}`, category: "file_integrity", timestamp: "2025-06-15T10:00:02Z" }];
    plan = ["refuse"];
    const t = await post("/api/agents/logs", JSON.stringify(fim), auth);
    ok(t.status === 503, `refused gate-bypassed telemetry → 503, not 201 (${t.status})`);
    const t2 = await post("/api/agents/logs", JSON.stringify(fim), auth);
    ok(t2.status === 201 && countOf(fim[0].message) === 1, `…re-sent and stored once (${t2.status}, ${countOf(fim[0].message)})`);
    // A policy drop alone is still an acknowledgement.
    const p = await post("/api/agents/logs", JSON.stringify([{ message: "", category: "security" }]), auth);
    ok(p.status === 201 && p.body?.policyDropped === 1, `an empty (policy-dropped) record is still 201 (${p.status})`);
  }

  console.log("\n── 6. ING-03: Fluent Bit is told 503 when a record was not retained ──");
  {
    const tag = `fb${++n}`;
    const recs = [{ log: highLine(tag), date: 1_750_000_400 }, { log: highLine(tag), date: 1_750_000_401 }];
    const hdr = { "content-type": "application/json", "x-api-key": FB_SECRET };
    plan = ["refuse", "retain"];
    const r = await post(`/api/fluentbit/logs/${FB_AGENT}`, JSON.stringify(recs), hdr);
    ok(r.status === 503 && r.retryAfter && r.body?.backpressureDropped === 1, `writer refused 1 of 2 → 503 + Retry-After (${r.status} ${JSON.stringify(r.body)})`);
    const again = await post(`/api/fluentbit/logs/${FB_AGENT}`, JSON.stringify(recs), hdr);
    ok(again.status === 201, `the retry is acknowledged (${again.status})`);
    ok(countOf(recs[0].log) === 1 && countOf(recs[1].log) === 1, "…and each record is stored once");
  }

  console.log("\n── 7. ING-15: a credential-store outage is 503 busy, not 401 invalid token ──");
  {
    tokenStoreDown = true;
    const r = await post("/services/collector/event", JSON.stringify({ event: "x" }), { authorization: "Splunk some-token", "content-type": "application/json" });
    ok(r.status === 503 && r.body?.code === 9 && r.retryAfter, `store down → 503 code 9 + Retry-After (${r.status} ${JSON.stringify(r.body)})`);
    tokenStoreDown = false;
    const bad = await post("/services/collector/event", JSON.stringify({ event: "x" }), { authorization: "Splunk wrong-token", "content-type": "application/json" });
    ok(bad.status === 401 && bad.body?.code === 4, `store up, unknown token → still 401 code 4 (${bad.status})`);
  }

  console.log("\n── 8. ING-19: an out-of-Date-range OTLP time never throws after the row is enqueued ──");
  {
    const [e] = otlpLogsToEntries({ resourceLogs: [{ scopeLogs: [{ logRecords: [{ timeUnixNano: "1e100", body: { stringValue: highLine("otlpdate") } }] }] }] });
    ok(e && !Number.isNaN(e.timestamp.getTime()), "the converter yields a valid Date for timeUnixNano 1e100");
    const bad = { timestamp: new Date(NaN), source: "otlp", level: "error" as const, category: "otlp", message: highLine("nandate"), rawPayload: {} };
    let threw: unknown = null;
    const before = enqueueCalls;
    try { await processIngestedLogs([bad], "ack-tenant", "d1", "otlp"); } catch (err) { threw = err; }
    ok(threw === null, `an Invalid Date reaching the pipeline does not throw (${String(threw)})`);
    const row = [...store.values()].find((x) => x.message === bad.message);
    ok(enqueueCalls === before + 1 && row && !Number.isNaN(new Date(row.timestamp).getTime()), "…and the stored row carries a valid time");
  }
} finally {
  server.close();
}

console.log(`\n${failed ? "❌" : "✅"} ingest-ack-follows-retention: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
