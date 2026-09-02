/**
 * FUNCTIONAL proof for EX25-001: an ingest node survives a restart without
 * re-enrolling, and all of a host's workers share one identity.
 *
 * The sibling test (cluster-enrollment-lifecycle) asserts the shape of the source.
 * This one actually runs the forwarder against a mock manager and watches which
 * HTTP calls it makes, because the defect was behavioural, not textual:
 *
 *   - The enrollment token is single-use. The installer writes ONE into the ingest
 *     .env, so a node gets exactly one chance to enroll, ever.
 *   - The manager discloses a node's secret only to a caller that can already
 *     prove ownership by presenting it (otherwise CLUSTER_KEY alone would let
 *     anyone hijack a node).
 *   - The credential used to live only in process memory.
 *
 * Those three together meant a restart came back with no secret AND a spent
 * token: it re-registered, the manager withheld the secret, every forward and
 * heartbeat 403'd, and the node's share of ingest filled a 50k in-memory buffer
 * and then spilled over the side.
 *
 * What this test pins:
 *   1. First boot REGISTERS once and persists the credential 0600.
 *   2. The state file is HOST-keyed (no -wN suffix), which is what lets every
 *      worker of a host share one identity and spend the single token once.
 *   3. A restart (a genuinely fresh module instance) HEARTBEATS with the
 *      recovered secret and never registers again.
 *
 * Assertion 3 is the one that fails on the old code: with memory-only
 * credentials the restarted instance has no identity and must register a second
 * time — which, against a real manager and a spent token, is the outage.
 *
 * Run: npx tsx tests/cluster-enrollment-restart-functional.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";

import http from "http";
import { mkdtempSync, rmSync, readdirSync, readFileSync, statSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ── Mock manager ─────────────────────────────────────────────────────────────
const calls: string[] = [];
const NODE_ID = "node-abc-123";
const NODE_SECRET = "s3cr3t-" + "f".repeat(52);

const srv = http.createServer((req, res) => {
  calls.push(`${req.method} ${req.url}`);
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    res.setHeader("content-type", "application/json");
    if (req.url?.includes("/nodes/register")) {
      // A real manager only discloses the secret when it mints the row (or to a
      // caller that proves ownership). Always returning it here is DELIBERATELY
      // generous — it means this test cannot pass just because the mock was kind:
      // assertion 3 is about whether register is called at all.
      res.end(JSON.stringify({ id: NODE_ID, nodeSecret: NODE_SECRET }));
      return;
    }
    res.end(JSON.stringify({ ok: true }));
  });
});
await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
const port = (srv.address() as any).port;

const stateDir = mkdtempSync(join(tmpdir(), "exsiem-node-"));
process.env.EXSIEM_MODE = "ingest";
process.env.EXSIEM_MANAGER_URL = `http://127.0.0.1:${port}`;
process.env.EXSIEM_NODE_STATE_DIR = stateDir;
process.env.EXSIEM_NODE_NAME = "ingest-01";
process.env.CLUSTER_KEY = "test-cluster-key";
delete process.env.EXSIEM_CLUSTER_TLS_REQUIRE;

const registerCount = () => calls.filter((c) => c.includes("/nodes/register")).length;
const heartbeatCount = () => calls.filter((c) => c.includes("/nodes/heartbeat")).length;

try {
  // ── 1. First boot ──────────────────────────────────────────────────────────
  console.log("\n── First boot: enroll once, persist the credential ──");
  const boot1: any = await import("../server/ingestForwarder.ts?instance=boot1");
  boot1.startHeartbeatCycle();
  for (let i = 0; i < 60 && registerCount() === 0; i++) await sleep(50);
  boot1.stopHeartbeatCycle?.();

  ok(registerCount() === 1, `first boot registered exactly once (got ${registerCount()})`);

  // Wait for the FILE, not for the request.
  //
  // registerCount() counts what the mock server has SEEN, and the server sees
  // the request before the client has received the response, parsed the
  // nodeSecret out of it, and written it to disk. The loop above therefore exits
  // in the gap between those two events, and on a loaded runner that gap is wide
  // enough to lose: `readdirSync` returned 0 entries, `files[0] ?? ""` made the
  // path the DIRECTORY, and the assertion below died with EISDIR instead of
  // reporting anything useful. Twice in three CI runs, green locally every time.
  //
  // saveNodeIdentity writes `<file>.tmp` and renames it into place, so the only
  // state that means "persisted" is the final name existing — a bare count could
  // also match the temp file mid-write. Nothing here is relaxed: if the file
  // never appears the assertions still fail, they just fail saying so.
  const settled = (): string[] => readdirSync(stateDir).filter((f) => !f.endsWith(".tmp"));
  for (let i = 0; i < 100 && settled().length === 0; i++) await sleep(50);

  const files = settled();
  ok(files.length === 1, `exactly one state file written (got ${files.length}: ${files.join(", ")})`);

  const fname = files[0] ?? "";
  // The whole multi-worker fix: the file is named for the HOST. If it were
  // worker-keyed ("ingest-01-w0.json") each worker would need its own enrollment,
  // and the single installer token can only ever satisfy one of them.
  ok(fname === "ingest-01.json",
    `state file is HOST-keyed, not worker-keyed (got "${fname}", must not contain -w0)`);
  ok(!/-w\d+\.json$/.test(fname), "no worker suffix — every worker of this host resolves to this same file");

  // Only read the file if there IS one. Without this guard, a genuine
  // persistence failure crashed here — `files[0] ?? ""` makes the path the
  // directory and readFileSync raises EISDIR — so the run ended on a filesystem
  // error instead of on the assertions that had already diagnosed it. A gate
  // that cannot report its own finding is half a gate.
  if (files.length === 1) {
    const full = join(stateDir, fname);
    ok((statSync(full).mode & 0o777) === 0o600, "credential file is 0600 (owner-only)");
    const saved = JSON.parse(readFileSync(full, "utf8"));
    ok(saved.nodeId === NODE_ID && saved.nodeSecret === NODE_SECRET,
      "the node id AND secret were persisted (the secret is what a restart cannot otherwise recover)");
  } else {
    ok(false, "credential file is 0600 (owner-only) — no state file was persisted to check");
    ok(false, "the node id AND secret were persisted — no state file was persisted to check");
  }

  // ── 2. Restart ─────────────────────────────────────────────────────────────
  console.log("\n── Restart: recover the identity, do NOT re-enroll ──");
  const beforeRestart = registerCount();
  const hbBefore = heartbeatCount();

  // A distinct module specifier gives a genuinely fresh instance with empty
  // module-level state — the same thing a process restart produces.
  const boot2: any = await import("../server/ingestForwarder.ts?instance=boot2");
  boot2.startHeartbeatCycle();
  for (let i = 0; i < 60 && heartbeatCount() === hbBefore && registerCount() === beforeRestart; i++) await sleep(50);
  boot2.stopHeartbeatCycle?.();

  ok(registerCount() === beforeRestart,
    `restart did NOT re-register (register calls still ${beforeRestart}) — the old memory-only code had to`);
  ok(heartbeatCount() > hbBefore,
    `restart authenticated and heartbeated with the recovered secret (${hbBefore} → ${heartbeatCount()})`);
} finally {
  await new Promise<void>((r) => srv.close(() => r()));
  rmSync(stateDir, { recursive: true, force: true });
}

console.log("\n  manager calls observed: " + JSON.stringify(calls));
console.log("\n═══════════════════════════════════════════════════");
console.log(`  Enrollment restart (functional) gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ A restarted ingest node cannot recover its identity — it would re-enroll against a spent token.");
  process.exit(1);
}
console.log("✅ One enrollment per host, persisted 0600, and a restart heartbeats instead of re-enrolling!");
process.exit(0);
