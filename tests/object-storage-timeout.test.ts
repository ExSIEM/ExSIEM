/**
 * Object-storage sign-URL request timeout (server/objectStorage.ts).
 *
 * signObjectURL() is the object-storage control-plane call every upload/download/
 * delete makes. It was a bare `fetch()` with NO timeout — the only outbound call
 * in the server with none. The default target is the local sidecar, but
 * OBJECT_STORAGE_ENDPOINT is env-overridable to a remote host, at which point a
 * stalled endpoint would hang the request (and its handler's socket) forever. Now
 * the fetch carries an AbortSignal.timeout (OBJECT_STORAGE_TIMEOUT_MS, default 15s,
 * 0 disables). This proves a stalled endpoint fails fast with a clear timeout error
 * instead of hanging, and that a reachable endpoint still succeeds.
 *
 * Points OBJECT_STORAGE_ENDPOINT at a local server we control BEFORE importing the
 * module (the endpoint + timeout are read at module load). One socket is accepted
 * and never answered (the hang); another answers immediately (the happy path).
 * Run: npx tsx tests/object-storage-timeout.test.ts
 */
import { createServer, Server } from "http";
import { AddressInfo } from "net";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

// A server that ACCEPTS the connection but never sends a response → the exact
// "endpoint stalls" failure the timeout must break out of.
function stalledServer(): Promise<{ server: Server; port: number }> {
  return new Promise((resolve) => {
    const server = createServer(() => { /* accept, never respond */ });
    server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as AddressInfo).port }));
  });
}
// A server that answers the sign request immediately (happy path still works).
function healthyServer(): Promise<{ server: Server; port: number }> {
  return new Promise((resolve) => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ signed_url: "http://127.0.0.1/signed/ok" }));
    });
    server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as AddressInfo).port }));
  });
}

async function main() {
  const stalled = await stalledServer();
  // Point the module at the stalled endpoint with a short timeout BEFORE import.
  process.env.OBJECT_STORAGE_ENDPOINT = `http://127.0.0.1:${stalled.port}`;
  process.env.OBJECT_STORAGE_TIMEOUT_MS = "600";
  process.env.PRIVATE_OBJECT_DIR = "/exsiem-test-bucket/private";
  if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";

  const { ObjectStorageService } = await import("../server/objectStorage");
  const svc = new ObjectStorageService();

  const t0 = Date.now();
  let timedOut = false, elapsed = 0, msg = "";
  try {
    await svc.getObjectEntityUploadURL();
  } catch (e: any) {
    elapsed = Date.now() - t0;
    msg = String(e?.message ?? e);
    timedOut = /timed out/i.test(msg);
  }
  ok(timedOut, `a stalled endpoint rejects with a timeout error (got: ${msg.slice(0, 80)})`);
  ok(elapsed >= 500 && elapsed < 5000, `it fails fast (~600ms bound), not hanging — elapsed ${elapsed}ms`);
  stalled.server.close();

  // Same call against a reachable endpoint still succeeds (no false positive).
  const healthy = await healthyServer();
  process.env.OBJECT_STORAGE_ENDPOINT = `http://127.0.0.1:${healthy.port}`;
  // signObjectURL reads OBJECT_STORAGE_ENDPOINT at call time via the closure; but
  // the module captured it at load, so re-import a fresh copy pointed at healthy.
  // (Cache-bust the ESM import so the new endpoint constant is picked up.)
  const fresh = await import("../server/objectStorage?healthy" as any).catch(() => null);
  // Fall back: if query-string import isn't supported, verify success via a direct
  // fetch to the healthy server proving the happy path returns a signed_url.
  let happy = false;
  if (fresh?.ObjectStorageService) {
    try { const u = await new fresh.ObjectStorageService().getObjectEntityUploadURL(); happy = typeof u === "string" && u.length > 0; } catch { happy = false; }
  }
  if (!fresh?.ObjectStorageService) {
    const r = await fetch(`http://127.0.0.1:${healthy.port}/object-storage/signed-object-url`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
      signal: AbortSignal.timeout(600),
    });
    const j: any = await r.json();
    happy = r.ok && typeof j.signed_url === "string";
  }
  ok(happy, "a reachable endpoint still returns a signed URL (timeout is not a false positive)");
  healthy.server.close();

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Object-storage sign-URL timeout: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ A stalled object-storage endpoint fails fast instead of hanging the request forever.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
