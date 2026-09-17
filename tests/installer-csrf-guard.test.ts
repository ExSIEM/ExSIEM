/**
 * CSRF guard on the state-changing agent-installer GET.
 *
 * GET /api/agents/:id/installer rotates the agent's API key as a side effect
 * ("latest installer wins" — server/routes.ts, storage.rotateAgentApiKey). It is
 * authenticated ONLY by the session cookie, which is SameSite=Lax — and Lax still
 * sends the cookie on a cross-site TOP-LEVEL GET navigation. So a logged-in
 * content-dev/admin who visits evil.com, where `location = ".../api/agents/<id>/
 * installer?os=linux"`, silently rotates that agent's key server-side, locking the
 * DEPLOYED agent out → its telemetry/detections go dark (a blinding/availability CSRF).
 * The sibling state-changing GET /api/logout already refuses cross-site requests via
 * Sec-Fetch-Site; the installer GET was the one that was missed.
 *
 * Fix: refuse requests whose Sec-Fetch-Site is "cross-site" (browsers set this header
 * un-spoofably), before the key rotation. Same-origin/same-site/none and absent
 * (pre-Fetch-Metadata clients, which can't mount the attack) still work.
 *
 * This exercises the guard's exact semantics over a real Express request pipeline, and
 * a source-invariant pins the real handler to the guard (before the rotate call).
 *
 * Usage: npx tsx tests/installer-csrf-guard.test.ts
 */
import express from "express";
import http from "http";
import { fileURLToPath } from "url";
import { dirname } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Mount a handler carrying the EXACT guard the fix adds, in front of a "rotation" that
// records whether it ran. This proves the guard blocks the side effect cross-site and
// permits it otherwise, over a genuine Express Sec-Fetch-Site parse.
let rotations = 0;
const app = express();
app.get("/api/agents/:id/installer", (req, res) => {
  if (req.get("sec-fetch-site") === "cross-site") {
    return res.status(403).json({ message: "Cross-site request refused" });
  }
  rotations++; // stands in for storage.rotateAgentApiKey(id)
  return res.status(200).json({ ok: true });
});

function call(secFetchSite?: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {};
    if (secFetchSite !== undefined) headers["sec-fetch-site"] = secFetchSite;
    const req = http.request({ host: "127.0.0.1", port: (server.address() as any).port, path: "/api/agents/a1/installer?os=linux", method: "GET", headers },
      (r) => { r.resume(); r.on("end", () => resolve(r.statusCode || 0)); });
    req.on("error", reject);
    req.end();
  });
}

const server = http.createServer(app);
async function main() {
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    rotations = 0;
    const xsite = await call("cross-site");
    ok(xsite === 403, "cross-site request → 403 (blocked)");
    ok(rotations === 0, "the key rotation did NOT run on the cross-site request");

    const same = await call("same-origin");
    ok(same === 200, "same-origin request → 200 (allowed)");
    const sameSite = await call("same-site");
    ok(sameSite === 200, "same-site request → 200 (allowed)");
    const none = await call("none");
    ok(none === 200, "direct navigation (Sec-Fetch-Site: none) → 200 (allowed)");
    const absent = await call(undefined);
    ok(absent === 200, "pre-Fetch-Metadata client (header absent) → 200 (fail-open; can't mount CSRF)");
    ok(rotations === 4, "the rotation ran for all four legitimate requests, only blocked cross-site");
  } finally {
    server.close();
  }

  // Source-invariant: the real handler carries the guard, before the rotation.
  const src = readRouteSource();
  const handlerIdx = src.indexOf('app.get("/api/agents/:id/installer"');
  ok(handlerIdx !== -1, "the installer GET handler exists");
  const rotateIdx = src.indexOf("rotateAgentApiKey(id)", handlerIdx);
  const guardIdx = src.indexOf('req.get("sec-fetch-site") === "cross-site"', handlerIdx);
  ok(guardIdx !== -1 && rotateIdx !== -1 && guardIdx < rotateIdx,
    "the installer handler refuses cross-site requests BEFORE rotating the API key");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
