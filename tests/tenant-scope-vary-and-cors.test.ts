/** ExSIEM — release regression test. */
/**
 * AC-06 / AC-07 — the aggregated tenant view header (X-Tenant-Scope) is a cache
 * key and a CORS-allowed request header.
 *
 * AC-06: securityHeaders set `Vary: X-Selected-Tenant` only. The dashboard KPIs
 * are `private, max-age=30` in both home and aggregated mode, so a browser could
 * serve the home body after switching to the aggregated view (or vice versa)
 * without asking the server. Vary must name both tenant-selecting headers and
 * must not clobber the Origin / Accept-Encoding that cors / compression add.
 *
 * AC-07: the CORS allowlist for a configured ALLOWED_ORIGINS (split-origin SPA)
 * did not include X-Tenant-Scope, so the browser's preflight failed the moment
 * aggregation was switched on. Untrusted origins must still be refused.
 *
 * This boots a real express app with the real securityHeaders + setupSecurity
 * middleware under NODE_ENV=production and sends real HTTP preflights / GETs.
 *
 * Run: npx tsx tests/tenant-scope-vary-and-cors.test.ts
 */
import express from "express";
import compression from "compression";
import type { AddressInfo } from "node:net";

process.env.NODE_ENV = "production";
process.env.ALLOWED_ORIGINS = "https://console.example.test";
process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
process.env.SESSION_SECRET ??= "ac06-gate-secret-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "ac06-gate-field-key-0123456789abcdef0123456789abcdef";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

function fakeRes(initial?: Record<string, string>) {
  const headers: Record<string, string> = { ...(initial ?? {}) };
  return {
    headers,
    setHeader(k: string, v: string) { headers[k.toLowerCase()] = v; },
    removeHeader(k: string) { delete headers[k.toLowerCase()]; },
    getHeader(k: string) { return headers[k.toLowerCase()]; },
  } as any;
}
const varyList = (v: unknown) => String(v ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

async function main() {
  const { securityHeaders } = await import("../server/securityHardening");
  const { setupSecurity } = await import("../server/security");

  console.log("\n=== AC-06: securityHeaders names both tenant-selecting headers ===");
  let res = fakeRes();
  securityHeaders({ path: "/api/dashboard/metrics", secure: false } as any, res, () => {});
  const v = varyList(res.getHeader("vary"));
  ok(v.includes("x-selected-tenant"), "Vary includes X-Selected-Tenant");
  ok(v.includes("x-tenant-scope"), "Vary includes X-Tenant-Scope (aggregated view)");
  res = fakeRes({ vary: "Origin" });
  securityHeaders({ path: "/api/dashboard/metrics", secure: false } as any, res, () => {});
  ok(varyList(res.getHeader("vary")).includes("origin"), "an existing Vary: Origin is preserved, not overwritten");
  res = fakeRes();
  securityHeaders({ path: "/assets/app.js", secure: false } as any, res, () => {});
  ok(!varyList(res.getHeader("vary")).includes("x-tenant-scope"), "non-/api responses are untouched");

  console.log("\n=== real express app: securityHeaders → setupSecurity → compression → cacheable route ===");
  const app = express();
  app.use(securityHeaders);
  setupSecurity(app as any);
  app.use(compression());
  app.get("/api/dashboard/metrics", (_req, r) => {
    r.set("Cache-Control", "private, max-age=30, stale-while-revalidate=60");
    r.json({ kpi: "x".repeat(2048) });
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    const get = await fetch(`${base}/api/dashboard/metrics`, {
      headers: { Origin: "https://console.example.test", "X-Tenant-Scope": "aggregated", "Accept-Encoding": "gzip" },
    });
    const gv = varyList(get.headers.get("vary"));
    ok(/private, max-age=30/.test(get.headers.get("cache-control") ?? ""), "dashboard response is browser-cacheable (the AC-06 precondition)");
    ok(gv.includes("x-selected-tenant") && gv.includes("x-tenant-scope"), `final Vary keys on both tenant headers (${get.headers.get("vary")})`);
    ok(gv.includes("origin"), "final Vary still carries Origin from cors");
    ok(gv.includes("accept-encoding"), "final Vary still carries Accept-Encoding from compression");

    console.log("\n=== AC-07: CORS preflight from the configured origin ===");
    const pre = await fetch(`${base}/api/dashboard/metrics`, {
      method: "OPTIONS",
      headers: {
        Origin: "https://console.example.test",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "x-tenant-scope,x-selected-tenant",
      },
    });
    const allowH = (pre.headers.get("access-control-allow-headers") ?? "").toLowerCase().split(",").map((s) => s.trim());
    ok(pre.headers.get("access-control-allow-origin") === "https://console.example.test", "configured origin is allowed");
    ok(allowH.includes("x-tenant-scope"), "preflight allows X-Tenant-Scope");
    ok(allowH.includes("x-selected-tenant") && allowH.includes("x-api-key"), "existing allowed headers retained");
    ok(pre.headers.get("access-control-allow-credentials") === "true", "credentials still allowed for the configured origin");
    const exposed = (get.headers.get("access-control-expose-headers") ?? "").toLowerCase();
    ok(exposed.includes("x-tenant-scope") && exposed.includes("x-total-count"), "X-Tenant-Scope confirmation is exposed to the SPA");

    console.log("\n=== negative control: an untrusted origin is still refused ===");
    const evil = await fetch(`${base}/api/dashboard/metrics`, {
      method: "OPTIONS",
      headers: {
        Origin: "https://evil.example.test",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "x-tenant-scope",
      },
    });
    ok(evil.headers.get("access-control-allow-origin") === null, "untrusted origin gets no Access-Control-Allow-Origin");
    // (cors still echoes Allow-Credentials: true; without a matching Allow-Origin
    // the browser refuses the request, which is what the assertion above pins.)
  } finally {
    server.close();
  }

  console.log(`\n  tenant-scope Vary + CORS: ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
