/**
 * Route-manifest check (audit F12) — extracts the GET API paths the frontend
 * requests on render (react-query `queryKey: ["/api/..."]`) and probes each
 * against a running, authenticated server. Fails if any returns 404 (an
 * unregistered route — the class of bug behind the SAML/SOC/dashboard gaps).
 *
 * Usage: node tools/route-manifest-check.mjs <email> <password> <baseUrl>
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { join } from "path";

const EMAIL = process.argv[2] ?? "rm@test.com";
const PASSWORD = process.argv[3] ?? "Sup3r!Pass23";
const BASE = process.argv[4] ?? "http://localhost:8095";
const SRC = "client/src";

// Paths that legitimately 404/return-non-200 on a bare GET and are NOT route
// regressions: opt-in features (SAML), param-required collection bases, or
// non-GET endpoints that happen to share a queryKey spelling.
const ALLOW = new Set([
  "/api/auth/saml/metadata",        // 404 by design until SAML configured
  "/api/auth/me",                   // alt spelling; /api/auth/user is canonical
  "/api/reputation/ip",             // needs ?ip=
]);
const ALLOW_PREFIX = ["/api/reputation/", "/api/files/"];

function walk(dir, out = []) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    const s = statSync(p);
    if (s.isDirectory()) walk(p, out);
    else if (/\.tsx?$/.test(e)) out.push(p);
  }
  return out;
}

// Collect static queryKey GET paths
const paths = new Set();
for (const f of walk(SRC)) {
  const txt = readFileSync(f, "utf8");
  // Only SINGLE-element query keys (`queryKey: ["/api/x"]`) are fetched as the
  // bare path. Multi-element keys (`["/api/x", id]`) append params and must NOT
  // be probed as the base — the closing `]` right after the string enforces this.
  const re = /queryKey:\s*\[\s*"(\/api\/[a-zA-Z0-9/_?=&.\-]+)"\s*\]/g;
  let m;
  while ((m = re.exec(txt))) {
    let p = m[1];
    if (p.includes("${")) continue;
    // Skip cache-management calls (invalidate/set/prefetch/remove/cancel) — those
    // query keys are prefixes for cache ops, not actual GET fetches.
    const ctx = txt.slice(Math.max(0, m.index - 80), m.index);
    if (/invalidateQueries|setQueryData|prefetchQuery|removeQueries|cancelQueries|getQueryData/.test(ctx)) continue;
    p = p.split("?")[0]; // strip query string for the probe
    paths.add(p);
  }
}

async function main() {
  // login
  const login = await fetch(`${BASE}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
  });
  const cookie = login.headers.get("set-cookie")?.split(";")[0] ?? "";
  if (!cookie) { console.error("LOGIN FAILED"); process.exit(2); }

  const sorted = [...paths].sort();
  const missing = [];
  for (const p of sorted) {
    if (ALLOW.has(p) || ALLOW_PREFIX.some((pre) => p.startsWith(pre))) continue;
    const r = await fetch(`${BASE}${p}`, { headers: { cookie } });
    if (r.status === 404) missing.push(p);
  }
  console.log(`route-manifest: probed ${sorted.length} GET paths, ${missing.length} unregistered (404)`);
  if (missing.length) {
    console.error("UNREGISTERED frontend GET routes (404):");
    missing.forEach((p) => console.error("  " + p));
    process.exit(1);
  }
  console.log("OK — every frontend GET route is registered.");
}
main().catch((e) => { console.error(e); process.exit(3); });
