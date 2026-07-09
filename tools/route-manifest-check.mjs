/**
 * Route-manifest check (audit F12) — extracts the GET API paths the frontend
 * requests on render and probes each against a running, authenticated server,
 * failing if any hits the server's "unregistered route" catch-all. This is the
 * class of bug behind the SAML/SOC/dashboard gaps.
 *
 * Reliability: the server's API 404 catch-all (server/index.ts) returns exactly
 * {"error":"Not Found"}. A REGISTERED route that 404s for a missing *resource*
 * returns a different message ("Case not found", …). So we flag a path only when
 * the body matches that catch-all signature — never on a mere missing resource.
 *
 * Two extraction tiers:
 *   BLOCKING  — single-element react-query keys (`queryKey: ["/api/x"]`) and
 *               literal `fetch("/api/x")` GETs. These resolve to an EXACT path,
 *               so an unregistered hit is a real, deterministic regression.
 *   ADVISORY  — multi-element keys (`["/api/x", id]`). Their final URL depends on
 *               a per-call queryFn (path-join vs query-string vary across the
 *               app), so we probe a placeholder path and only WARN — never fail.
 *
 * Usage: node tools/route-manifest-check.mjs <email> <password> <baseUrl>
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { join } from "path";

const EMAIL = process.argv[2] ?? "rm@test.com";
const PASSWORD = process.argv[3] ?? "Sup3r!Pass23";
const BASE = process.argv[4] ?? "http://localhost:8095";
const SRC = "client/src";
const PROBE = "__manifest_probe__"; // placeholder segment for param routes

// Paths that legitimately hit the catch-all on a bare GET and are NOT route
// regressions: opt-in features, or alternate spellings handled elsewhere.
const ALLOW = new Set([
  "/api/auth/saml/metadata",        // 404 by design until SAML configured
  "/api/auth/me",                   // alt spelling; /api/auth/user is canonical
]);
const ALLOW_PREFIX = ["/api/reputation/", "/api/files/"];
const CACHE_OPS = /invalidateQueries|setQueryData|prefetchQuery|removeQueries|cancelQueries|getQueryData/;

function walk(dir, out = []) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    const s = statSync(p);
    if (s.isDirectory()) walk(p, out);
    else if (/\.tsx?$/.test(e)) out.push(p);
  }
  return out;
}

// Strip JS/TS comments before extraction so a commented-out code example — e.g.
// an illustrative `queryKey:["/api/netflow"]` in a doc comment explaining why a
// bare key wouldn't work — isn't mistaken for a real route the frontend calls.
// String/template-literal aware so URLs like "https://…" inside real code survive.
function stripComments(src) {
  let out = "";
  let str = null; // active string delimiter (" ' `), or null when outside a string
  for (let i = 0; i < src.length; i++) {
    const c = src[i], d = src[i + 1];
    if (str) {
      out += c;
      if (c === "\\") { out += d ?? ""; i++; continue; } // keep escaped char verbatim
      if (c === str) str = null;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") { str = c; out += c; continue; }
    if (c === "/" && d === "/") { while (i < src.length && src[i] !== "\n") i++; out += "\n"; continue; }
    if (c === "/" && d === "*") { i += 2; while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i++; i++; continue; }
    out += c;
  }
  return out;
}

const blocking = new Set(); // exact GET paths
const advisory = new Set(); // param routes (placeholder-probed)

for (const f of walk(SRC)) {
  const txt = stripComments(readFileSync(f, "utf8"));

  // (1) react-query keys — single AND multi-element. Capture the whole `[ ... ]`.
  const keyRe = /queryKey:\s*(\[[^\]]*\])/g;
  let m;
  while ((m = keyRe.exec(txt))) {
    const before = txt.slice(Math.max(0, m.index - 80), m.index);
    if (CACHE_OPS.test(before)) continue; // cache op, not a fetch
    const inner = m[1];
    const first = inner.match(/\[\s*"(\/api\/[^"]+)"/);
    if (!first || first[1].includes("${")) continue;
    const base = first[1].split("?")[0];
    // Count elements: split top-level commas inside the array literal.
    const elems = inner.replace(/^\[|\]$/g, "").split(",").map((s) => s.trim()).filter(Boolean);
    if (elems.length <= 1) {
      blocking.add(base); // fetched as the bare path
    } else {
      // Append a placeholder for each extra element; keep extra string literals.
      const extra = elems.slice(1).map((e) => {
        const lit = e.match(/^"([^"]+)"$/);
        return "/" + (lit ? lit[1] : PROBE);
      }).join("");
      advisory.add(base + extra);
    }
  }

  // (2) literal fetch("/api/x") GETs — skip when an options object names a
  //     non-GET method near the call. Template literals (${}) are skipped.
  const fetchRe = /fetch\(\s*["'](\/api\/[a-zA-Z0-9/_?=&.\-]+)["']\s*(,\s*\{([^}]*)\})?\s*\)/g;
  while ((m = fetchRe.exec(txt))) {
    const opts = m[3] ?? "";
    if (/method\s*:\s*["'](?:POST|PUT|PATCH|DELETE)["']/i.test(opts)) continue;
    blocking.add(m[1].split("?")[0]);
  }
}

const isCatchAll = (status, text) => status === 404 && text.trim() === '{"error":"Not Found"}';
const allowed = (p) => ALLOW.has(p) || ALLOW_PREFIX.some((pre) => p.startsWith(pre));

async function probe(p, cookie) {
  const r = await fetch(`${BASE}${p}`, { headers: { cookie } });
  const text = await r.text().catch(() => "");
  return isCatchAll(r.status, text);
}

async function main() {
  const login = await fetch(`${BASE}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
  });
  const cookie = login.headers.get("set-cookie")?.split(";")[0] ?? "";
  if (!cookie) { console.error("LOGIN FAILED"); process.exit(2); }

  const blockingPaths = [...blocking].filter((p) => !allowed(p)).sort();
  const advisoryPaths = [...advisory].filter((p) => !allowed(p)).sort();

  const missing = [];
  for (const p of blockingPaths) if (await probe(p, cookie)) missing.push(p);

  const advisoryMissing = [];
  for (const p of advisoryPaths) if (await probe(p, cookie)) advisoryMissing.push(p);

  console.log(`route-manifest: ${blockingPaths.length} exact GET paths, ${advisoryPaths.length} param routes (advisory)`);
  // Advisory probing of param routes is noisy — many pages build their URL with a
  // query string, so a placeholder path legitimately hits the catch-all. Surface
  // the full list only when explicitly requested (MANIFEST_ADVISORY=1); otherwise
  // just report the count so CI logs stay clean and the gate stays trustworthy.
  if (advisoryMissing.length) {
    if (process.env.MANIFEST_ADVISORY === "1") {
      console.log(`\n⚠ advisory — ${advisoryMissing.length} param routes hit the catch-all with a placeholder id`);
      console.log(`  (likely false positives where the page uses a query string — verify by hand):`);
      advisoryMissing.forEach((p) => console.log("  " + p));
    } else {
      console.log(`  (${advisoryMissing.length} param routes flagged advisory — re-run with MANIFEST_ADVISORY=1 to list)`);
    }
  }
  if (missing.length) {
    console.error(`\n✗ UNREGISTERED frontend GET routes (${missing.length}):`);
    missing.forEach((p) => console.error("  " + p));
    process.exit(1);
  }
  console.log("\nOK — every exact frontend GET route is registered.");
}
main().catch((e) => { console.error(e); process.exit(3); });
