/**
 * preventPathTraversal checks the URL PATHNAME for "../", not the query
 * string (MEDIUM #9, 2.1366.0 external review).
 *
 * req.originalUrl / req.url include everything after "?". This product's
 * whole job is searching log content for attack strings, so a SOC analyst
 * hunting for a known LFI/path-traversal payload recorded in a web server's
 * access log — e.g. a search for `../../etc/passwd` via
 * GET /api/logs/search?q=../../etc/passwd — got their OWN search 400'd by
 * this middleware, even though the request's actual ROUTE has no traversal
 * in it at all. Express routes are fixed patterns: "../" in a path segment
 * is never legitimate, but a query VALUE is free-form search content that
 * must not be policed the same way.
 *
 * The fix scopes the check to the substring before the first "?" (both the
 * raw and decoded forms), leaving the existing req.params check untouched.
 * Real traversal defense belongs at the filesystem sink, not a blanket scan
 * of the whole URL — this suite does not change or need any such sink.
 *
 * Source invariant (the check is scoped to pathOnly, not fullUrl) plus
 * behavioral coverage of the real, imported preventPathTraversal: a
 * traversal string in a query value now passes; the same string in the
 * path, or still in req.params, is still blocked.
 *
 * Usage: npx tsx tests/path-traversal-pathname-only.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

import { stripComments } from "./_strip-comments";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── 1. Source invariant ──────────────────────────────────────────────────────

// Comments STRIPPED: the source now explains in prose what it used to do
// (`{ url: fullUrl }`), and a negative assertion against raw text would match
// that sentence and report the leak as still present — the comment-only
// assertion hazard tests/comment-only-assertions.test.ts exists for.
const src = stripComments(readFileSync(join(__dirname, "..", "server", "securityHardening.ts"), "utf8"));
const fnIdx = src.indexOf("export function preventPathTraversal(");
ok(fnIdx !== -1, "preventPathTraversal located");
const fnBody = src.slice(fnIdx, src.indexOf("\n}\n", fnIdx));

ok(fnBody.includes('const pathOnly = fullUrl.split("?")[0];'), "the raw check target is the substring before the first '?' (the pathname), not the full URL");
ok(
  /suspicious\.test\(pathOnly\) \|\| suspicious\.test\(decodedPath\)/.test(fnBody),
  "both the traversal regex test and its decoded counterpart run against pathOnly/decodedPath, not fullUrl",
);
ok(!/suspicious\.test\(fullUrl\)/.test(fnBody), "the regex no longer tests the full URL (query string included) directly");
ok(
  fnBody.includes('let decodedPath = pathOnly;') && fnBody.includes('decodedPath = decodeURIComponent(pathOnly);'),
  "the decode step also operates on pathOnly, not the full URL — a %2e%2e%2f in the QUERY is never decoded-and-checked either",
);
// EXSIEM-106-002. This used to REQUIRE the opposite:
//
//   ok(fnBody.includes('log.warn("Path traversal attempt blocked", { url: fullUrl, ip: req.ip });'),
//      "the warn log still records the full original URL for diagnostics, …");
//
// "The full original URL" is the query string, and this middleware is global and
// runs BEFORE any credential check, so an unauthenticated caller decided what
// got written: a `?token=` on a blocked request landed in the warn log in the
// clear, and a log line outlives the 400. One opaque string is unredactable by
// construction too — deepRedact works on KEYS, and a whole URL has only `url`.
// The gate was pinning the leak as a diagnostic feature.
//
// Diagnostics are kept in the shape index.ts's own error logger already uses:
// the sanitized pathname, the method, and the query as STRUCTURE with sensitive
// keys redacted. tests/blocked-traversal-log-has-no-credentials.test.ts owns the
// behaviour, driving the real middleware and reading what winston emitted.
ok(!/\burl:\s*fullUrl\b/.test(fnBody),
  "the warn log does NOT record the full original URL — that is the query string, from an unauthenticated caller");
ok(/log\.warn\("Path traversal attempt blocked", \{\s*path: pathOnly,\s*method: req\.method,\s*query: deepRedact\(req\.query\),/.test(fnBody),
  "…it records the sanitized pathname and the query as key-redacted structure, so the line still identifies the attacked route");
// The req.params loop still runs; EXSIEM-106-002 changed only what it LOGS (a
// value whose own key names a secret is redacted, and the route PATTERN is
// logged rather than the concrete path, which is where that value lives).
ok(fnBody.includes('for (const [key, val] of Object.entries(req.params))'), "the req.params traversal check is still present");
ok(/value: SENSITIVE_KEY_RE\.test\(key\) \? "\*\*\*REDACTED\*\*\*" : val,/.test(fnBody),
  "…redacting a param value whose own key names a secret");

// ── 2. Behavioral: the real, imported middleware ─────────────────────────────

process.env.DATABASE_URL ??= "postgresql://placeholder@127.0.0.1:1/placeholder";
if (!process.env.SESSION_SECRET) {
  const { randomBytes } = await import("node:crypto");
  process.env.SESSION_SECRET = randomBytes(48).toString("hex");
}
const { preventPathTraversal } = await import("../server/securityHardening");

function run(originalUrl: string, params: Record<string, string> = {}): { blocked: boolean; status?: number } {
  let blocked = false;
  let status: number | undefined;
  const req: any = { originalUrl, url: originalUrl, params, ip: "127.0.0.1" };
  const res: any = {
    status(code: number) { status = code; blocked = true; return this; },
    json() { return res; },
  };
  preventPathTraversal(req, res, () => { /* not blocked */ });
  return { blocked, status };
}

console.log("\nBehavioral: a SOC search for a traversal STRING in the query passes; the same string in the PATH is still blocked:");

const searchHunt = run("/api/logs/search?q=../../etc/passwd");
ok(!searchHunt.blocked, "a query value containing '../' (an analyst's own LFI-hunt search) is NOT blocked");

const encodedSearchHunt = run("/api/logs/search?q=%2e%2e%2f%2e%2e%2fetc%2fpasswd");
ok(!encodedSearchHunt.blocked, "a URL-encoded '../' in a query value is also NOT blocked (decode happens on pathOnly, never reaches the query)");

const pathTraversal = run("/api/../etc/passwd");
ok(pathTraversal.blocked && pathTraversal.status === 400, "'../' in the actual URL PATH is still blocked with 400");

const encodedPathTraversal = run("/api/foo/%2e%2e%2fbar");
ok(encodedPathTraversal.blocked && encodedPathTraversal.status === 400, "a URL-encoded '../' in the PATH is still blocked (the decode step still runs on pathOnly)");

const pathAndQuery = run("/api/../secret?q=normal+search+terms");
ok(pathAndQuery.blocked && pathAndQuery.status === 400, "traversal in the path is still blocked even when the query string is ordinary and harmless");

const cleanRequest = run("/api/logs/search?q=failed+login+attempt");
ok(!cleanRequest.blocked, "an ordinary clean request is never blocked (not a vacuous check)");

console.log("\nBehavioral: req.params traversal detection is unaffected by this fix:");

const paramTraversal = run("/api/files/report", { filename: "../../../etc/passwd" });
ok(paramTraversal.blocked && paramTraversal.status === 400, "a traversal string in a ROUTE PARAM is still blocked, exactly as before");

const paramClean = run("/api/files/report", { filename: "monthly-summary.pdf" });
ok(!paramClean.blocked, "a clean route param is never blocked");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
