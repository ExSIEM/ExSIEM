/** ExSIEM — release regression test. */
/**
 * EXSIEM-106-002 — a blocked path-traversal request must not write the
 * credentials in its query string into the log.
 *
 * WHAT WAS WRONG. preventPathTraversal logged `{ url: fullUrl, ip }`, where
 * fullUrl is `req.originalUrl` — the whole request line, query string included.
 * The middleware is registered GLOBALLY and runs BEFORE any credential check,
 * so an unauthenticated caller chose what got written, and every query-borne
 * credential this platform accepts (a `?token=` on a share or invite link, an
 * `?api_key=`, an SSO RelayState) was recorded verbatim, in the clear, in a
 * file an operator tails and a shipper forwards off the box. The 400 is
 * transient; the log line is not.
 *
 * One opaque string is also unredactable by construction: deepRedact works on
 * KEYS, and a whole URL has only the key `url`.
 *
 * WHAT THIS PINS. The line records ROUTING, which is its only job, in the shape
 * the express error logger in server/index.ts already uses: the sanitized
 * pathname, the method, and the query as STRUCTURE with sensitive keys
 * redacted. Section 1 drives the real middleware through a real express app and
 * reads what the real winston logger emitted; section 2 pins that no log call
 * in the file can reach the raw URL again.
 *
 * DB-free by design — the middleware and the logger are the whole subject.
 *
 * Run: npx tsx tests/blocked-traversal-log-has-no-credentials.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import http from "node:http";
import { Writable } from "node:stream";
import { readFileSync } from "node:fs";
import winston from "winston";
import { stripComments } from "./_strip-comments";

// server/securityHardening.ts re-exports authLimiter from ./security, which
// pulls in server/db.ts — and db.ts refuses to LOAD without DATABASE_URL. This
// gate never touches a database: the middleware and the logger are its whole
// subject. So this is an import-only placeholder (port 1, nothing listening),
// the same thing tests/shutdown-drains-in-memory-state.test.ts does, and it
// keeps this a DB-free CI step rather than one that needs a live Postgres.
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://exsiem:exsiem@127.0.0.1:1/exsiem_import_only";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(64);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// Distinctive, so "did this value reach the log" is a substring search over
// everything the logger emitted, not a guess about its formatting.
const SECRET = "SEKRIT-7f3a9c1e-must-never-be-logged";
const SEARCHED_FOR = "../../etc/passwd";

async function main(): Promise<void> {
  const { preventPathTraversal } = await import("../server/securityHardening");
  const { logger } = await import("../server/logger");

  // Capture every line this logger writes, whatever its transports do with it.
  const lines: string[] = [];
  const sink = new Writable({
    write(chunk, _enc, cb) { lines.push(String(chunk)); cb(); },
  });
  // No `level:` — this logger uses a CUSTOM level set (server/logger.ts
  // logLevels), and naming a level that is not in it silences the transport
  // outright rather than erroring, which is how the first draft of this gate
  // captured nothing while the lines were plainly on the console.
  const capture = new winston.transports.Stream({ stream: sink });
  logger.add(capture);

  const app = express();
  // The param branch needs req.params populated, so the middleware is mounted
  // route-scoped there; everywhere else it is global, exactly as in index.ts.
  app.get("/api/share/:token", preventPathTraversal, (_req, res) => res.json({ ok: true }));
  app.get("/api/files/:file/read", preventPathTraversal, (_req, res) => res.json({ ok: true }));
  app.use(preventPathTraversal);
  app.use((_req, res) => res.json({ ok: true }));
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  // fetch()/undici NORMALIZES the request target: `%2e%2e%2f` is decoded and
  // the `..` collapsed before the bytes leave the client, so the server never
  // sees a traversal to block. These requests have to go out verbatim.
  const rawGet = (path: string) => new Promise<number>((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port, method: "GET", path }, (res) => {
      res.resume();
      res.once("end", () => resolve(res.statusCode ?? 0));
    });
    r.once("error", reject);
    r.end();
  });

  try {
    console.log("\n=== 1. the blocked request's credentials do not reach the log ===");
    lines.length = 0;
    {
      // A traversal in the PATH — the thing the middleware is for — carrying a
      // credential in the query, plus a non-sensitive search term that is the
      // whole point of keeping the query at all on this product.
      const status = await rawGet(
        `/api/files/../../etc/passwd`
        + `?token=${SECRET}&access_token=${SECRET}&x-api-key=${SECRET}&q=${encodeURIComponent(SEARCHED_FOR)}`,
      );
      ok(status === 400, `the traversal is still blocked (got ${status})`);
      await new Promise<void>((r) => setTimeout(r, 50));
      const emitted = lines.join("\n");
      ok(/Path traversal attempt blocked/.test(emitted), "…and the block is still logged");
      ok(!emitted.includes(SECRET),
        `the credential value appears NOWHERE in what was logged  [${(emitted.match(/SEKRIT-[\w-]+/g) ?? []).length} occurrence(s)]`);
      ok(/\*\*\*REDACTED\*\*\*/.test(emitted),
        "…it was redacted by key, not merely dropped — so the line still says a token was present");
      ok(emitted.includes("/api/files/"),
        "…the sanitized pathname IS logged, so the line still identifies the route that was attacked");
      ok(!/[?&]token=/.test(emitted),
        "…and no raw query string survives anywhere in the entry (the `{ url: fullUrl }` shape is gone)");
      ok(/\bq\b/.test(emitted) && emitted.includes("etc%2Fpasswd") === false && emitted.includes("etc"),
        "…while the non-sensitive `q` is kept: on a SIEM the searched-for payload is the evidence");
    }

    console.log("\n=== 2. a sensitive ROUTE PARAM is redacted too ===");
    lines.length = 0;
    {
      // Double-encoded, so the decoded PATH carries no "../" (the first branch
      // does not fire) while express's own single decode leaves "%2e%2e" in the
      // param value — the one way to reach the param branch.
      const status = await rawGet(`/api/share/%252e%252e%252f${SECRET}`);
      ok(status === 400, `the param traversal is blocked (got ${status})`);
      await new Promise<void>((r) => setTimeout(r, 50));
      const emitted = lines.join("\n");
      ok(/Path traversal in param blocked/.test(emitted), "…via the param branch, which logged it");
      ok(!emitted.includes(SECRET),
        `…and the value of a param NAMED token is nowhere in the entry  [${(emitted.match(/SEKRIT-[\w-]+/g) ?? []).length} occurrence(s)]`);
      ok(/\*\*\*REDACTED\*\*\*/.test(emitted), "…redacted by the same SENSITIVE_KEY_RE the rest of the file uses");
      ok(emitted.includes("/api/share/:token"),
        "…and the entry names the ROUTE PATTERN, which identifies what was attacked without quoting the segment");
    }

    console.log("\n=== 3. a param whose name is not a secret keeps its value — the line is still an attack record ===");
    lines.length = 0;
    {
      const status = await rawGet(`/api/files/%252e%252e%252fetc%252fpasswd/read`);
      ok(status === 400, `blocked (got ${status})`);
      await new Promise<void>((r) => setTimeout(r, 50));
      const emitted = lines.join("\n");
      ok(/Path traversal in param blocked/.test(emitted) && /"param":"file"/.test(emitted),
        "the param branch fired on a param named `file`");
      ok(emitted.includes("%2e%2e%2fetc%2fpasswd"),
        "…and kept the offending value verbatim: that IS the evidence, and the name says it is not a credential");
      ok(emitted.includes("/api/files/:file/read"),
        "…alongside the route pattern it was aimed at");
    }
  } finally {
    logger.remove(capture);
    server.close();
  }

  console.log("\n=== 4. source pins: no log call in the file can reach the raw URL again ===");
  const src = stripComments(readFileSync(new URL("../server/securityHardening.ts", import.meta.url), "utf8"));
  ok(!/log\.(?:warn|info|error|debug)\([^)]*\burl:\s*fullUrl/.test(src),
    "the `{ url: fullUrl }` payload is gone");
  ok(!/log\.(?:warn|info|error|debug)\([^)]*\breq\.originalUrl/.test(src),
    "…and no log call reads req.originalUrl directly either");
  ok(/log\.warn\("Path traversal attempt blocked", \{\s*path: pathOnly,\s*method: req\.method,\s*query: deepRedact\(req\.query\),/.test(src),
    "the block logs the sanitized pathname and the query as key-redacted structure");
  ok(/value: SENSITIVE_KEY_RE\.test\(key\) \? "\*\*\*REDACTED\*\*\*" : val,/.test(src),
    "…and the param branch redacts a value whose own key names a secret");
  // fullUrl may still exist — pathOnly is derived from it — but only there.
  const fullUrlUses = (src.match(/\bfullUrl\b/g) ?? []).length;
  ok(fullUrlUses === 2, `fullUrl survives only as the source of pathOnly  [${fullUrlUses} mention(s)]`);

  console.log(`\n=== blocked-traversal-log-has-no-credentials: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
