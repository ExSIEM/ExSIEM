/**
 * A SIEM must be able to hold, search and test the thing it detects.
 *
 * Three global middlewares, none of them route-aware, treated the product's own
 * subject matter as an attack on the product:
 *
 *   REJECTION. detectSQLInjection ran before every route and answered HTTP 400
 *   "Potentially malicious input detected" to any request whose query string or
 *   top-level body string matched a SQLi signature. Measured on the real
 *   middleware, four of seven searches an analyst would actually run were
 *   refused outright — `UNION SELECT password FROM users`, `' OR 1=1--`,
 *   `xp_cmdshell`, `/* comment *' + `/ DROP` — and POST
 *   /api/siem/detection-rules/test-match, whose entire purpose is to run an
 *   arbitrary logLine against a rule, could not be given a SQLi log line to test
 *   a SQLi rule against.
 *
 *   MUTATION. validateInput stripped < > " ' & from every query parameter and
 *   truncated it to 1,000 characters. `<script>alert(1)</script>` became
 *   `scriptalert(1)/script`; `O'Brien` became `OBrien`; `GET /a?b=1&c=2` became
 *   `GET /a?b=1c=2`. Silently — the analyst was shown results for a query they
 *   had not written, which is the worst failure a search surface has, because it
 *   is a false NEGATIVE that looks like an answer.
 *
 * Neither was protecting anything. Database access is parameterized through
 * Drizzle's `sql` template; the handful of sql.raw uses are DDL over internal
 * constants and validated identifiers, with no request-derived value among them.
 * XSS is prevented where output is rendered, and the client is React. So the
 * signature block bought nothing and cost the analyst their evidence.
 *
 * The detection is kept as telemetry (recorded on the request, logged) and can
 * be restored to blocking with EXSIEM_BLOCK_SQLI_PATTERNS=true for an operator
 * running these routes in front of something that is not parameterized.
 *
 *   SIZE. Separately, three ingest surfaces declared body limits they never
 *   received, because a route-level parser cannot RAISE a limit the global
 *   parser already applied: /api/fluentbit (declares 10mb) and the documented
 *   OTLP aliases /v1/logs and /api/v1/logs (declare 16mb) all got the 1mb
 *   default, so an exporter pointed at the endpoint in the docs got a 413 above
 *   ~1 MB and retried, queued or dropped telemetry.
 *
 *   COUNT. And the generic rate limiter was mounted globally AND named on 486 of
 *   518 direct route registrations — the same instance, the same store, and
 *   (session is installed before registerRoutes) the same key. Measured: ONE
 *   request consumed TWO units of a 500-per-15-minute budget.
 *
 * Usage: npx tsx tests/siem-evidence-survives-middleware.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
/**
 * Source with comments removed.
 *
 * Every fix here carries a note quoting the expression it replaced, so an
 * assertion that "the stripping pass is gone" matched the COMMENT explaining
 * that it went. An assertion satisfied by the description of a bug is not
 * checking the fix — this gate caught itself doing exactly that on its first run.
 */
const readCode = (p: string) =>
  read(p).replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
delete process.env.EXSIEM_BLOCK_SQLI_PATTERNS;

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

/** Run a middleware over a fake req/res and report what happened. */
function runMw(mw: any, req: any) {
  let status = 0, body: any = null, through = false;
  const res: any = { status: (c: number) => { status = c; return res; }, json: (b: any) => { body = b; return res; } };
  mw(req, res, () => { through = true; });
  return { status, body, through };
}

async function main(): Promise<void> {
  const sec: any = await import("../server/security");
  const hard: any = await import("../server/securityHardening");
  const indexSrc = readCode("server/index.ts");
  const securitySrc = readCode("server/security.ts");

  console.log("\n=== an analyst's search reaches the engine, byte for byte ===");
  {
    // Every one of these is a string a SOC analyst types into a log search while
    // investigating the attack that produced it.
    const searches = [
      "UNION SELECT password FROM users",
      "' OR 1=1--",
      "<script>alert(1)</script>",
      "O'Brien",
      "xp_cmdshell",
      "GET /a?b=1&c=2",
      "'; DROP TABLE users; --",
      "LOAD_FILE('/etc/passwd')",
    ];
    for (const q of searches) {
      const req: any = { query: { search: q }, body: {}, ip: "203.0.113.9", path: "/api/logs" };
      const sqli = runMw(hard.detectSQLInjection, req);
      if (!sqli.through) {
        ok(false, `"${q}" reaches the search engine (REJECTED ${sqli.status})`);
        continue;
      }
      runMw(sec.validateInput, req);
      ok(req.query.search === q, `"${q}" survives unaltered  [got: "${req.query.search}"]`);
    }
  }

  console.log("\n=== a rule can be tested against the payload it detects ===");
  {
    const logLine = `web01 sqli: GET /p?id=1' UNION SELECT credit_card FROM orders-- HTTP/1.1`;
    const req: any = { query: {}, body: { logLine }, ip: "203.0.113.9", path: "/api/siem/detection-rules/test-match" };
    const r = runMw(hard.detectSQLInjection, req);
    ok(r.through, `the rule-test endpoint receives its logLine  [${r.through ? "reaches evaluator" : `REJECTED ${r.status}`}]`);
    ok(req.body.logLine === logLine, "…unaltered");
    // The signature is still OBSERVED — the detection was kept, only the block removed.
    ok((req as any).sqlPatternMatch === "body.logLine",
      `…and the signature match is still recorded as telemetry  [${(req as any).sqlPatternMatch}]`);
  }

  console.log("\n=== blocking is available, opt-in, and off by default ===");
  {
    const hardSrc = readCode("server/securityHardening.ts");
    ok(/EXSIEM_BLOCK_SQLI_PATTERNS/.test(hardSrc),
      "an operator can restore rejection for a non-parameterized deployment");
    ok(/const BLOCK_SQL_PATTERNS = \/\^\(1\|true\|yes\|on\)\$\/i\.test\(process\.env\.EXSIEM_BLOCK_SQLI_PATTERNS \?\? ""\)/.test(hardSrc),
      "…and it defaults OFF, so a SIEM behaves like a SIEM out of the box");
    ok(/if \(BLOCK_SQL_PATTERNS\) return true;/.test(hardSrc),
      "…with the flag as the only thing standing between a match and a 400");
  }

  console.log("\n=== a query string is length-capped, not rewritten ===");
  {
    ok(!/\.replace\(\/\[<>"'&\]\/g, ''\)/.test(securitySrc),
      "the character-stripping pass is gone");
    ok(/const MAX_QUERY_LEN = 8 \* 1024;/.test(securitySrc),
      "…and the cap is 8 KB, not the 1,000 chars that truncated real ExQL mid-token");
    const long = "a".repeat(20_000);
    const req: any = { query: { q: long }, body: {} };
    runMw(sec.validateInput, req);
    ok(req.query.q.length === 8192, `an oversized query is still bounded  [${req.query.q.length} chars]`);
  }

  console.log("\n=== one request consumes one unit of the generic limit ===");
  {
    // The global mount and the route-level parameter are the same instance, so
    // both used to increment. Drive the exported handler twice, as a real
    // request meets it, and read the standard header.
    const req: any = { ip: "198.51.100.77", method: "GET", path: "/api/offenses", headers: {},
      session: { nativeUserId: "u-limit" }, app: {}, get: () => undefined };
    const res: any = { h: {} as any, setHeader(k: string, v: any) { this.h[k] = v; }, getHeader(k: string) { return this.h[k]; },
      status() { return this; }, send() { return this; }, end() { return this; }, on() {} };
    await new Promise<void>((r) => sec.apiLimiter(req, res, () => r()));
    await new Promise<void>((r) => sec.apiLimiter(req, res, () => r()));
    const remaining = Number(res.h["RateLimit-Remaining"] ?? res.h["ratelimit-remaining"]);
    ok(remaining === 499, `two mounts, one unit consumed  [remaining ${remaining} of 500]`);
    ok(/API_LIMITER_APPLIED/.test(securitySrc),
      "…enforced once, at the limiter, not by editing 486 route registrations");
    ok(/app\.use\('\/api', apiLimiter\)/.test(securitySrc),
      "control: the global mount is still there, so unlisted routes stay covered");
  }

  console.log("\n=== every documented ingest alias gets the limit it declares ===");
  {
    ok(/const BODY_LIMIT_PREFIXES: Array<\[string\[\], string\]>/.test(indexSrc),
      "the body-size policy is keyed by the limit each protocol declares");
    // Every OTLP alias (logs, metrics AND traces) is in one prefix list that
    // gets the 16mb parser — the global 1mb parser used to consume JSON on
    // /v1/metrics and /v1/traces first.
    ok(/\[OTLP_HTTP_PREFIXES, "16mb"\]/.test(indexSrc), "the OTLP prefix list is parsed at 16mb");
    for (const p of ["/v1/logs", "/api/v1/logs", "/api/otlp", "/v1/metrics", "/v1/traces", "/api/v1/metrics", "/api/v1/traces"]) {
      ok(new RegExp(`const OTLP_HTTP_PREFIXES = \\[[^\\]]*"${p.replace(/\//g, "\\/")}"`).test(indexSrc),
        `${p} is parsed at the 16mb its route declares`);
    }
    ok(/"\/api\/fluentbit"/.test(indexSrc),
      "/api/fluentbit is in the large-body set — it declared 10mb and received 1mb");
    ok(/app\.use\(express\.json\(\{ limit: "1mb" \}\)\);/.test(indexSrc),
      "control: everything else still defaults to a tight 1mb");
    // Ordering is the whole mechanism: a prefix parser must run BEFORE the
    // catch-all, or the catch-all consumes the body first and the prefix parser
    // is dead code.
    ok(indexSrc.indexOf("BODY_LIMIT_PREFIXES") < indexSrc.indexOf('app.use(express.json({ limit: "1mb" }))'),
      "…and the per-protocol parsers are mounted before it, which is the only order that works");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} siem-evidence-survives-middleware: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("FAILURES:\n - " + fails.join("\n - "));
    console.log("\nA security product that rejects attack strings at the front door has");
    console.log("blinded itself to its own subject matter.");
  }
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
