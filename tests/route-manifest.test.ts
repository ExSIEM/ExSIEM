/**
 * Registration ORDER is part of this server's correctness model. Make it checkable.
 *
 * server/routes.ts is ~22,800 lines with hundreds of direct route registrations,
 * and Express resolves handlers in the order they were registered. That makes
 * two properties depend on where in the file a handler happens to be typed:
 *
 *   WHICH MIDDLEWARE APPLIES. `setupSecurity(app)` installs helmet, CORS, the
 *   TRACE/TRACK block, input validation, the global /api limiter and tenant
 *   quotas. It is commented "must be first" and was registered after TWENTY-THREE
 *   direct routes — the ClickHouse admin pair, audit seal/verify,
 *   /api/logs/reparse, the whole maintenance-alert surface, and the TLS
 *   certificate install endpoint. Those routes carry their own auth, so this was
 *   not an authentication hole; it was every other layer silently not applying,
 *   to the most sensitive handlers in the file, for no reason anyone chose.
 *
 *   WHICH HANDLER WINS. A literal path registered after its parameterized
 *   sibling is unreachable: `/api/tenants/current` after `/api/tenants/:id`
 *   means "current" is read as an id. The file's own comments record this
 *   happening — aliases "silently broken" by ordering, sub-router mounts moved
 *   to avoid shadowing — which is the codebase telling you the invariant is real
 *   and enforced by prose.
 *
 * This gate reads the manifest out of the source and asserts both, plus the
 * plain hygiene a manifest makes possible: no duplicate registrations, and no
 * route naming the generic limiter twice.
 *
 * It does not require the monolith to be split. Splitting 22,800 lines of routes
 * is a large refactor whose own risk exceeds the defects it would prevent, and
 * it is not what makes the order safe — a checked invariant is. If the split
 * happens later, this gate keeps holding.
 *
 * Usage: npx tsx tests/route-manifest.test.ts
 */
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { readRouteSource, routeSourceFiles } from "./_route-source";

const src = readRouteSource();
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

// A module under server/routes/ sits AFTER routes.ts in this corpus, but Express
// registers it where routes.ts CALLS its register…(app): offenseQueueRoutes.ts
// is called at routes.ts:11716, ahead of GET /api/offenses/:id at 11823, so its
// GET /api/offenses/counts is reachable although it comes later in the corpus.
// For the ordering checks a route's effective line is that call site; a module
// routes.ts never calls keeps its corpus position (registered from elsewhere,
// after everything in routes.ts).
const fileSpans: { file: string; start: number; end: number }[] = [];
{
  let cursor = 1;
  for (const f of routeSourceFiles()) {
    const n = readFileSync(join(ROOT, f), "utf8").split("\n").length;
    fileSpans.push({ file: f, start: cursor, end: cursor + n - 1 });
    cursor += n;
  }
}
const routesTsLines = readFileSync(join(ROOT, "server/routes.ts"), "utf8").split("\n");
/** module file → the routes.ts line that calls its exported register…(app). */
const registrarCallLine = new Map<string, number>();
for (const span of fileSpans.slice(1)) {
  const text = readFileSync(join(ROOT, span.file), "utf8");
  for (const m of text.matchAll(/export (?:async )?function (register\w+)\s*\(/g)) {
    const at = routesTsLines.findIndex((l) => new RegExp(`^\\s*(?:await\\s+)?${m[1]}\\(\\s*app\\b`).test(l));
    if (at >= 0) { registrarCallLine.set(span.file, at + 1); break; }
  }
}
function effectiveLine(line: number): number {
  const span = fileSpans.find((s) => line >= s.start && line <= s.end);
  if (!span || span.file === "server/routes.ts") return line;
  return registrarCallLine.get(span.file) ?? line;
}

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

interface Route { method: string; path: string; line: number; middleware: string[] }

/** Every `app.<verb>("<path>", …)` in the file, with the names on its line. */
function manifest(): Route[] {
  const out: Route[] = [];
  const lines = src.split("\n");
  const re = /^\s*app\.(get|post|put|patch|delete)\(\s*(["'`])([^"'`]+)\2\s*,?\s*(.*)$/;
  for (let i = 0; i < lines.length; i++) {
    const m = re.exec(lines[i]);
    if (!m) continue;
    // Identifier-shaped tokens on the same line are the middleware chain; the
    // handler is usually an inline async function, which has no name to collect.
    const middleware = [...(m[4] ?? "").matchAll(/\b([A-Za-z_$][\w$]*)\s*(?=[,)])/g)].map((x) => x[1]);
    out.push({ method: m[1].toUpperCase(), path: m[3], line: i + 1, middleware });
  }
  return out;
}

/**
 * Routes that legitimately precede setupSecurity.
 *
 * A load balancer, an orchestrator and a Prometheus scraper must reach these
 * without a session, a CORS negotiation or a rate-limit bucket. That is a real
 * exception, and it is written down here so it stops being an accident of line
 * numbers — anything else appearing above setupSecurity is a mistake.
 */
const PRE_SECURITY_ALLOWED = new Set([
  "/api/health", "/api/health/detailed", "/health",
  "/api/readiness", "/ready", "/api/liveness", "/alive",
  "/metrics", "/api/metrics/prometheus",
]);

/**
 * Does the handler starting at `line` visibly cover the literal `segment`?
 *
 * Its body runs from that registration to the next one. Two shapes count:
 * naming the segment in a comparison, or handing off with next().
 */
function handlerCovers(line: number, segment: string): boolean {
  const lines = src.split("\n");
  let end = lines.length;
  for (let i = line; i < lines.length; i++) {
    if (/^\s*app\.(get|post|put|patch|delete|use)\(/.test(lines[i])) { end = i; break; }
  }
  const body = lines.slice(line - 1, end).join("\n");
  const named = new RegExp(`===\\s*["'\`]${segment.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'\`]`).test(body);
  return named || /return next\(\)/.test(body);
}

function main(): void {
  const routes = manifest();
  const setupLine = src.split("\n").findIndex((l) => /^\s*setupSecurity\(app\);/.test(l)) + 1;

  console.log("\n=== the manifest is real, so what follows is a real check ===");
  // A FLOOR ON THE PARSER, not a target for the file. Every check below reads
  // `routes`, so a manifest() that silently matched nothing would make all of
  // them pass vacuously — that, and only that, is what this number guards.
  // It was `> 400`, which is a ceiling in disguise: routes.ts is being split
  // into server/routes/*.ts a domain at a time, and the count crossed 400 going
  // DOWN (removing one unreachable route took it 401 -> 400), so the suite went
  // red for the reduction working. Keep this well below the current count and
  // high enough that a broken parser — which yields zero or a handful — fails.
  ok(routes.length > 100, `routes.ts registers a large direct surface  [${routes.length} registrations]`);
  ok(setupLine > 0, `setupSecurity(app) is called  [line ${setupLine}]`);

  console.log("\n=== every route passes through the security middleware ===");
  {
    const early = routes.filter((r) => r.line < setupLine);
    const unexpected = early.filter((r) => !PRE_SECURITY_ALLOWED.has(r.path));
    ok(unexpected.length === 0,
      unexpected.length === 0
        ? `only the ${early.length} declared probe routes precede setupSecurity`
        : `${unexpected.length} route(s) precede setupSecurity without being declared probes — ` +
          `they answer without helmet, CORS, the method block or the global limiter:\n      ` +
          unexpected.map((r) => `${r.method} ${r.path} (line ${r.line})`).join("\n      "));
    // …and the exception list is not quietly growing.
    ok(early.length <= PRE_SECURITY_ALLOWED.size,
      `the pre-security exception list has not grown  [${early.length} routes, ${PRE_SECURITY_ALLOWED.size} allowed]`);
    // Each allowed probe should actually be one, not a route someone parked there.
    for (const r of early) {
      ok(/health|readiness|ready|alive|liveness|metrics/i.test(r.path),
        `    ${r.method} ${r.path} is a probe, which is why it may come first`);
    }
  }

  console.log("\n=== a literal path is never shadowed by its parameterized sibling ===");
  ok(registrarCallLine.size >= 1,
    `split modules are ordered by the routes.ts line that registers them  [${[...registrarCallLine].map(([f, l]) => `${f.replace("server/routes/", "")}@${l}`).join(", ")}]`);
  {
    // /api/tenants/current registered AFTER /api/tenants/:id is unreachable —
    // Express matches :id first and "current" becomes the id. The file's own
    // comments record exactly this breaking aliases in the past.
    const byMethod = new Map<string, Route[]>();
    for (const r of routes) {
      if (!byMethod.has(r.method)) byMethod.set(r.method, []);
      byMethod.get(r.method)!.push(r);
    }
    let checked = 0;
    const shadowed: string[] = [];
    for (const [method, rs] of byMethod) {
      const params = rs.filter((r) => /\/:/.test(r.path));
      const literals = rs.filter((r) => !/\/:/.test(r.path));
      for (const lit of literals) {
        for (const par of params) {
          // Does the parameterized pattern match this literal path?
          // Turn "/api/tenants/:id" into ^/api/tenants/[^/]+$ — escape the
          // regex metacharacters FIRST, then swap the :params. Doing it in the
          // other order (or escaping "/" and ":" that are not metacharacters at
          // all) left the :param intact and this loop compared zero pairs while
          // still reporting success, which is a gate that cannot fail.
          const rx = new RegExp("^" + par.path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/:[A-Za-z_$][\w$]*/g, "[^/]+") + "$");
          if (!rx.test(lit.path)) continue;
          checked++;
          if (effectiveLine(par.line) >= effectiveLine(lit.line)) continue;   // literal registered first — reachable
          // A parameterized handler registered first is NOT automatically a
          // shadow: this codebase has already met the problem and defends
          // against it in two legitimate ways, both of which must be recognised
          // or this gate fails on correct code and gets deleted.
          //
          //   GET /api/reports/:id   →  `if (id === "history") return next();`
          //                             an explicit fall-through to the literal.
          //   PATCH /api/tenants/:id →  `req.params.id === "current" ? …`
          //                             the parameterized handler serves the
          //                             literal itself, so the later
          //                             registration is dead but harmless.
          //
          // Flag only the case where the parameterized handler does neither, and
          // the literal route therefore silently never runs.
          const segment = lit.path.slice(par.path.lastIndexOf("/:") >= 0 ? par.path.lastIndexOf("/:") + 1 : 0).split("/").pop() ?? "";
          if (segment && handlerCovers(par.line, segment)) continue;
          shadowed.push(`${method} ${lit.path} (line ${lit.line}) is shadowed by ${par.path} (line ${par.line}) ` +
            `and its handler neither special-cases "${segment}" nor falls through with next()`);
        }
      }
    }
    ok(checked > 0, `literal/parameterized pairs were actually compared  [${checked} pair(s)]`);
    ok(shadowed.length === 0,
      shadowed.length === 0
        ? "no literal route is registered after a parameterized route that matches it"
        : `unreachable route(s):\n      ${shadowed.join("\n      ")}`);
  }

  console.log("\n=== no route is registered twice ===");
  {
    // A duplicate (method, path) means the second registration is dead code —
    // and a reviewer reading it has no way to know which one runs.
    const seen = new Map<string, Route[]>();
    for (const r of routes) {
      const k = `${r.method} ${r.path}`;
      if (!seen.has(k)) seen.set(k, []);
      seen.get(k)!.push(r);
    }
    const dupes = [...seen.entries()].filter(([, rs]) => rs.length > 1);
    ok(dupes.length === 0,
      dupes.length === 0
        ? `every (method, path) is registered once  [${seen.size} distinct]`
        : `duplicate registration(s) — the later one is unreachable:\n      ` +
          dupes.map(([k, rs]) => `${k} at lines ${rs.map((r) => r.line).join(", ")}`).join("\n      "));
  }

  console.log("\n=== the generic limiter is named at most once per route ===");
  {
    // apiLimiter is idempotent per request now (see server/security.ts), so a
    // second mention no longer double-counts — but two on ONE line is still a
    // copy-paste artefact worth catching.
    const doubled = routes.filter((r) => r.middleware.filter((m) => m === "apiLimiter").length > 1);
    ok(doubled.length === 0,
      doubled.length === 0
        ? "no route lists apiLimiter twice"
        : `${doubled.length} route(s) list it twice: ${doubled.map((r) => `${r.method} ${r.path}`).join(", ")}`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} route-manifest: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("FAILURES:\n - " + fails.join("\n - "));
    console.log("\nIn a 22,800-line route file, where a handler is typed decides which");
    console.log("middleware it gets and whether it is reachable at all.");
  }
  process.exit(failed === 0 ? 0 : 1);
}

main();
