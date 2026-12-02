/**
 * Source-scanned route inventory — shared ground truth.
 *
 * `server/routeInventory.ts` walks the LIVE Express stack, which is exact but
 * needs a booted server and a database. This is the static twin: it reads the
 * same registrations out of the source tree so tooling and CI gates can ask
 * "what does this server serve?" without booting anything.
 *
 * It lives in one place on purpose. scripts/generate-openapi.ts had its own
 * copy of the mount-prefix table; tests/read-scope-inventory.test.ts needs the
 * same table to decide which authenticated GET routes an API key can reach. Two
 * copies of a hand-maintained mount map is exactly the drift that lets a new
 * sub-router escape both the published docs and the scope gate at once.
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { resolve, join, dirname } from "path";
import { fileURLToPath } from "url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export interface Route { method: string; path: string; }

// A file may be mounted at several prefixes (socOperations serves /api,
// /api/v1 and /api/soc) — every prefix gets its own documented route, matching
// what the live router actually serves.
export const ROUTER_PREFIX: Record<string, string | string[]> = {
  "productionSiem.ts": "/api/siem",
  "mobileRoutes.ts": "/api/mobile",
  "integrationRoutes.ts": "/api/integrations",
  "enterpriseRoutes.ts": "/api/enterprise",
  "securityRoutes.ts": "/api/security",
  "aiHarnessRoutes.ts": "/api/ai/harness",
  "entityProfilingRoutes.ts": "/api",
  "featureRoutes.ts": "/api",
  "missingRoutes.ts": "/api",
  "socOperations.ts": ["/api", "/api/v1", "/api/soc"],
  "detectionCoverage.ts": "/api", // its own paths already carry /detection-coverage
  "ssoConfig.ts": "/api/sso-configs",
  "cloudTrailPoller.ts": "/api/cloudtrail-collectors",
  "ingestAdminRoutes.ts": "/api", // registers on `r` with /azure-collectors, /firewall-connectors, …
  "federatedSearch.ts": "/api/federated",
  "netflowRoutes.ts": "/api/netflow",
  "agentIdentity.ts": "/api/ais",
  // registerTuningRoutes(router) is called from productionSiem.ts, so its
  // routes land under that router's own mount. It was added without this entry
  // and the scan silently dropped its route: the docs generator, the read-scope
  // gate and tests/client-routes-resolve.test.ts all stopped seeing it at once,
  // which is precisely the drift the header of this file describes. What now
  // catches the next one is tests/static-route-scan-covers-live.test.ts —
  // an unmapped router file makes the static scan fall short of the live stack.
  "tuningRoutes.ts": "/api/siem",
  "detectionSyncRoutes.ts": "/api/siem",
  // Likewise registered on productionSiem's router (register*Routes(router)):
  // the rule list, the backtest/test evaluators and the suppression PATCH/DELETE.
  "correlationRuleListRoutes.ts": "/api/siem",
  "alertListRoutes.ts": "/api/siem",
  "inheritedRuleRoutes.ts": "/api/siem",
  "ruleEvaluationRoutes.ts": "/api/siem",
  "suppressionRuleRoutes.ts": "/api/siem",
};

function walkTs(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    const s = statSync(p);
    if (s.isDirectory()) walkTs(p, out);
    else if (e.endsWith(".ts")) out.push(p);
  }
  return out;
}

// Routes registered with template-literal paths (invisible to the regex scan).
// hecReceiver.ts mounts the Splunk-compatible HEC surface under two bases in a
// loop; only the /api-prefixed spellings belong in the docs.
export const EXTRA_ROUTES: Route[] = [
  { method: "GET", path: "/api/hec/services/collector/health" },
  { method: "GET", path: "/api/hec/services/collector/health/1.0" },
  { method: "POST", path: "/api/hec/services/collector/health" },
  { method: "POST", path: "/api/hec/services/collector/event" },
  { method: "POST", path: "/api/hec/services/collector/raw" },
  { method: "POST", path: "/api/hec/services/collector" },
];

export function scanSource(): Route[] {
  // `r` covers ingestAdminRoutes.ts; the leading `/` requirement keeps
  // non-route calls (headers.get("content-length"), map.get(key), …) out.
  const re = /\b(app|router|r)\.(get|post|patch|put|delete)\(\s*(['"`])(\/[^'"`]*)\3/g;
  // A path given as a named constant — app.post(MCP_PATH, …) with
  // `export const MCP_PATH = "/api/mcp"` in server/mcpServer.ts — resolves
  // through every SCREAMING_CASE const in server/ that holds a /api literal, so
  // a path can be named once and still be seen here. Without this the MCP
  // surface was served live and invisible to the scan, which is exactly what
  // tests/static-route-scan-covers-live.test.ts reports.
  const reConst = /\b(app|router|r)\.(get|post|patch|put|delete)\(\s*([A-Z][A-Z0-9_]*)\s*,/g;
  const reNamedPath = /\bconst\s+([A-Z][A-Z0-9_]*)\s*(?::\s*string)?\s*=\s*(['"`])(\/api[^'"`]*)\2/g;
  // Array form: app.get(["/api/a", "/api/b"], …) — emit one route per path.
  const reArr = /\b(app|router|r)\.(get|post|patch|put|delete)\(\s*\[([^\]]*)\]/g;
  const seen = new Set<string>();
  const routes: Route[] = [];
  const add = (base: string, obj: string, method: string, path: string) => {
    const prefixes = obj === "app" ? [""] : (() => {
      const p = ROUTER_PREFIX[base];
      return p === undefined ? [] : (Array.isArray(p) ? p : [p]);
    })();
    for (const prefix of prefixes) {
      const full = prefix === "" ? path
        : (path === "/" ? prefix : prefix.replace(/\/$/, "") + "/" + path.replace(/^\//, ""));
      if (!full.startsWith("/api")) continue;
      const key = method.toUpperCase() + " " + full;
      if (!seen.has(key)) { seen.add(key); routes.push({ method: method.toUpperCase(), path: full }); }
    }
  };
  const files = walkTs(join(ROOT, "server")).map((f) => ({
    f,
    base: f.split("/").pop()!,
    // Strip comment lines before scanning — rbac.ts (and others) carry
    // `app.post('/api/…')` usage examples in doc comments that would otherwise
    // become phantom documented routes. Line-based (drop lines starting with
    // //, /* or *) rather than a cross-line /*…*/ regex, which could eat real
    // code between two glob strings like "**/*.ts".
    txt: readFileSync(f, "utf8").split("\n").filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l)).join("\n"),
  }));
  const namedPaths = new Map<string, string>();
  for (const { txt } of files) {
    let c: RegExpExecArray | null;
    while ((c = reNamedPath.exec(txt))) namedPaths.set(c[1], c[3]);
  }
  for (const { base, txt } of files) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(txt))) add(base, m[1], m[2], m[4]);
    while ((m = reConst.exec(txt))) { const p = namedPaths.get(m[3]); if (p) add(base, m[1], m[2], p); }
    while ((m = reArr.exec(txt))) {
      const [, obj, method, list] = m;
      let p: RegExpExecArray | null;
      const rePath = /(['"`])(\/[^'"`]*)\1/g;
      while ((p = rePath.exec(list))) add(base, obj, method, p[2]);
    }
  }
  for (const r of EXTRA_ROUTES) {
    const key = r.method + " " + r.path;
    if (!seen.has(key)) { seen.add(key); routes.push(r); }
  }
  return routes;
}

