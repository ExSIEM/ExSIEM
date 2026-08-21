/**
 * OpenAPI / API-docs generator.
 *
 * Produces a complete OpenAPI 3.0 spec and a human-readable Markdown reference
 * covering EVERY route the server serves — so the published docs can never
 * drift from reality.
 *
 * Route inventory (ground truth) comes from the running server's
 * `GET /api/meta/routes` (admin). Save it to a file and pass the path:
 *
 *   curl -s -b cookies.txt http://localhost:5000/api/meta/routes > inventory.json
 *   npx tsx scripts/generate-openapi.ts inventory.json
 *
 * With no argument it falls back to scanning the source tree (less complete for
 * dynamically-mounted routers, but needs no running server — used in CI as a
 * smoke check that the generator runs).
 *
 * Outputs:
 *   docs/openapi-spec.yaml      — OpenAPI 3.0, served at /docs/openapi-spec.yaml
 *   docs/API_DOCUMENTATION.md   — grouped Markdown reference, served at /docs/…
 */
import { readFileSync, writeFileSync, readdirSync, statSync } from "fs";
import { resolve, join, dirname } from "path";
import { fileURLToPath } from "url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

interface Route { method: string; path: string; }

// ── 1. Obtain the route inventory ──────────────────────────────────────────
function loadInventory(): Route[] {
  const arg = process.argv[2];
  if (arg) {
    const raw = JSON.parse(readFileSync(arg, "utf8"));
    const routes: Route[] = Array.isArray(raw) ? raw : raw.routes;
    return routes.filter((r) => r.path.startsWith("/api"));
  }
  // Fallback: scan source for app.METHOD('/api/..') + known-prefixed routers.
  return scanSource();
}

// A file may be mounted at several prefixes (socOperations serves /api,
// /api/v1 and /api/soc) — every prefix gets its own documented route, matching
// what the live router actually serves.
const ROUTER_PREFIX: Record<string, string | string[]> = {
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
const EXTRA_ROUTES: Route[] = [
  { method: "GET", path: "/api/hec/services/collector/health" },
  { method: "GET", path: "/api/hec/services/collector/health/1.0" },
  { method: "POST", path: "/api/hec/services/collector/health" },
  { method: "POST", path: "/api/hec/services/collector/event" },
  { method: "POST", path: "/api/hec/services/collector/raw" },
  { method: "POST", path: "/api/hec/services/collector" },
];

function scanSource(): Route[] {
  // `r` covers ingestAdminRoutes.ts; the leading `/` requirement keeps
  // non-route calls (headers.get("content-length"), map.get(key), …) out.
  const re = /\b(app|router|r)\.(get|post|patch|put|delete)\(\s*(['"`])(\/[^'"`]*)\3/g;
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
  for (const f of walkTs(join(ROOT, "server"))) {
    const base = f.split("/").pop()!;
    // Strip comment lines before scanning — rbac.ts (and others) carry
    // `app.post('/api/…')` usage examples in doc comments that would otherwise
    // become phantom documented routes. Line-based (drop lines starting with
    // //, /* or *) rather than a cross-line /*…*/ regex, which could eat real
    // code between two glob strings like "**/*.ts".
    const txt = readFileSync(f, "utf8")
      .split("\n")
      .filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l))
      .join("\n");
    let m: RegExpExecArray | null;
    while ((m = re.exec(txt))) add(base, m[1], m[2], m[4]);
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

// ── 2. Heuristic summaries (+ curated overrides for key endpoints) ─────────
const OVERRIDES: Record<string, string> = {
  "POST /api/auth/login": "Log in with email + password; returns a session cookie",
  "POST /api/auth/register": "Create the first admin account (bootstrap)",
  "GET /api/auth/user": "Get the current authenticated user",
  "POST /api/auth/accept-eula": "Record EULA acceptance for the current user",
  "GET /api/health": "Liveness/readiness probe (no auth)",
  "GET /api/mobile/install-config": "Public base URL and origin guidance for mobile install",
  "GET /api/meta/api-docs": "Version identity of the published API artifacts vs the running build",
  "GET /api/meta/routes": "List every API route the server serves (admin)",
  "POST /api/siem/logs/ingest": "Ingest a single structured log event",
  "POST /api/siem/logs/ingest/batch": "Ingest a batch of log events ({\"logs\":[…]})",
  "GET /api/siem/logs": "Search/filter security logs (superadmin: all tenants; ?tenantId to scope)",
  "GET /api/siem/log-sources": "List log ingestion sources",
  "GET /api/exql/syntax": "Full ExQL syntax reference and examples",
  "POST /api/exql/execute": "Execute an ExQL query",
  "GET /api/ai/harness/metrics": "AI harness 24h metrics (inferences, escalations, self-heal recoveries)",
};

function humanResource(seg: string): string {
  return seg.replace(/-/g, " ").replace(/s$/, "");
}

function summaryFor(method: string, path: string): string {
  const key = `${method} ${path}`;
  if (OVERRIDES[key]) return OVERRIDES[key];
  const segs = path.split("/").filter(Boolean); // ['api', ...]
  const tail = segs[segs.length - 1];
  const isParam = tail?.startsWith(":");
  const resource = humanResource(segs[segs.length - (isParam ? 2 : 1)] ?? "resource");
  const lastAction = !isParam && segs.length > 3 ? humanResource(tail) : "";
  switch (method) {
    case "GET":
      if (isParam) return `Get ${resource} by ${tail!.slice(1)}`;
      if (lastAction && !["api"].includes(lastAction)) return `Get ${resource} ${lastAction}`.trim();
      return `List ${resource}s`;
    case "POST":
      if (lastAction) return `${cap(lastAction)} ${resource}`.trim();
      return `Create ${resource}`;
    case "PUT":
    case "PATCH":
      return `Update ${resource}${isParam ? "" : ""}`;
    case "DELETE":
      return `Delete ${resource}${isParam ? ` by ${tail!.slice(1)}` : ""}`;
    default:
      return `${method} ${path}`;
  }
}
function cap(s: string) { return s.charAt(0).toUpperCase() + s.slice(1); }

// Endpoints reachable without a session.
const PUBLIC = new Set([
  "GET /api/health", "GET /api/auth/setup-status", "POST /api/auth/register",
  "POST /api/auth/login", "POST /api/auth/mfa-login-verify",
]);

function pathParams(path: string) {
  return path.split("/").filter((s) => s.startsWith(":")).map((s) => ({
    name: s.slice(1), in: "path", required: true, schema: { type: "string" },
    description: `${s.slice(1)} identifier`,
  }));
}

// ── 3. Build OpenAPI document ──────────────────────────────────────────────
function build(routes: Route[]) {
  const version = (() => { try { return readFileSync(join(ROOT, "VERSION"), "utf8").trim(); } catch { return "0.0.0"; } })();
  const tagsSet = new Set<string>();
  const paths: Record<string, any> = {};

  for (const r of routes) {
    const tag = r.path.split("/")[2] || "root";
    tagsSet.add(tag);
    // OpenAPI path templating: :id -> {id}
    const oapiPath = r.path.replace(/:([A-Za-z0-9_]+)/g, "{$1}");
    paths[oapiPath] = paths[oapiPath] || {};
    const op: any = {
      tags: [tag],
      summary: summaryFor(r.method, r.path),
      operationId: `${r.method.toLowerCase()}_${oapiPath.replace(/[^A-Za-z0-9]+/g, "_").replace(/^_|_$/g, "")}`,
      responses: {
        "200": { description: "Success" },
        "400": { description: "Bad request" },
        "401": { description: "Authentication required" },
        "403": { description: "Forbidden (insufficient role / tenant)" },
        "404": { description: "Not found" },
        "500": { description: "Server error" },
      },
    };
    // The Prometheus endpoint intentionally answers 404 while METRICS_ENABLED
    // is not "true" — a deliberate configured-off state, not a missing route or
    // an outage. Model that in the contract so client generators and live API
    // verifiers accept the disabled 404 as expected behavior instead of
    // reading a healthy-but-unconfigured deployment as broken (B35 P3-01).
    if (r.method === "GET" && r.path === "/api/metrics/prometheus") {
      op.description =
        "Prometheus text exposition of node-wide metrics. Serves 200 only when " +
        "METRICS_ENABLED=true; while metrics are disabled (the default) this " +
        "endpoint intentionally returns 404.";
      op.responses["404"].description =
        'Metrics disabled (METRICS_ENABLED is not "true") — an intentional ' +
        "configured-off state, not an outage.";
    }
    const params = pathParams(r.path);
    if (params.length) op.parameters = params;
    if (["POST", "PUT", "PATCH"].includes(r.method)) {
      op.requestBody = { content: { "application/json": { schema: { type: "object" } } } };
    }
    if (!PUBLIC.has(`${r.method} ${r.path}`)) op.security = [{ cookieAuth: [] }, { apiKeyAuth: [] }];
    paths[oapiPath][r.method.toLowerCase()] = op;
  }

  const tags = [...tagsSet].sort().map((t) => ({ name: t }));
  return {
    openapi: "3.0.3",
    info: {
      title: "ExSIEM API",
      version,
      description:
        "Complete REST API for the ExSIEM SIEM platform. Every endpoint the server serves is listed here (generated from the live route table via GET /api/meta/routes). All responses are JSON; the API is rate-limited, audited, and tenant-isolated.",
      license: { name: "GPL-2.0", url: "https://www.gnu.org/licenses/old-licenses/gpl-2.0.html" },
    },
    servers: [{ url: "/", description: "This ExSIEM instance" }],
    tags,
    components: {
      securitySchemes: {
        cookieAuth: { type: "apiKey", in: "cookie", name: "connect.sid" },
        apiKeyAuth: { type: "apiKey", in: "header", name: "X-API-Key" },
      },
    },
    paths,
  };
}

// ── 4. Minimal YAML emitter (deterministic, no dep) ────────────────────────
function toYaml(obj: any, indent = 0): string {
  const pad = "  ".repeat(indent);
  if (obj === null) return "null";
  if (typeof obj === "string") {
    return /[:#{}\[\],&*?|<>=!%@`"\n]|^\s|\s$/.test(obj) || obj === "" ? JSON.stringify(obj) : obj;
  }
  if (typeof obj === "number" || typeof obj === "boolean") return String(obj);
  if (Array.isArray(obj)) {
    if (obj.length === 0) return "[]";
    return obj.map((v) => {
      const val = toYaml(v, indent + 1);
      if (typeof v === "object" && v !== null) return `${pad}-\n${val}`;
      return `${pad}- ${val}`;
    }).join("\n");
  }
  const keys = Object.keys(obj);
  if (keys.length === 0) return "{}";
  return keys.map((k) => {
    const v = obj[k];
    const kk = /[:#]/.test(k) ? JSON.stringify(k) : k;
    if (v !== null && typeof v === "object" && (Array.isArray(v) ? v.length : Object.keys(v).length)) {
      return `${pad}${kk}:\n${toYaml(v, indent + 1)}`;
    }
    return `${pad}${kk}: ${toYaml(v, indent + 1)}`;
  }).join("\n");
}

// ── 5. Markdown reference ──────────────────────────────────────────────────
function toMarkdown(routes: Route[], version: string): string {
  const byTag: Record<string, Route[]> = {};
  for (const r of routes) {
    const tag = r.path.split("/")[2] || "root";
    (byTag[tag] = byTag[tag] || []).push(r);
  }
  const lines: string[] = [];
  lines.push(`# ExSIEM API Reference`);
  lines.push("");
  lines.push(`> Version ${version} · ${routes.length} endpoints · generated from the live route table.`);
  lines.push("");
  lines.push(`Auth: session cookie (\`POST /api/auth/login\`) or \`X-API-Key\` header. All endpoints are JSON, rate-limited, audited, and tenant-isolated unless noted.`);
  lines.push("");
  lines.push(`## Contents`);
  for (const tag of Object.keys(byTag).sort()) lines.push(`- [${tag}](#${tag}) (${byTag[tag].length})`);
  lines.push("");
  for (const tag of Object.keys(byTag).sort()) {
    lines.push(`## ${tag}`);
    lines.push("");
    lines.push(`| Method | Path | Description |`);
    lines.push(`|--------|------|-------------|`);
    for (const r of byTag[tag].sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method))) {
      lines.push(`| \`${r.method}\` | \`${r.path}\` | ${summaryFor(r.method, r.path)} |`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

// ── main ───────────────────────────────────────────────────────────────────
const routes = loadInventory().sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
const version = (() => { try { return readFileSync(join(ROOT, "VERSION"), "utf8").trim(); } catch { return "0.0.0"; } })();
const spec = build(routes);
const yaml = `# Generated by scripts/generate-openapi.ts — do not edit by hand.\n# Regenerate: curl -b cookies.txt /api/meta/routes > inv.json && npx tsx scripts/generate-openapi.ts inv.json\n${toYaml(spec)}\n`;
writeFileSync(join(ROOT, "docs", "openapi-spec.yaml"), yaml);
writeFileSync(join(ROOT, "docs", "API_DOCUMENTATION.md"), toMarkdown(routes, version));
console.log(`Generated OpenAPI spec + Markdown for ${routes.length} endpoints across ${spec.tags.length} tags.`);
console.log(`  → docs/openapi-spec.yaml`);
console.log(`  → docs/API_DOCUMENTATION.md`);
