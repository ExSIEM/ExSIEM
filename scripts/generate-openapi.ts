/**
 * OpenAPI / API-docs generator.
 *
 * Produces a complete OpenAPI 3.0 spec and a human-readable Markdown reference
 * covering EVERY route the server serves — so the published docs can never
 * drift from reality.
 *
 * Route inventory (ground truth) is the REAL Express stack, collected the same
 * way tests/fixtures/route-inventory.json is — tools/route-inventory.ts builds
 * the app and walks it, descending into mounted routers. No argument needed.
 *
 * It used to default to a regex scan of the source tree, and the document it
 * produced said "generated from the live route table" regardless. That claim
 * was false in the common case and the numbers showed it: the scan reported
 * 1,172 endpoints against 1,032 the server actually registers, documenting ~140
 * that do not exist. The header now states which source was used, so the
 * document cannot claim an authority it does not have.
 *
 * A saved inventory may still be passed explicitly:
 *
 *   curl -s -b cookies.txt http://localhost:5000/api/meta/routes > inventory.json
 *   npx tsx scripts/generate-openapi.ts inventory.json
 *
 * The source scan survives only as a last resort for an environment with no
 * database, where the app cannot be built — and it labels itself as such.
 *
 * Outputs:
 *   docs/openapi-spec.yaml      — OpenAPI 3.0, served at /docs/openapi-spec.yaml
 *   docs/API_DOCUMENTATION.md   — grouped Markdown reference, served at /docs/…
 */
import { readFileSync, writeFileSync } from "fs";
import { resolve, join, dirname } from "path";
import { fileURLToPath } from "url";
import { scanSource, type Route } from "./routeSourceScan";
import { summaryFor } from "./api-summaries";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");



// ── 1. Obtain the route inventory ──────────────────────────────────────────
type Provenance = "a saved inventory" | "the live route table" | "a source scan (NOT the live route table)";

async function loadInventory(): Promise<{ routes: Route[]; provenance: Provenance }> {
  const arg = process.argv[2];
  if (arg) {
    const raw = JSON.parse(readFileSync(arg, "utf8"));
    const routes: Route[] = Array.isArray(raw) ? raw : raw.routes;
    return { routes: routes.filter((r) => r.path.startsWith("/api")), provenance: "a saved inventory" };
  }
  try {
    const { collectRouteInventory } = await import("../tools/route-inventory");
    const inv = await collectRouteInventory();
    const seen = new Set<string>();
    const routes: Route[] = [];
    for (const e of inv) {
      if (e.kind !== "route" || !e.path.startsWith("/api")) continue;
      for (const method of e.methods ?? []) {
        const key = `${method} ${e.path}`;
        if (seen.has(key)) continue;
        seen.add(key);
        routes.push({ method, path: e.path });
      }
    }
    return { routes, provenance: "the live route table" };
  } catch (err: any) {
    // No database, no app — the scan is all that is left, and the document says so.
    console.warn(`[generate-openapi] could not build the app (${err?.message ?? String(err)}) — falling back to the source scan, which over-reports.`);
    return { routes: scanSource(), provenance: "a source scan (NOT the live route table)" };
  }
}

// ── 2. Summaries live in their own module so a test can read the same
//    function the generator writes with (see scripts/api-summaries.ts).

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
        "Complete REST API for the ExSIEM SIEM platform. Every endpoint the server serves is listed here (generated from the live route table via GET /api/meta/routes). All responses are JSON; the API is rate-limited, audited, and tenant-isolated. " +
        "Search answers carry a reliability receipt: POST /api/logs/ai-search may answer a query that matched nothing directly with evidence-store rows, and marks that with reliability=\"fallback\", hotStoreFallback=true and fallbackReason (\"query-rewrite\" or \"indexing-lag\"); an aggregate query keeps its executed result and carries the control in aggregateFallbackEvidence instead. A consumer needing strict predicate semantics must read reliability !== \"direct\" as zero direct matches and present the rows as evidence, never as field-filter hits.",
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
function toMarkdown(routes: Route[], version: string, provenance: string): string {
  const byTag: Record<string, Route[]> = {};
  for (const r of routes) {
    const tag = r.path.split("/")[2] || "root";
    (byTag[tag] = byTag[tag] || []).push(r);
  }
  const lines: string[] = [];
  lines.push(`# ExSIEM API Reference`);
  lines.push("");
  lines.push(`> Version ${version} · ${routes.length} endpoints · generated from ${provenance}.`);
  lines.push("");
  lines.push(`> Two kinds of endpoint are deliberately absent, because a walk of the router stack cannot see them. ` +
    `The \`/api/detection-coverage/*\` routes are reached through a closure that forwards to their router ` +
    `(server/routes.ts mounts them that way on purpose, so the router's blanket \`isAuthenticated\` does not gate all of \`/api\`), ` +
    `and nothing can enumerate a router held inside a closure. \`/api/login\`, \`/api/callback\` and \`/api/logout\` exist only ` +
    `when OIDC SSO is configured, so they are absent from a default install's table. Said here rather than left for a reader to discover.`);
  lines.push("");
  lines.push(`Auth: session cookie (\`POST /api/auth/login\`) or \`X-API-Key\` header. All endpoints are JSON, rate-limited, audited, and tenant-isolated unless noted.`);
  lines.push("");
  // EXSIEM-105-001. The 2.1366.0 retest dispositioned the search fallback as by design and
  // then wrote the one thing that mattered: "any API consumer must honor
  // reliability/hotStoreFallback and must not present fallback rows as direct field-filter
  // hits." Those field names appeared in NO published document — a third-party client could
  // only learn them by reading server/routes.ts. The behaviour is unchanged; what was
  // missing was the contract.
  lines.push(`> **Search answers carry a reliability receipt, and a client must read it.** ` +
    `\`POST /api/logs/ai-search\` can answer a query that matched **nothing** directly with rows from the ` +
    `evidence store instead, so that an analyst is not told "no results" while matching events exist. When it does, ` +
    `the response says so and the rows are NOT direct matches for the filter that was asked:`);
  lines.push("");
  lines.push(`> | Field | Meaning |`);
  lines.push(`> |---|---|`);
  lines.push(`> | \`reliability\` | \`"direct"\` — the executed query's own results. \`"fallback"\` — the rows were substituted. |`);
  lines.push(`> | \`hotStoreFallback\` | \`true\` when the rows came from the relational hot store rather than the search tier. |`);
  lines.push(`> | \`fallbackReason\` | \`"query-rewrite"\` (a strict predicate matched zero; keyword evidence is shown) or \`"indexing-lag"\`. |`);
  lines.push(`> | \`aggregateFallbackEvidence\` | For an AGGREGATE query the executed result is kept intact and the evidence-store control is attached **here**, separately — never folded into the aggregate. |`);
  lines.push(`> | \`exqlQuery\`, \`queryOrigin\`, \`warnings\` | The query actually executed, how it was derived (\`ai\`/\`heuristic\`), and anything ignored. |`);
  lines.push(`> | \`completeness\` | The multi-tier receipt: \`partial\` (a tier failed or was not read, or rows could not be evaluated — not the whole answer), \`totalIsLowerBound\` (read the count as "at least N"), \`degraded\` (the tiers that did not answer, and why), \`tiers\`, \`reason\`. A sweep carries one per tenant and a rolled-up one, which is also partial when tenants were not searched (time budget — named in \`notSearched\`; each such \`tenantCounts[i].status\` is \`"not-searched"\` and its count means no result, not zero). \`null\` for a source with no tiers. |`);
  lines.push("");
  lines.push(`> A consumer that needs strict predicate semantics must treat \`reliability !== "direct"\` as **zero direct matches** ` +
    `and present the rows as evidence, the way the Log Search UI does (it renders "the executed query matched 0 events ` +
    `directly" and labels the count "Evidence-Store Matches"). Reporting a fallback row as a field-filter hit is a client bug, ` +
    `not a server one.`);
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
const { routes: collected, provenance } = await loadInventory();
const routes = collected.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
const version = (() => { try { return readFileSync(join(ROOT, "VERSION"), "utf8").trim(); } catch { return "0.0.0"; } })();
const spec = build(routes);
const yaml = `# Generated by scripts/generate-openapi.ts — do not edit by hand.\n# Regenerate: curl -b cookies.txt /api/meta/routes > inv.json && npx tsx scripts/generate-openapi.ts inv.json\n${toYaml(spec)}\n`;
writeFileSync(join(ROOT, "docs", "openapi-spec.yaml"), yaml);
writeFileSync(join(ROOT, "docs", "API_DOCUMENTATION.md"), toMarkdown(routes, version, provenance));
console.log(`Generated OpenAPI spec + Markdown for ${routes.length} endpoints across ${spec.tags.length} tags, from ${provenance}.`);
console.log(`  → docs/openapi-spec.yaml`);
console.log(`  → docs/API_DOCUMENTATION.md`);
// Building the app to read its route table also starts its timers and pools, so
// nothing closes the event loop. A generator that writes its files and then
// hangs forever is one no CI step can call.
process.exit(0);
