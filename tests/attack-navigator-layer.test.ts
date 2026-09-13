/**
 * ATT&CK Navigator layer export gate.
 *
 * WHY. The heatmap and its CSV carry a data-source-aware verdict (COVERED /
 * BLIND / GAP / UNMONITORED) precisely so a rule whose telemetry is dark cannot
 * be shown green. The Navigator layer is the artefact that gets pasted into a
 * slide, so it has to carry the same verdict: one colour and one score per
 * status, a legend that explains every colour on the picture, and the file
 * shape the Navigator actually opens (layer format 4.5, domain
 * enterprise-attack). A layer that scores BLIND like COVERED, or ships without
 * a legend, re-creates the overstatement the coverage module was built to
 * remove — this time in the most shareable format of all.
 *
 * WHAT. Boot-free: server/attackNavigatorLayer.ts is a pure module, so the
 * builder is exercised directly on a synthetic report with one technique in
 * each status. The route, the client button and the CI wiring are checked by
 * reading source, the way the other route gates here do.
 *
 *   1. Layer shape — versions.layer "4.5", Navigator >= 4.9.0, the domain, and
 *      only fields the 4.5 spec names at every level.
 *   2. Verdict fidelity — four distinct scores and colours, BLIND != COVERED,
 *      the legend covers every status on the picture, an unverified verdict is
 *      grey and unscored (never green), best-status-wins on duplicates.
 *   3. Route — registered beside the CSV export with the SAME middleware,
 *      built from the same computeCoverage + getTelemetryVerdict data, served
 *      as an attachment named exsiem-attack-coverage-<date>.json, and
 *      classified for API-key read scopes exactly as the CSV export is.
 *   4. Client — the button goes through apiDownload (X-Selected-Tenant), not a
 *      browser navigation.
 *   5. Wiring — this gate runs in CI's typecheck-and-tests job; README and
 *      docs/API.md mention the export.
 *
 * Usage: npx tsx tests/attack-navigator-layer.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import {
  buildNavigatorLayer,
  navigatorLayerFilename,
  navigatorStatusFor,
  NAVIGATOR_LAYER_FORMAT,
  NAVIGATOR_DOMAIN,
  NAVIGATOR_STATUS_STYLE,
  type NavigatorLayerTechniqueInput,
  type NavigatorStatus,
} from "../server/attackNavigatorLayer";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const TECH_RE = /^T\d{4}(?:\.\d{3})?$/;
const HEX_RE = /^#[0-9a-f]{6}$/i;
const CORE: NavigatorStatus[] = ["COVERED", "BLIND", "GAP", "UNMONITORED"];

// One technique in each status — the report a tenant with a dark endpoint feed
// and no email telemetry would produce.
const sample: NavigatorLayerTechniqueInput[] = [
  { id: "T1003", name: "OS Credential Dumping", status: "COVERED", ruleCount: 3, alertCount: 12, missingDataSources: [] },
  { id: "T1486", name: "Data Encrypted for Impact", status: "BLIND", ruleCount: 2, alertCount: 0, missingDataSources: ["endpoint_process", "file"] },
  { id: "T1059.001", name: "PowerShell", status: "GAP", ruleCount: 0, alertCount: 0, missingDataSources: [] },
  { id: "T1566", name: "Phishing", status: "UNMONITORED", ruleCount: 0, alertCount: 0, missingDataSources: ["email"] },
];
const layer = buildNavigatorLayer({
  tenantId: "11111111-2222-3333-4444-555555555555",
  tenantName: "Acme SOC",
  techniques: sample,
  verified: true,
  computedAt: "2026-09-13T10:00:00.000Z",
});
const byId = new Map(layer.techniques.map((t) => [t.techniqueID, t]));
const entry = (id: string) => byId.get(id)!;

// ── 1. Layer shape (Navigator layer format 4.5) ─────────────────────────────
console.log("\n1. Layer shape");
{
  const semver = (v: string) => v.split(".").map((n) => parseInt(n, 10));
  const gte = (a: number[], b: number[]) => {
    for (let i = 0; i < 3; i++) { if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0); }
    return true;
  };
  ok(NAVIGATOR_LAYER_FORMAT === "4.5" && layer.versions.layer === "4.5", `versions.layer is "4.5" (got ${JSON.stringify(layer.versions)})`);
  ok(typeof layer.versions.navigator === "string" && gte(semver(layer.versions.navigator), [4, 9, 0]),
    `versions.navigator >= 4.9.0, the first Navigator that reads format 4.5 (got ${layer.versions.navigator})`);
  ok(NAVIGATOR_DOMAIN === "enterprise-attack" && layer.domain === "enterprise-attack", `domain is enterprise-attack (got ${layer.domain})`);
  ok(layer.name.includes("Acme SOC") && layer.name.includes("2026-09-13"), `layer is named after the tenant and the date (got ${JSON.stringify(layer.name)})`);
  ok(typeof layer.description === "string" && /4 techniques/.test(layer.description) && /1 covered, 1 blind, 1 gap, 1 unmonitored/.test(layer.description),
    "description summarises the verdict counts");

  const TOP = new Set(["name", "versions", "description", "domain", "customDataURL", "filters", "sorting", "layout", "hideDisabled",
    "techniques", "gradient", "legendItems", "showTacticRowBackground", "tacticRowBackground", "selectTechniquesAcrossTactics",
    "selectSubtechniquesWithParent", "selectVisibleTechniques", "metadata", "links"]);
  const unknownTop = Object.keys(layer).filter((k) => !TOP.has(k));
  ok(unknownTop.length === 0, `no top-level field outside the 4.5 spec${unknownTop.length ? ` — ${unknownTop.join(", ")}` : ""}`);
  for (const req of ["name", "domain", "versions", "techniques", "gradient", "legendItems", "layout"]) {
    ok(req in layer, `top-level "${req}" present`);
  }

  const LAYOUT = new Set(["layout", "showID", "showName", "showAggregateScores", "countUnscored", "aggregateFunction", "expandedSubtechniques"]);
  const unknownLayout = Object.keys(layer.layout).filter((k) => !LAYOUT.has(k));
  ok(unknownLayout.length === 0, `layout has only spec fields${unknownLayout.length ? ` — ${unknownLayout.join(", ")}` : ""}`);
  ok(["side", "flat", "mini"].includes(layer.layout.layout), `layout.layout is side|flat|mini (got ${layer.layout.layout})`);
  ok(["average", "min", "max", "sum"].includes(layer.layout.aggregateFunction), `layout.aggregateFunction is a spec value (got ${layer.layout.aggregateFunction})`);
  ok(["none", "all", "annotated"].includes(layer.layout.expandedSubtechniques), `layout.expandedSubtechniques is none|all|annotated (got ${layer.layout.expandedSubtechniques})`);
  ok(layer.layout.showAggregateScores === false, "aggregate scores are off — a rank average would read as a coverage percentage it is not");

  ok(Array.isArray(layer.gradient.colors) && layer.gradient.colors.length >= 2 && layer.gradient.colors.every((c) => HEX_RE.test(c)),
    "gradient.colors is a list of hex colours");
  ok(typeof layer.gradient.minValue === "number" && typeof layer.gradient.maxValue === "number" && layer.gradient.minValue < layer.gradient.maxValue,
    `gradient.minValue < gradient.maxValue (${layer.gradient.minValue}..${layer.gradient.maxValue})`);

  ok(Array.isArray(layer.legendItems) && layer.legendItems.length > 0
    && layer.legendItems.every((l) => typeof l.label === "string" && l.label.length > 0 && HEX_RE.test(l.color)),
    "legendItems is a non-empty list of {label, color}");
  ok(Array.isArray(layer.metadata) && layer.metadata.every((m) => typeof m.name === "string" && typeof m.value === "string"),
    "metadata entries are {name, value} strings");

  const TECH = new Set(["techniqueID", "tactic", "comment", "enabled", "score", "color", "metadata", "links", "showSubtechniques"]);
  ok(layer.techniques.length === sample.length, `one techniques[] entry per technique (${layer.techniques.length} of ${sample.length})`);
  for (const t of layer.techniques) {
    const unknown = Object.keys(t).filter((k) => !TECH.has(k));
    ok(unknown.length === 0, `${t.techniqueID}: only spec fields${unknown.length ? ` — ${unknown.join(", ")}` : ""}`);
    ok(TECH_RE.test(t.techniqueID), `${t.techniqueID}: techniqueID is T#### or T####.###`);
    ok(typeof t.score === "number" && t.score >= layer.gradient.minValue && t.score <= layer.gradient.maxValue,
      `${t.techniqueID}: numeric score inside the gradient range (got ${t.score})`);
    ok(HEX_RE.test(t.color), `${t.techniqueID}: explicit hex colour (got ${t.color})`);
    ok(t.enabled === true, `${t.techniqueID}: enabled`);
  }
  for (const s of sample) {
    const t = entry(s.id);
    ok(!!t && t.comment.includes(s.status) && t.comment.includes(`${s.ruleCount} enabled rule`),
      `${s.id}: comment names the status and the rule count (got ${JSON.stringify(t?.comment)})`);
  }
  const reparsed = JSON.parse(JSON.stringify(layer));
  ok(reparsed.versions.layer === "4.5" && reparsed.techniques.length === sample.length, "layer survives a JSON round trip");
}

// ── 2. Verdict fidelity ─────────────────────────────────────────────────────
console.log("\n2. Verdict fidelity");
{
  const score = (id: string) => entry(id).score as number;
  const color = (id: string) => entry(id).color;
  ok(score("T1486") !== score("T1003"), `BLIND scores differently from COVERED (${score("T1486")} vs ${score("T1003")})`);
  ok(color("T1486") !== color("T1003"), `BLIND is coloured differently from COVERED (${color("T1486")} vs ${color("T1003")})`);
  ok(score("T1003") > score("T1486") && score("T1486") > score("T1059.001") && score("T1059.001") > score("T1566"),
    `scores rank COVERED > BLIND > GAP > UNMONITORED (${[score("T1003"), score("T1486"), score("T1059.001"), score("T1566")].join(" > ")})`);
  const scores = new Set(layer.techniques.map((t) => t.score));
  const colors = new Set(layer.techniques.map((t) => t.color));
  ok(scores.size === 4, `four distinct scores across the four statuses (got ${[...scores].join(",")})`);
  ok(colors.size === 4, `four distinct colours across the four statuses (got ${[...colors].join(",")})`);
  ok(score("T1003") === layer.gradient.maxValue && score("T1566") === layer.gradient.minValue,
    "COVERED sits at the top of the gradient and UNMONITORED at the bottom");

  // The legend must explain every colour on the picture, by name.
  for (const s of CORE) {
    const item = layer.legendItems.find((l) => l.label.startsWith(s));
    const t = layer.techniques.find((x) => x.color === NAVIGATOR_STATUS_STYLE[s].color);
    ok(!!item, `legend has an entry for ${s}`);
    ok(!!item && !!t && item.color === t.color, `legend colour for ${s} is the colour its technique cell carries`);
  }
  const legendColours = new Set(layer.legendItems.map((l) => l.color));
  ok(layer.techniques.every((t) => legendColours.has(t.color)), "every technique colour on the layer is explained by a legend item");
  ok(!layer.legendItems.some((l) => l.label.startsWith("UNVERIFIED")), "a verified layer does not advertise an UNVERIFIED state it never used");
  ok(/missing telemetry: endpoint_process, file/.test(entry("T1486").comment), "a BLIND cell names the telemetry that is missing");

  // Unverified: the CSV says Status: UNVERIFIED under a warning line; the layer
  // must not turn that into a green cell.
  const unv = buildNavigatorLayer({
    tenantId: "t2",
    techniques: [{ id: "T1003", name: "OS Credential Dumping", status: "UNVERIFIED", ruleCount: 2, alertCount: 0 }],
    verified: false,
    warning: "Telemetry could not be verified, so these figures count any mapped rule as coverage and may overstate it.",
  });
  const u = unv.techniques[0];
  ok(!!u && u.color !== NAVIGATOR_STATUS_STYLE.COVERED.color && HEX_RE.test(u.color), "an UNVERIFIED cell is coloured, and not COVERED's colour");
  ok(!!u && !("score" in u), "an UNVERIFIED cell is unscored — no coverage rank is claimed");
  ok(unv.legendItems.some((l) => l.label.startsWith("UNVERIFIED") && l.color === u?.color), "the legend explains UNVERIFIED when it is on the picture");
  ok(/WARNING: Telemetry could not be verified/.test(unv.description), "the verdict's warning rides in the layer description");
  ok(unv.metadata.some((m) => m.name === "telemetryVerified" && m.value === "false"), "metadata records telemetryVerified=false");

  // Robustness: the framework lists T1078 under four tactics; ids arrive in
  // mixed case from rule mappings; garbage must not become a cell.
  const dup = buildNavigatorLayer({
    tenantId: "t3",
    techniques: [
      { id: "t1078", name: "Valid Accounts", status: "BLIND", ruleCount: 1 },
      { id: "T1078", name: "Valid Accounts", status: "COVERED", ruleCount: 1, alertCount: 2 },
      { id: "not-a-technique", name: "junk", status: "COVERED", ruleCount: 1 },
      { id: "T1078", name: "Valid Accounts", status: "GAP", ruleCount: 0 },
    ],
  });
  ok(dup.techniques.length === 1 && dup.techniques[0].techniqueID === "T1078", `duplicates collapse to one entry and junk ids are dropped (got ${dup.techniques.map((t) => t.techniqueID).join(",")})`);
  ok(dup.techniques[0]?.score === NAVIGATOR_STATUS_STYLE.COVERED.score, "…best status wins on a clash, the heatmap's generous direction");

  // The status decision, from the same inputs the heatmap uses.
  ok(navigatorStatusFor({ ruleCount: 1, alertCount: 0 }, true, "BLIND") === "BLIND", "verified + dark source → BLIND");
  ok(navigatorStatusFor({ ruleCount: 1, alertCount: 5 }, true, "BLIND") === "COVERED", "a fired alert is proof of detection, whatever the inventory says");
  ok(navigatorStatusFor({ ruleCount: 0, alertCount: 0 }, true, undefined) === "UNMONITORED", "verified + no verdict for the technique → UNMONITORED");
  ok(navigatorStatusFor({ ruleCount: 1, alertCount: 0 }, false, undefined) === "UNVERIFIED", "unverified + rule only → UNVERIFIED, never COVERED");
  ok(navigatorStatusFor({ ruleCount: 0, alertCount: 3 }, false, undefined) === "COVERED", "unverified but an alert fired → COVERED");
  ok(navigatorLayerFilename(new Date("2026-09-13T10:00:00Z")) === "exsiem-attack-coverage-2026-09-13.json",
    `download name is exsiem-attack-coverage-<date>.json (got ${navigatorLayerFilename(new Date("2026-09-13T10:00:00Z"))})`);
}

// ── 3. Route: beside the CSV export, same middleware, same data ─────────────
console.log("\n3. Route");
{
  const src = strip(read("server/mitreCoverageRoutes.ts"));
  const EXPORT = "/api/mitre-coverage/export";
  const LAYER = "/api/mitre-coverage/navigator-layer";
  const middleware = (path: string): string | null => {
    const m = src.match(new RegExp(`app\\.get\\(\\s*"${esc(path)}"\\s*,([\\s\\S]*?)async\\s*\\(`));
    return m ? m[1].replace(/\s+/g, "").replace(/^,|,$/g, "") : null;
  };
  const regs = src.match(new RegExp(`app\\.get\\(\\s*"${esc(LAYER)}"`, "g")) ?? [];
  ok(regs.length === 1, `GET ${LAYER} is registered exactly once (found ${regs.length})`);
  const mwExport = middleware(EXPORT);
  const mwLayer = middleware(LAYER);
  ok(!!mwExport && mwExport === mwLayer, `same middleware chain as the CSV export (export: ${mwExport}; layer: ${mwLayer})`);
  ok(!!mwLayer && /\bisAuthenticated\b/.test(mwLayer) && /\benforceTenantIsolation\b/.test(mwLayer),
    "…which authenticates and enforces tenant isolation");

  const start = src.indexOf(`"${LAYER}"`);
  const end = src.indexOf("app.get(", start + 1) === -1 ? src.length : src.indexOf("app.get(", start + 1);
  const body = start === -1 ? "" : src.slice(start, end);
  ok(/requestTenantId\(req\)/.test(body), "tenant comes from requestTenantId(req), as the CSV export's does");
  ok(/await computeCoverage\(tenantId\)/.test(body) && /await getTelemetryVerdict\(tenantId\)/.test(body),
    "built from the SAME data as the heatmap and CSV: computeCoverage + getTelemetryVerdict");
  ok(/navigatorStatusFor\(s, verdict\.verified, verdict\.statusById\.get\(technique\.id\)\)/.test(body),
    "each cell's status comes from navigatorStatusFor over the shared stats + verdict");
  ok(/buildNavigatorLayer\(/.test(body), "the layer is produced by buildNavigatorLayer, not assembled inline");
  ok(/Content-Disposition/.test(body) && /attachment; filename=/.test(body) && /navigatorLayerFilename\(/.test(body),
    "served as an attachment named by navigatorLayerFilename (exsiem-attack-coverage-<date>.json)");
  ok(/application\/json/.test(body), "Content-Type is application/json");

  // API-key read scopes: a new GET route must be classified. Mirror the CSV
  // export — same namespace, same scopes. Dynamic import with the env defaults
  // read-scope-inventory uses, so this stays boot-free.
  process.env.SESSION_SECRET ||= "x".repeat(64);
  process.env.FIELD_ENCRYPTION_KEY ||= "y".repeat(64);
  process.env.EXSIEM_OFFLINE ||= "true";
  process.env.DATABASE_URL ||= "postgresql://u:u@127.0.0.1:1/unused";
  const { classifyReadPath } = await import("../server/apiKeyService");
  const scopesExport = classifyReadPath(EXPORT);
  const scopesLayer = classifyReadPath(LAYER);
  ok(Array.isArray(scopesLayer) && scopesLayer.length > 0, `GET ${LAYER} is classified for API-key read scopes (got ${JSON.stringify(scopesLayer)})`);
  ok(JSON.stringify(scopesExport) === JSON.stringify(scopesLayer), `…with exactly the CSV export's scopes (${JSON.stringify(scopesExport)})`);
}

// ── 4. Client: apiDownload, not a navigation ────────────────────────────────
console.log("\n4. Client");
{
  const page = read("client/src/pages/mitre-coverage.tsx");
  ok(/apiDownload\(\s*"\/api\/mitre-coverage\/navigator-layer"/.test(page),
    "the page downloads the layer through apiDownload (carries X-Selected-Tenant)");
  ok(!/(window\.location|<a\b)[^\n]*navigator-layer/.test(page) && !/navigator-layer[^\n]*(window\.location|href=)/.test(page),
    "…and never through a browser navigation, which would resolve to the caller's own tenant");
  ok(/Navigator layer/.test(page), "the button is labelled \"Navigator layer\"");
}

// ── 5. Wiring ───────────────────────────────────────────────────────────────
console.log("\n5. Wiring");
{
  const ci = read(".github/workflows/ci.yml").split("\n");
  const jobStart = ci.findIndex((l) => l === "  typecheck-and-tests:");
  let jobEnd = ci.length;
  for (let i = jobStart + 1; i < ci.length; i++) { if (/^  [A-Za-z0-9_-]+:$/.test(ci[i])) { jobEnd = i; break; } }
  const stepLine = ci.findIndex((l) => /run:\s*npx tsx tests\/attack-navigator-layer\.test\.ts\s*$/.test(l));
  ok(jobStart !== -1 && stepLine > jobStart && stepLine < jobEnd,
    `this gate runs in CI's typecheck-and-tests job (job lines ${jobStart + 1}-${jobEnd}, step at ${stepLine + 1})`);
  ok(/\/api\/mitre-coverage\/navigator-layer/.test(read("docs/API.md")), "docs/API.md lists GET /api/mitre-coverage/navigator-layer");
  ok(/Navigator layer/i.test(read("README.md")), "README says the coverage exports as a Navigator layer");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
