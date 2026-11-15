/**
 * Reference sets as the analyst's tuning primitive — the wiring that makes the
 * existing feature usable, pinned to source.
 *
 * The data model, the rule operators (`in_referenceset` / `not_in_referenceset`),
 * the engine's membership cache and the entry routes all existed. What did
 * not: a page that shows a set's VALUES and lets anyone change them (the IOC
 * page's card had no entries UI at all), a way to know which rules a set
 * feeds, a bound on how much one request may add, a picker in the rule
 * builder instead of a free-text set name, and an honest statement of how
 * long a change takes to reach the engine. This gate holds each of those:
 *
 *   1. shared limits: one constant feeds the engine's refresher, the routes'
 *      bounds and the page's note — so the number the page shows IS the
 *      number the engine uses;
 *   2. the page exists, is routed, sits in the sidebar beside Correlation
 *      Rules, guards every write control behind ContentDevOnly, and prints
 *      the cache interval from the shared constant;
 *   3. the server adds what the page needs — DELETE a set, usage, paged /
 *      searchable entries with a total, a per-request and per-set bound;
 *   4. the rule builder offers a picker of the tenant's sets for the two
 *      operators;
 *   5. the docs say so — README, DETECTION_RULES_GUIDE, API.md — and CI runs
 *      both gates in the right jobs.
 *
 * DB-free. Run: npx tsx tests/reference-sets-page.test.ts
 */
import { readFileSync, existsSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { NAV_SECTIONS } from "../client/src/lib/navigation";
import { REFERENCE_SET_LIMITS, splitReferenceSetValues } from "../shared/referenceSets";
import { readRouteSource } from "./_route-source";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n1. One shared definition of the limits, used by engine, routes and page");
{
  ok(REFERENCE_SET_LIMITS.entriesPerRequest === 10_000, "entriesPerRequest is 10,000 (the task's per-call bound)");
  ok(REFERENCE_SET_LIMITS.entriesPerSet > REFERENCE_SET_LIMITS.entriesPerRequest && REFERENCE_SET_LIMITS.entriesPerSet <= 200_000,
    "entriesPerSet is a real per-set cap inside the engine's 200,000 per-tenant cache cap");
  ok(REFERENCE_SET_LIMITS.cacheRefreshMs === 120_000, "cacheRefreshMs is the engine's 120 s interval");
  const shared = read("shared/referenceSets.ts");
  ok(!/from ["']drizzle-orm|from ["']zod|from ["']\.\/schema/.test(shared), "shared/referenceSets.ts pulls no ORM/zod into the client bundle");

  const rp = read("server/realtimePipeline.ts");
  ok(/import \{ REFERENCE_SET_LIMITS \} from "@shared\/referenceSets"/.test(rp), "realtimePipeline imports the shared limits");
  ok(/export function startReferenceSetRefresher\(intervalMs: number = REFERENCE_SET_LIMITS\.cacheRefreshMs\)/.test(rp),
    "the engine's refresher defaults to REFERENCE_SET_LIMITS.cacheRefreshMs — not a private literal that could drift from the page");
  ok(!/refreshReferenceSets\(\)/.test(readRouteSource()), "no write route claims to refresh the cache (there is no such trigger; the page must not imply one)");

  ok(splitReferenceSetValues("a\nb\r\n a \n\n# comment\nc,d;e").join("|") === "a|b|c|d|e", "splitReferenceSetValues: one per line, commas/semicolons, trimmed, de-duplicated, comments dropped");
}

console.log("\n2. The page: routed, in the sidebar beside Correlation Rules, writes content_developer-gated, honest about propagation");
{
  ok(existsSync(join(root, "client/src/pages/reference-sets.tsx")), "client/src/pages/reference-sets.tsx exists");
  const page = read("client/src/pages/reference-sets.tsx");
  const app = read("client/src/App.tsx");
  ok(/<Route path="\/reference-sets" component=\{IntelHub\} \/>/.test(app) && /<ReferenceSetsPage embedded \/>/.test(read("client/src/pages/ioc-management.tsx")),
    "/reference-sets opens IOC Management (the Indicators tab of Threat Intel), whose Reference Sets tab is this page");

  const section = NAV_SECTIONS.find((s) => s.items.some((i) => i.href === "/reference-sets"));
  ok(section?.label === "CONTENT DEVELOPMENT", `the sidebar lists /reference-sets under CONTENT DEVELOPMENT (found: ${section?.label ?? "nowhere"})`);
  const items = section?.items.map((i) => i.href) ?? [];
  ok(items.indexOf("/reference-sets") === items.indexOf("/correlation-rules") + 1, "…immediately after /correlation-rules");
  const item = section?.items.find((i) => i.href === "/reference-sets");
  ok(item?.requires === "analyst", "the sidebar entry's `requires` matches the page's RoleGuard (analyst — reads are any role, writes are gated inside)");
  ok(/<RoleGuard minimum="analyst" fallback="page">/.test(page), "the page's RoleGuard minimum is analyst");

  ok(/import \{ REFERENCE_SET_LIMITS, REFERENCE_SET_CATEGORIES, splitReferenceSetValues \} from "@shared\/referenceSets"/.test(page),
    "the page imports the shared limits (not its own copy of the numbers)");
  ok(/const CACHE_SECONDS = Math\.round\(REFERENCE_SET_LIMITS\.cacheRefreshMs \/ 1000\)/.test(page) && /data-testid="cache-refresh-note"/.test(page)
    && /reach correlation rules within <strong>\{CACHE_SECONDS\} s<\/strong>/.test(page) && /nothing refreshes it sooner/.test(page),
    "the page states that a change reaches rules within the engine's interval, from the shared constant, and that nothing refreshes it sooner");
  ok(/ExQL reads sets live/.test(page), "…and that ExQL is not subject to that delay");

  // Every write control is behind ContentDevOnly (the server's requireContentDev).
  const gated = (testid: string) => new RegExp(`<ContentDevOnly>[\\s\\S]{0,1200}data-testid="${testid}"[\\s\\S]{0,1200}<\\/ContentDevOnly>`).test(page);
  for (const t of ["btn-create-reference-set", "btn-paste-values", "btn-upload-csv", "btn-add-value"]) ok(gated(t), `write control ${t} is wrapped in ContentDevOnly`);
  ok(/<ContentDevOnly>\s*<div className="flex items-center justify-end gap-1"[\s\S]{0,600}setDeleting\(s\)[\s\S]{0,300}<\/ContentDevOnly>/.test(page), "per-set edit/delete buttons are wrapped in ContentDevOnly");
  ok(/<ContentDevOnly>\s*<Button size="icon-sm" variant="ghost" className="text-muted-foreground hover:text-red-500" onClick=\{\(\) => removeEntry\.mutate/.test(page), "per-entry remove is wrapped in ContentDevOnly");

  // What the page does with the API.
  ok(/apiJson<RefSetRow\[\]>\("\/api\/reference-sets"\)/.test(page), "lists sets from GET /api/reference-sets");
  ok(/entries\?\$\{qs\.toString\(\)\}/.test(page) && /res\.headers\.get\("X-Total-Count"\)/.test(page) && /qs\.set\("q", q\)/.test(page),
    "entries are paged + searched server-side and the total is read from X-Total-Count");
  ok(/`\/api\/reference-sets\/\$\{selectedId\}\/usage`/.test(page), "reads which rules test the set from /usage");
  ok(/`\/api\/reference-sets\/\$\{id\}`, "DELETE"/.test(page), "deletes a set via DELETE /api/reference-sets/:id");
  ok(/i \+= REFERENCE_SET_LIMITS\.entriesPerRequest/.test(page) && /values\.slice\(i, i \+ REFERENCE_SET_LIMITS\.entriesPerRequest\)/.test(page),
    "paste-many/CSV are chunked to the per-request bound");
  ok(/file\.size > REFERENCE_SET_LIMITS\.uploadBytes/.test(page) && /parseCsvRecords\(text\)/.test(page), "CSV upload is size-bounded and parsed with the shared RFC 4180 parser");
  ok(/formatNumber\(s\.entryCount\)/.test(page) && /usedByRules/.test(page) && /fmtDate\(s\.updatedAt\)/.test(page), "the list shows entry count, rule usage and last update");
  ok(/rulesReferencing/.test(page) && /matches nothing and not_in_referenceset matches everything/.test(page),
    "deleting a set that rules test says what happens to those rules, before and after");
}

console.log("\n3. Server: what the existing routes lacked");
{
  const routes = readRouteSource();
  const storage = read("server/storage.ts");
  ok(/import \{ REFERENCE_SET_LIMITS \} from "@shared\/referenceSets"/.test(routes), "routes import the shared limits");
  ok(/app\.delete\("\/api\/reference-sets\/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation/.test(routes),
    "DELETE /api/reference-sets/:id exists, content_developer + tenant-isolated");
  ok(/app\.get\("\/api\/reference-sets\/:id\/usage", apiLimiter, isAuthenticated, enforceTenantIsolation/.test(routes), "GET /api/reference-sets/:id/usage exists");
  ok(/entryCount: counts\.get\(String\(s\.id\)\) \?\? 0/.test(routes) && /usedByRules: usage\.get\(String\(s\.name \?\? ""\)\.toLowerCase\(\)\.trim\(\)\)\?\.length \?\? 0/.test(routes),
    "GET /api/reference-sets carries entryCount and usedByRules per set");
  ok(/values\.length > REFERENCE_SET_LIMITS\.entriesPerRequest/.test(routes) && /status\(413\)/.test(routes),
    "POST entries refuses more than entriesPerRequest values in one call (413)");
  ok(/existingCount \+ distinct > REFERENCE_SET_LIMITS\.entriesPerSet/.test(routes), "POST entries refuses growth past the per-set cap");
  ok(/res\.set\("X-Total-Count", String\(total\)\)/.test(routes) && /req\.query\?\.q/.test(routes) && /req\.query\?\.limit/.test(routes) && /req\.query\?\.offset/.test(routes),
    "GET entries reads q/limit/offset and answers with X-Total-Count");
  ok(/status\(409\)\.json\(\{ message: `A reference set named/.test(routes) && /findReferenceSetByName/.test(routes), "a duplicate set name (per tenant, case-insensitive) is a 409 on create and rename");

  ok(/async getReferenceSetRuleUsage\(tenantId: string\)/.test(storage), "storage.getReferenceSetRuleUsage exists");
  const usageIdx = storage.indexOf("async getReferenceSetRuleUsage");
  const usageBody = storage.slice(usageIdx, usageIdx + 2200);
  ok(/jsonb_typeof\(r\.conditions\) = 'array'/.test(usageBody) && /rule_logic->'conditions'/.test(usageBody), "…reads both `conditions` and `rule_logic->'conditions'`, guarded against a non-array");
  ok(/IN \('in_referenceset', 'not_in_referenceset'\)/.test(usageBody) && /lower\(trim\(c->>'value'\)\)/.test(usageBody), "…keyed by the lower-cased set name a condition carries (as the engine resolves it)");
  ok(/r\.tenant_id = \$\{tenantId\}/.test(usageBody), "…tenant-scoped");
  ok(/opts: \{ q\?: string; limit\?: number; offset\?: number \} = \{\}/.test(storage), "storage.listReferenceSetEntries accepts q/limit/offset");
  ok(/async countReferenceSetEntries\(referenceSetId: string, tenantId: string, q\?: string\)/.test(storage), "storage.countReferenceSetEntries exists");
}

console.log("\n4. Rule builder: a picker of the tenant's sets, not a free-text set name");
{
  const cr = read("client/src/pages/correlation-rules.tsx");
  ok(/queryKey: \['\/api\/reference-sets'\]/.test(cr) && /apiJson\('\/api\/reference-sets'\)/.test(cr), "the correlation-rule editor fetches the tenant's reference sets");
  ok(/\(cond\.operator === "in_referenceset" \|\| cond\.operator === "not_in_referenceset"\) \? \(/.test(cr), "the value control branches on the two operators");
  const pickIdx = cr.indexOf('(cond.operator === "in_referenceset" || cond.operator === "not_in_referenceset") ? (');
  const pick = cr.slice(pickIdx, pickIdx + 2600);
  ok(/<Select[\s\S]{0,900}referenceSets\.map\(\(s\) => \([\s\S]{0,200}<SelectItem key=\{s\.id\} value=\{s\.name\}>/.test(pick), "…and renders a Select of set NAMES (the value the engine resolves)");
  ok(/\(no such set\)/.test(pick), "a stored value that names no set stays visible and is flagged");
  ok(/href="\/reference-sets"/.test(pick), "…with a link to manage sets");
  const opts = read("client/src/lib/ruleBuilderOptions.ts");
  ok(/\{ value: "in_referenceset",\s+label: "In Reference Set" \}/.test(opts) && /\{ value: "not_in_referenceset", label: "Not In Reference Set" \}/.test(opts),
    "CORRELATION_OPERATORS still offers both operators");
}

console.log("\n5. Docs and CI");
{
  const readme = (read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"));
  ok(/named\n\*\*reference sets\*\* \(allow\/deny\/watch lists\) that correlation rules test with\n`in_referenceset` \/ `not_in_referenceset`, ExQL queries with the same operators/.test(readme),
    "README's detection paragraph says reference sets are usable from rules and ExQL…");
  ok(/and the \*\*Reference Sets\*\* tab of IOC Management\nmaintains/.test(readme), "…and from the Reference Sets tab of IOC Management");
  ok(/\| `in_referenceset "Set name"` \|/.test(readme) && /\| `not_in_referenceset "Set name"` \|/.test(readme), "README's ExQL operator table documents both operators");
  ok(/`in` `in_referenceset` `not_in_referenceset` `between X and Y`/.test(readme), "README's `where` pipe row lists them");
  ok(/residual filter in Node after the page is fetched/.test(readme), "README says the ClickHouse/cold-tier evaluation is a residual filter applied in Node");

  const guide = read("docs/DETECTION_RULES_GUIDE.md");
  ok(/^## Reference sets$/m.test(guide), "DETECTION_RULES_GUIDE has a \"Reference sets\" section");
  ok(/\| `in_referenceset` \|/.test(guide) && /\| `not_in_referenceset` \|/.test(guide), "…and the operator table lists both operators");
  ok(/120 s\) and nothing refreshes it on write/.test(guide), "…and states the propagation delay honestly");
  ok(/A CIDR entry is\n\s+a literal string, not a prefix/.test(guide), "…and that CIDR entries are literal (the engine's cache is exact-match)");

  const api = read("docs/API.md");
  ok(/GET    \/api\/reference-sets\/:id\/usage/.test(api) && /POST   \/api\/reference-sets\/:id\/entries.*≤ 10,000 per call/.test(api) && /X-Total-Count header/.test(api),
    "API.md documents usage, bounded entry writes and the paged entries read");
  ok(/EXQL_REFERENCE_SET/.test(api) && /in_referenceset "Set name"/.test(api), "API.md documents the ExQL operators and their typed refusal");

  const ci = read(".github/workflows/ci.yml");
  const jobBody = (name: string) => { const i = ci.indexOf(`\n  ${name}:\n`); const rest = ci.slice(i + 1); const m = rest.slice(1).match(/\n  [A-Za-z0-9_-]+:\n/); return m ? rest.slice(0, (m.index ?? 0) + 1) : rest; };
  ok(/npx tsx tests\/exql-reference-set\.test\.ts/.test(jobBody("db-simulation")), "ci.yml runs the live ExQL gate in db-simulation");
  ok(/npx tsx tests\/reference-sets-page\.test\.ts/.test(jobBody("typecheck-and-tests")), "ci.yml runs this gate in typecheck-and-tests");
}

console.log(`\nReference sets page/wiring: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:"); fails.forEach((f) => console.log("  ✗ " + f)); }
process.exit(failed ? 1 : 0);
