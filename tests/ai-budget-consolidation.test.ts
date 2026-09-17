/**
 * AI budget route consolidation.
 *
 * There were two parallel "tenant token budget" stores:
 *   - aiLoadBalancer's in-memory budget (process-local, reset on restart), only
 *     ever populated by the enterprise POST /ai/budget route, and
 *   - aiTokenBudget's DB-backed monthly budget, which is what actually gates
 *     aiModelProvider.chat() and is what the client's /ai-token-budget UI reads.
 *
 * The enterprise /ai/budget* routes wrote/read the dead in-memory copy, so
 * "configuring a budget" there never affected real AI spend. This pins that the
 * enterprise routes now persist to / read from the DB-backed budget, and that
 * aiTokenBudget exposes a cross-tenant status list for the admin view.
 *
 * DB-free: source-invariant on the route wiring + a shape check on the pure
 * status-derivation. Usage: npx tsx tests/ai-budget-consolidation.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const ent = readFileSync(join(__dirname, "..", "server", "enterpriseRoutes.ts"), "utf8");
const budgetMod = readFileSync(join(__dirname, "..", "server", "aiTokenBudget.ts"), "utf8");

console.log("\n=== enterprise routes use the DB-backed budget ===");
ok(/import\s*\{[^}]*getBudgetStatus[^}]*setMonthlyBudget[^}]*getAllBudgetStatuses[^}]*\}\s*from\s*['"]\.\/aiTokenBudget['"]/.test(ent),
  "enterpriseRoutes imports getBudgetStatus/setMonthlyBudget/getAllBudgetStatuses from aiTokenBudget");

// Isolate each route handler body and assert what it calls.
function handler(method: string, path: string): string {
  const re = new RegExp(`router\\.${method}\\(['"]${path.replace("/", "\\/")}['"][\\s\\S]*?\\n\\}\\);`, "");
  const m = ent.match(re);
  return m ? m[0] : "";
}

const getBudget = handler("get", "/ai/budget");
ok(/getBudgetStatus\(/.test(getBudget), "GET /ai/budget reads getBudgetStatus");
ok(!/aiLoadBalancer\.getTenantBudget/.test(getBudget), "GET /ai/budget no longer reads the in-memory aiLoadBalancer budget");

const postBudget = handler("post", "/ai/budget");
ok(/setMonthlyBudget\(/.test(postBudget), "POST /ai/budget persists via setMonthlyBudget");
ok(!/aiLoadBalancer\.setTenantBudget/.test(postBudget), "POST /ai/budget no longer writes the in-memory budget");

const getBudgets = handler("get", "/ai/budgets");
ok(/getAllBudgetStatuses\(/.test(getBudgets), "GET /ai/budgets (superadmin) uses getAllBudgetStatuses");
ok(!/aiLoadBalancer\.getAllBudgets/.test(getBudgets), "GET /ai/budgets no longer reads the in-memory budgets");

// The whole file should no longer wire budgets through aiLoadBalancer.
ok(!/aiLoadBalancer\.(getTenantBudget|setTenantBudget|getAllBudgets)/.test(ent),
  "no in-memory aiLoadBalancer budget calls remain anywhere in enterpriseRoutes");

console.log("\n=== aiTokenBudget exposes a cross-tenant status list ===");
ok(/export\s+async\s+function\s+getAllBudgetStatuses\(/.test(budgetMod), "getAllBudgetStatuses is exported");
ok(/LEFT JOIN ai_token_usage/.test(budgetMod), "it left-joins usage so a limit-but-no-spend tenant still appears");
ok(/export\s+interface\s+TenantBudgetStatus\s+extends\s+BudgetStatus/.test(budgetMod), "TenantBudgetStatus extends BudgetStatus with tenantId");

console.log("\n=== the dead in-memory aiLoadBalancer budget store is removed ===");
const lb = readFileSync(join(__dirname, "..", "server", "aiLoadBalancer.ts"), "utf8");
ok(!/\bsetTenantBudget\b/.test(lb), "aiLoadBalancer no longer defines setTenantBudget");
ok(!/\bgetTenantBudget\b/.test(lb), "aiLoadBalancer no longer defines getTenantBudget");
ok(!/\bgetAllBudgets\b/.test(lb), "aiLoadBalancer no longer defines getAllBudgets");
ok(!/\btrackTokenUsage\b/.test(lb), "aiLoadBalancer no longer defines the in-memory trackTokenUsage");
ok(!/private\s+tenantBudgets\s*:/.test(lb), "the in-memory tenantBudgets map is gone");
// The request engine's budget gate now consults the DB-backed budget.
ok(/isOverAiBudget\(tenantId\)/.test(lb), "executeRequest checks the DB-backed isOverBudget");
ok(/recordAiUsage\(/.test(lb), "token usage records against the DB-backed budget");

console.log("\n=== /api/ai/stats reads the DB-backed budget ===");
const routes = readRouteSource();
ok(!/aiLoadBalancer\.getAllBudgets/.test(routes), "no route reads the in-memory aiLoadBalancer budgets");
ok(/aiGetBudgetStatus\(tenantId\)/.test(routes), "the AI-stats route sources its budget from getBudgetStatus");

console.log(`\n=== ai-budget-consolidation: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
console.log("Enterprise budget routes now govern the real, DB-backed AI spend ceiling.");
process.exit(0);
