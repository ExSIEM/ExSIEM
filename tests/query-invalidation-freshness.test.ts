/**
 * B54-UX-001 / B54-UX-002 — a mutation must refresh the numbers it changed.
 *
 * Both findings are the same mistake in two places: a page renders its list
 * from one query and its summary CARDS from a different one, and the mutation
 * handler invalidates only the list. The list updates, the cards keep the value
 * they were fetched with, and the product contradicts itself in a single view:
 *
 *   · demo seeding reported success beside an offence list of 28 rows and four
 *     cards reading 0 Open / 0 Artifacts / 0 Investigating / 0 Resolved;
 *   · registering the first endpoint agent showed the new agent's card beside
 *     0 Agents, 0 Online, 0 Offline, 0 Outdated, 0 Groups.
 *
 * Both resolved themselves after a 30-second poll or a reload, which is what
 * makes them first-impression defects specifically: they are visible exactly
 * once, at the moment the product is proving it works.
 *
 * The mechanism is React Query's prefix matching, and section 1 pins it against
 * the REAL library rather than describing it: `["/api/agents"]` does not match
 * `["/api/agents/summary?staleAfterSecs=300"]`, because prefix matching compares
 * key ELEMENTS and those two first elements are different strings. That is not
 * obvious from reading the call, which is why six handlers got it wrong.
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string, detail?: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

const { QueryClient } = await import("@tanstack/react-query");

// The real keys, copied from the pages under test — and the shapes matter, so
// they are reproduced exactly rather than approximated. The list uses a
// STRUCTURED key (`["/api/agents", qs]`, with its own queryFn); the summary
// interpolates its parameter into a single string. That inconsistency is the
// whole defect: prefix matching reached the structured list and could never
// reach the interpolated summary. A first draft of this test wrote the list key
// as one interpolated string too, and then "reproduced" a failure the product
// does not have.
const AGENT_LIST = ["/api/agents", "page=1&pageSize=25"];
const AGENT_SUMMARY = ["/api/agents/summary?staleAfterSecs=300"];
const OFFENSE_LIST = ["/api/offenses"];
const OFFENSE_COUNTS = ["/api/offenses/counts"];

function freshClient() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  for (const k of [AGENT_LIST, AGENT_SUMMARY, OFFENSE_LIST, OFFENSE_COUNTS]) {
    qc.getQueryCache().build(qc, { queryKey: k }).setData({ seeded: true });
  }
  return qc;
}
const isStale = (qc: any, key: readonly string[]) =>
  qc.getQueryCache().find({ queryKey: key })?.state.isInvalidated === true;

// ── 1. The mechanism, against the real library ──────────────────────────────
console.log("\n=== why invalidating the list did not refresh the cards ===");
{
  const qc = freshClient();
  // `void`: invalidateQueries returns a promise the gate deliberately does not await — it asserts the SYNCHRONOUS cache-marking, not the refetch.
  void qc.invalidateQueries({ queryKey: ["/api/agents"] });
  ok(!isStale(qc, AGENT_SUMMARY),
    "invalidating [\"/api/agents\"] does NOT reach the fleet summary — the defect, reproduced");
  ok(isStale(qc, AGENT_LIST),
    "…while the list it was aimed at does go stale (so the call looked like it worked)");
}
{
  const qc = freshClient();
  void qc.invalidateQueries({ queryKey: ["/api/offenses"] });
  ok(!isStale(qc, OFFENSE_COUNTS),
    "invalidating [\"/api/offenses\"] does NOT reach /api/offenses/counts either");
}

// ── 2. The fixes actually reach the summaries ───────────────────────────────
console.log("\n=== the shapes now shipped do reach them ===");
{
  // agents.tsx — prefix predicate over every agent-derived query.
  const qc = freshClient();
  void qc.invalidateQueries({
    predicate: (q: any) => typeof q.queryKey[0] === "string" && q.queryKey[0].startsWith("/api/agents"),
  });
  ok(isStale(qc, AGENT_SUMMARY), "the agent predicate reaches the fleet summary");
  ok(isStale(qc, AGENT_LIST), "…and the agent list");
  // Sibling namespaces must be left alone — they are invalidated deliberately
  // where they are actually affected, and a predicate that swept them up would
  // refetch group and version data on every unrelated agent edit.
  const qc2 = freshClient();
  qc2.getQueryCache().build(qc2, { queryKey: ["/api/agent-groups"] }).setData({ seeded: true });
  qc2.getQueryCache().build(qc2, { queryKey: ["/api/agent-version"] }).setData({ seeded: true });
  void qc2.invalidateQueries({
    predicate: (q: any) => typeof q.queryKey[0] === "string" && q.queryKey[0].startsWith("/api/agents"),
  });
  ok(!isStale(qc2, ["/api/agent-groups"]) && !isStale(qc2, ["/api/agent-version"]),
    "…and does not sweep up /api/agent-groups or /api/agent-version");
}
{
  // onboarding.tsx — demo seeding changes essentially everything.
  const qc = freshClient();
  void qc.invalidateQueries();
  ok(isStale(qc, OFFENSE_COUNTS) && isStale(qc, OFFENSE_LIST) && isStale(qc, AGENT_SUMMARY),
    "the demo seed's blanket invalidation reaches every derived query");
}

// ── 3. The pages use those shapes ───────────────────────────────────────────
// Section 2 proves the shapes work; this proves they are the shapes in the
// source, so the two cannot drift apart.
console.log("\n=== the pages ship those shapes ===");
{
  const agents = readFileSync(join(root, "client/src/pages/agents.tsx"), "utf8");
  ok(/const invalidateAgentQueries = useCallback/.test(agents),
    "agents.tsx defines a single invalidateAgentQueries helper");
  ok(/startsWith\("\/api\/agents"\)/.test(agents),
    "…implemented as a prefix predicate, so a new summary query is covered without being listed");
  // The failure mode was six handlers each naming the list key. None may remain.
  const listOnly = (agents.match(/invalidateQueries\(\{\s*queryKey:\s*\[['"]\/api\/agents['"]\]\s*\}\)/g) ?? []).length;
  ok(listOnly === 0,
    `no agent handler invalidates the bare list key any more (found ${listOnly})`);
  const viaHelper = (agents.match(/invalidateAgentQueries\(\)/g) ?? []).length;
  ok(viaHelper >= 6, `every agent lifecycle handler routes through the helper (${viaHelper} call sites)`);

  const onboarding = readFileSync(join(root, "client/src/pages/onboarding.tsx"), "utf8");
  const seedAt = onboarding.indexOf('apiJson("/api/demo/seed"');
  ok(seedAt >= 0, "onboarding.tsx has the demo-seed mutation");
  const seedBody = onboarding.slice(seedAt, seedAt + 1600);
  ok(/queryClient\.invalidateQueries\(\);/.test(seedBody),
    "the demo seed invalidates the whole cache rather than enumerating keys");
}

console.log(`\n=== query-invalidation-freshness: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("✅ A mutation refreshes the numbers it changed, not just the list it was aimed at.");
process.exit(0);
