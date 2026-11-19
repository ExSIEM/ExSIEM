/** ExSIEM — release regression test. */
/**
 * One tenant cannot choose the model every tenant's ingest is classified with.
 *
 * WHAT WENT WRONG. `server/aiStreamClassifier.ts` runs ONCE for the whole ingest
 * path — it is not per-tenant, and it has no tenant in hand to scope by. When it
 * gained the ability to pick a registered model instead of a hardcoded name (so
 * that an operator running `llama3.2:1b` stopped being asked for `llama3.2:3b`
 * and silently demoted to heuristics), it read the model list with
 * `storage.getAiModels()` — and that call, given NO tenant, returns EVERY
 * tenant's rows. The highest-priority enabled `ollama` row on the operator's own
 * host then decided the model name used to classify every tenant's logs,
 * whoever had registered it.
 *
 * Measured against a real database before the fix:
 *
 *   before planting                            -> llama3.2:1b
 *   after tenant A plants a priority-1 model   -> tenant-a-planted:1b
 *
 * Two consequences, and the second is the one that bites. A tenant influences a
 * shared path it does not own; and because a name that is not actually installed
 * makes the daemon answer 404, any tenant can send EVERY tenant's classification
 * to the heuristic fallback by registering a model that does not exist here.
 * That is a cross-tenant availability defect reachable from an ordinary tenant
 * admin screen.
 *
 * WHAT THIS PINS. Resolution considers platform-wide rows only (`tenantId IS
 * NULL`) — the operator's own, which is where startup `autoDiscoverLocalAi()`
 * registers this host's runtime. A tenant-owned row is never selected, however
 * good its priority, and a tenant-owned row cannot displace a platform-wide one.
 *
 * DB-free: `storage.getAiModels` is replaced, so the real resolution runs
 * without a database.
 *
 * Run:  npx tsx tests/ai-classifier-model-is-operator-scoped.test.ts
 */
import { storage } from "../server/storage";
import { resolveClassifierModel, resetClassifierModelCache } from "../server/aiStreamClassifier";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); }
  else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const BASE = process.env.OLLAMA_BASE_URL?.replace(/\/+$/, "") || "http://localhost:11434";
const row = (over: any) => ({
  id: "x", name: "m", displayName: "d", modelType: "ollama",
  endpoint: `${BASE}/v1`, isEnabled: true, priority: 5, tenantId: null, ...over,
});
const setModels = (rows: any[]) => { (storage as any).getAiModels = async () => rows; };
const resolve = async () => { resetClassifierModelCache(); return (await resolveClassifierModel()).name; };

// OLLAMA_CLASSIFIER_MODEL would short-circuit everything below.
delete process.env.OLLAMA_CLASSIFIER_MODEL;

console.log("\n1. a platform-wide model is what gets picked");
{
  setModels([row({ id: "p", name: "llama3.2:1b", tenantId: null, priority: 5 })]);
  ok(await resolve() === "llama3.2:1b", "the operator's own platform-wide model is selected");
}

console.log("\n2. a tenant cannot outrank the operator");
{
  setModels([
    row({ id: "p", name: "llama3.2:1b", tenantId: null, priority: 5 }),
    row({ id: "t", name: "tenant-a-planted:1b", tenantId: "tenant-a", priority: 1 }),
  ]);
  const got = await resolve();
  ok(got === "llama3.2:1b",
    `a tenant's priority-1 row does not displace the operator's platform-wide model (got ${got})`);
}

console.log("\n3. a tenant-owned model is never selected, even alone");
{
  setModels([row({ id: "t", name: "tenant-a-planted:1b", tenantId: "tenant-a", priority: 1 })]);
  const got = await resolve();
  ok(got !== "tenant-a-planted:1b",
    `with ONLY a tenant-owned row the classifier falls to its built-in default rather than a tenant's choice (got ${got})`);
  ok(/^[a-z0-9._:-]+$/i.test(got) && got.length > 0, "…and that default is still a usable model name");
}

console.log("\n4. the tenant row cannot send every tenant to heuristics");
{
  // The reachable denial-of-service: a name that is not installed answers 404,
  // and the classifier degrades to heuristics for EVERYONE.
  setModels([
    row({ id: "p", name: "llama3.2:1b", tenantId: null, priority: 5 }),
    row({ id: "t", name: "not-installed-anywhere:70b", tenantId: "tenant-a", priority: 1 }),
  ]);
  ok(await resolve() === "llama3.2:1b",
    "a tenant naming a model this host does not have cannot move the shared classifier onto it");
}

console.log("\n5. undefined and null tenantId are the same thing");
{
  // Rows built without the column at all must still count as platform-wide,
  // or the filter silently excludes the operator's own models.
  setModels([{ id: "p", name: "llama3.2:1b", displayName: "d", modelType: "ollama",
    endpoint: `${BASE}/v1`, isEnabled: true, priority: 5 }]);
  ok(await resolve() === "llama3.2:1b", "a row with no tenantId field is treated as platform-wide");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} classifier model is operator-scoped: ${passed} passed, ${failed} failed`);
if (failed) { console.log("Failures:\n  - " + fails.join("\n  - ")); process.exit(1); }
