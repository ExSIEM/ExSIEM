/** ExSIEM — release regression test. */
/**
 * "No AI model is enabled" — said to a tenant whose model was enabled.
 *
 * The operator's console showed, on the AI Harness page:
 *
 *     No AI model is enabled — the harness cannot serve any request
 *     Every task routes to a model, and this tenant has none enabled.
 *     23 inferences in the last 24h had nowhere to go.
 *
 * while the model list one page over showed their Ollama model, enabled, and
 * the recommendation panel showed it with a green "installed" tick. All three
 * were reading the same table. Only one of them was reading it the way the
 * ROUTER does.
 *
 * GET /api/ai/harness/metrics counted with `eq(aiModels.tenantId, tenantId)`.
 * Everything that actually resolves models — storage.getAiModels, and therefore
 * aiModelProvider.getModelsForTask — UNIONS platform-wide rows (`tenantId IS
 * NULL`) into a tenant's set. And platform-wide is exactly where the operator's
 * model lives: server/index.ts calls `autoDiscoverLocalAi()` at startup with no
 * tenant, deliberately, so every tenant can use the host's own runtime. So the
 * one number on the page that decides whether the banner fires was the one
 * number computed from a narrower set than the router uses, and a working
 * harness was reported as having nothing to route to.
 *
 * The second half is what the banner then TELLS the operator. "None enabled"
 * covered two opposite situations — nothing registered, versus registered and
 * switched off — and offered "Configure a model" for both. An operator looking
 * at their model in the list, being told to configure a model, has been sent to
 * argue with the console instead of flipping one toggle.
 *
 * FOUND TWICE, INDEPENDENTLY. A second audit of a different module reproduced it
 * against live Postgres without knowing of this one, and measured the same split
 * from the other side: enabledModelCount = 0 for the tenant, while
 * getModelsForTask("log_parse") returned ['repro-platformwide:1b'] and
 * getFallbackClient(tenant) handed back that same model. The banner and the
 * router were reading the same table and disagreeing about whether it was empty.
 *
 * And a THIRD fault lived in the same sentence: the "N inferences in the last
 * 24h had nowhere to go" count was `total`, not `failed`, so 23 inferences that
 * all SUCCEEDED produced a sentence byte-identical to the one shown when all 23
 * failed. It is the sentence an operator pastes into a bug report.
 *
 * This drives the REAL route: registerAiHarnessRoutes mounted on a real Express
 * app, real rows in a real Postgres, real response body.
 *
 * Usage:
 *   DATABASE_URL=postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem \
 *   FIELD_ENCRYPTION_KEY=0000000000000000000000000000000000000000000000000000000000000000 \
 *   SESSION_SECRET=test-session-secret-at-least-32-chars-long EXSIEM_OFFLINE=true \
 *   npx tsx tests/ai-harness-enabled-model-count.test.ts
 *
 * Requires a database. Without one it SKIPS loudly rather than passing quietly.
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { assessHarnessHealth, describeModelAvailability } from "../shared/aiHarnessHealth";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) { passed++; } else { fails.push(msg); } };

// ── The banner's wording is a pure function — check it with no database ─────
{
  const base = { totalInferences24h: 23, failedInferences24h: 23, avgConfidence: 0 };

  const allOff = assessHarnessHealth({ ...base, enabledModelCount: 0, registeredModelCount: 2 });
  ok(allOff.status === "unconfigured" && !allOff.ok, "two registered models, both off: still a hard stop");
  ok(/disabled/i.test(allOff.headline),
    `…but the headline says they are DISABLED, not absent — got "${allOff.headline}"`);
  ok(/all 2 models registered for this tenant are switched off/.test(allOff.detail),
    "…and the detail states how many rows exist, so the operator can match it against the list they are looking at");
  ok(/Nothing needs to be re-added/.test(allOff.detail),
    "…and tells them not to re-add anything");
  ok(allOff.actions[0].label === "Enable a model" && allOff.actions[0].href === "/ai-models",
    `…and the first action is to ENABLE one, not to configure one — got "${allOff.actions[0].label}"`);
  ok(/23 of 23 inferences in the last 24h failed/.test(allOff.detail),
    `…and the work already lost is reported as what was MEASURED — got "${allOff.detail}"`);

  // The count is `failed`, not `total`. These three differ only in how many of
  // the same 23 inferences failed, and the sentence used to be byte-identical
  // for all three — including for the case where every one of them succeeded.
  const sentences = [0, 4, 23].map((failed) =>
    assessHarnessHealth({ totalInferences24h: 23, failedInferences24h: failed, avgConfidence: 0, enabledModelCount: 0, registeredModelCount: 1 }).detail);
  ok(new Set(sentences).size === 3,
    "0, 4 and 23 failures out of 23 produce three different sentences, not one");
  ok(/4 of 23 inferences in the last 24h failed/.test(sentences[1]),
    `…the middle one counts the failures, not the total — got "${sentences[1]}"`);
  ok(!/23 inference.*had nowhere to go/.test(sentences[0]) && /all succeeded/.test(sentences[0]),
    `…and 23 successful inferences are never described as having had nowhere to go — got "${sentences[0]}"`);
  ok(/nothing is enabled to serve the next one/.test(sentences[2]),
    "…while a total failure says what will happen to the next request");
  const quiet = assessHarnessHealth({ totalInferences24h: 0, failedInferences24h: 0, avgConfidence: 0, enabledModelCount: 0, registeredModelCount: 1 });
  ok(!/inference/.test(quiet.detail),
    "a tenant that has asked nothing of the harness is not told about inferences that do not exist");

  const nothing = assessHarnessHealth({ ...base, enabledModelCount: 0, registeredModelCount: 0 });
  ok(/No AI model is registered/.test(nothing.headline),
    `zero rows reads as nothing registered — got "${nothing.headline}"`);
  ok(/no model configured at all/.test(nothing.detail) && /Add a model/.test(nothing.actions[0].label),
    "…and asks for one to be added");
  // The operator this came from HAD Ollama running. "Add a model" alone reads as
  // an accusation; the setting that finds an already-running runtime is the
  // actual way out, and the banner is where they are standing when they need it.
  ok(/OLLAMA_BASE_URL/.test(nothing.detail) && /LOCAL_AI_ENDPOINTS/.test(nothing.detail),
    `…and names the settings that point ExSIEM at a runtime it could not probe — got "${nothing.detail}"`);
  ok(/only probes this host's own ports/.test(nothing.detail),
    "…and says WHY it did not find one, rather than implying none was installed");
  ok(nothing.headline !== allOff.headline,
    "the two states do not share a sentence — they need opposite actions from the operator");

  const one = assessHarnessHealth({ ...base, enabledModelCount: 0, registeredModelCount: 1 });
  ok(/All 1 configured model is disabled/.test(one.headline) && one.actions[0].label === "Enable the model",
    `a single disabled model is described in the singular — got "${one.headline}"`);

  const unknown = assessHarnessHealth({ ...base, enabledModelCount: 0 });
  ok(unknown.status === "unconfigured" && /none enabled/.test(unknown.detail),
    "a caller that cannot count registrations still gets a correct, if vaguer, banner");

  // A non-zero count must not reach the unconfigured branch at all.
  const fine = assessHarnessHealth({ ...base, enabledModelCount: 1, registeredModelCount: 5 });
  ok(fine.status === "failing", "registeredModelCount never overrides the enabled count when something IS enabled");
}

// ── The same distinction, where a task is actually assigned ────────────────
// AI Task Assignments builds its model picker from `models.filter(m => m.isEnabled)`
// and its warning card from `models.length === 0`. A tenant whose models are all
// switched off therefore got NO warning and an EMPTY dropdown under the
// placeholder "Select a model…", with their models plainly listed one page over.
{
  const off = describeModelAvailability([{ isEnabled: false }, { isEnabled: false }]);
  ok(off.state === "all_disabled" && off.usable === 0 && off.registered === 2,
    "two disabled models: nothing is assignable, but two are registered");
  ok(/All 2 configured models are disabled/.test(off.headline),
    `…and the picker's empty state says so — got "${off.headline}"`);
  ok(/only needs switching on/.test(off.detail),
    "…and points at the switch rather than asking for a model to be configured");

  const empty = describeModelAvailability([]);
  ok(empty.state === "none_registered" && /no AI model is configured/i.test(empty.headline),
    `an empty list reads as nothing configured — got "${empty.headline}"`);
  ok(/OLLAMA_BASE_URL/.test(empty.detail),
    "…and names the setting that finds a runtime ExSIEM could not probe");
  ok(empty.headline !== off.headline,
    "the two empty pickers do not share a sentence — one needs a model, the other needs a toggle");

  const some = describeModelAvailability([{ isEnabled: false }, { isEnabled: true }]);
  ok(some.state === "ok" && some.usable === 1 && some.headline === "",
    "one enabled model out of two is not a warning state");
  // isEnabled may arrive null from a row that predates the column default.
  ok(describeModelAvailability([{ isEnabled: null }]).state === "all_disabled",
    "a null isEnabled counts as not usable, not as usable-by-default");
}

// ── The count itself, through the real route ────────────────────────────────
const haveDb = !!process.env.DATABASE_URL && !/@127\.0\.0\.1:1\//.test(process.env.DATABASE_URL);
if (!haveDb) {
  console.log("\n⚠️  SKIPPED the live-route half: no usable DATABASE_URL.");
  console.log("   Re-run with DATABASE_URL=postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem to exercise it.");
} else {
  const { db } = await import("../server/db");
  const { registerAiHarnessRoutes } = await import("../server/aiHarnessRoutes");
  const { aiModels, aiInferenceEvents, tenants } = await import("@shared/schema");
  const { eq, inArray } = await import("drizzle-orm");
  const { storage } = await import("../server/storage");

  const tenantId = randomUUID();
  const otherTenantId = randomUUID();
  const platformModelName = `gate-ollama-${randomUUID().slice(0, 8)}:1b`;
  const ownModelName = `gate-own-${randomUUID().slice(0, 8)}:1b`;

  // The route takes its middleware as arguments, so the real handler runs behind
  // stand-ins that do nothing but set the tenant — no session, no rbac, no rate
  // limiter, and no chance of testing the middleware instead of the handler.
  const app = express();
  let currentTenant = tenantId;
  const pass = (_req: any, _res: any, next: any) => next();
  const setTenant = (req: any, _res: any, next: any) => { req.tenantId = currentTenant; req.user = { claims: { sub: "gate" } }; next(); };
  registerAiHarnessRoutes(app, pass, setTenant, pass, pass);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const metrics = async () => (await fetch(`http://127.0.0.1:${port}/api/ai/harness/metrics`)).json() as any;

  try {
    await db.insert(tenants).values([
      { id: tenantId, name: `gate-${tenantId.slice(0, 8)}`, contactEmail: "gate@example.invalid" },
      { id: otherTenantId, name: `gate-${otherTenantId.slice(0, 8)}`, contactEmail: "gate@example.invalid" },
    ] as any);

    // This database is shared with other work, so every count below is a DELTA
    // against what was already there. The gate never flips a row it did not
    // insert — a sibling measuring discovery against this same database must not
    // see its models blink off because a test wanted a clean slate.
    const base = await metrics();
    ok(typeof base.enabledModelCount === "number" && typeof base.registeredModelCount === "number",
      "the metrics response carries both an enabled and a registered model count");
    const baseEnabled = base.enabledModelCount as number;
    const baseRegistered = base.registeredModelCount as number;

    // The operator's situation: a model auto-discovered at startup, which
    // server/index.ts registers PLATFORM-WIDE (tenantId NULL) on purpose, so that
    // every tenant can use the host's own runtime.
    await db.insert(aiModels).values({
      name: platformModelName, displayName: `Ollama: ${platformModelName}`,
      modelType: "ollama", endpoint: "http://127.0.0.1:11434/v1", tenantId: null, isEnabled: true,
    } as any);
    // …and 23 inferences that went nowhere.
    await db.insert(aiInferenceEvents).values(
      Array.from({ length: 23 }, () => ({ tenantId, taskType: "log_parse", selectedModel: platformModelName, valid: false })) as any,
    );

    const m1 = await metrics();
    ok(m1.totalInferences24h === 23,
      `the 24h counter reads from ai_inference_events, not a placeholder (got ${m1.totalInferences24h})`);
    ok(m1.enabledModelCount === baseEnabled + 1,
      `a platform-wide ENABLED model counts for this tenant, exactly as storage.getAiModels resolves it (${baseEnabled} → ${m1.enabledModelCount})`);
    ok(m1.registeredModelCount === baseRegistered + 1,
      `…and is counted as registered too (${baseRegistered} → ${m1.registeredModelCount})`);
    ok(m1.health?.status !== "unconfigured",
      `…so the harness is NOT reported as having nothing to route to (got "${m1.health?.headline}")`);

    // THE UNION, pinned explicitly: a tenant that registered nothing must count a
    // platform-wide row, because that is the set storage.getAiModels resolves and
    // therefore the set aiModelProvider.getModelsForTask routes from. This is the
    // assertion both independent reproductions of this defect come down to.
    currentTenant = otherTenantId;
    const other = await metrics();
    ok(other.enabledModelCount >= 1,
      `a tenant_id IS NULL model is counted as ENABLED for a tenant that never registered it (got ${other.enabledModelCount})`);
    ok(other.registeredModelCount >= 1,
      `…and as registered for it too (got ${other.registeredModelCount})`);
    ok(other.health?.status !== "unconfigured",
      `…so that tenant is not told the harness has nothing to route to (got "${other.health?.headline}")`);
    currentTenant = tenantId;

    // Switch that same model off: it must leave the enabled count and stay in the
    // registered one. Those two numbers moving independently is the whole point —
    // it is what lets the banner tell "nothing added" from "added and switched off".
    await db.update(aiModels).set({ isEnabled: false }).where(eq(aiModels.name, platformModelName));
    const m2 = await metrics();
    ok(m2.enabledModelCount === baseEnabled,
      `disabling it removes it from the enabled count (${m1.enabledModelCount} → ${m2.enabledModelCount})`);
    ok(m2.registeredModelCount === baseRegistered + 1,
      `…and leaves it in the registered count (${m2.registeredModelCount}), which is what the banner needs to say "disabled" rather than "absent"`);

    // A tenant-owned model counts too, and must not leak to another tenant.
    await db.insert(aiModels).values({
      name: ownModelName, displayName: ownModelName, modelType: "openai",
      endpoint: "https://api.openai.com/v1", tenantId, isEnabled: true,
    } as any);
    const m3 = await metrics();
    ok(m3.enabledModelCount === baseEnabled + 1 && m3.registeredModelCount === baseRegistered + 2,
      `a tenant-owned enabled model counts alongside the platform-wide one (${m3.enabledModelCount} enabled / ${m3.registeredModelCount} registered)`);

    currentTenant = otherTenantId;
    const m4 = await metrics();
    ok(m4.registeredModelCount === baseRegistered + 1,
      `another tenant sees the platform-wide row but NOT the first tenant's private one (${m4.registeredModelCount})`);
    ok(m4.totalInferences24h === 0,
      "…and none of the first tenant's 23 inferences");

    // The counts the route reports are the SAME set the router resolves. If these
    // two ever disagree again, the banner is lying about the harness once more.
    currentTenant = tenantId;
    const m5 = await metrics();
    const routerSet = await storage.getAiModels(tenantId);
    ok(m5.registeredModelCount === routerSet.length,
      `the registered count equals storage.getAiModels(tenant).length — the set aiModelProvider.getModelsForTask starts from (${m5.registeredModelCount} vs ${routerSet.length})`);
    ok(m5.enabledModelCount === routerSet.filter((x: any) => x.isEnabled).length,
      `…and the enabled count equals the enabled members of that same set (${m5.enabledModelCount})`);
  } finally {
    await db.delete(aiModels).where(inArray(aiModels.name, [platformModelName, ownModelName])).catch(() => {});
    await db.delete(tenants).where(inArray(tenants.id, [tenantId, otherTenantId])).catch(() => {});
    server.close();
  }
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Harness enabled-model count: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ The banner counts the models the router can actually use, and names the fault it found.");
process.exit(0);
