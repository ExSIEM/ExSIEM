/**
 * Register a model that was just pulled, and prove it.
 *
 * This used to be three calls chained inside the progress GET, behind a flag
 * that was set BEFORE they ran: a discovery error was logged, the flag stayed
 * set, later polls skipped the retry, and the console announced "registered and
 * ready" whatever had happened (security review 2026-11-21, A7).
 *
 * Here it is one step of the install job itself, and it resolves only when the
 * tenant's row for exactly this model has been read back from the database.
 * Anything short of that throws, and the job ends `downloaded`, not `done`.
 */
import { and, eq, inArray } from "drizzle-orm";
import { aiModels } from "@shared/schema";
import { db } from "./db";
import { autoDiscoverAndRegisterOllama } from "./ollamaDiscovery";
import { ensureDefaultTaskAssignments } from "./aiTaskDefaults";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-model-registration");

export interface RegistrationSteps {
  discover: (tenantId: string) => Promise<{ found: boolean }>;
  /** True when the tenant has an Ollama row named exactly one of `names`. */
  rowExists: (tenantId: string, names: string[]) => Promise<boolean>;
  seedTaskDefaults: (tenantId: string) => Promise<{ failed: number; error?: string }>;
}

const realSteps: RegistrationSteps = {
  discover: (tenantId) => autoDiscoverAndRegisterOllama(tenantId),
  rowExists: async (tenantId, names) => {
    const rows = await db.select({ id: aiModels.id }).from(aiModels)
      .where(and(eq(aiModels.tenantId, tenantId), eq(aiModels.modelType, "ollama"), inArray(aiModels.name, names)))
      .limit(1);
    return rows.length > 0;
  },
  seedTaskDefaults: (tenantId) => ensureDefaultTaskAssignments(tenantId),
};

export async function registerPulledModel(tenantId: string, tag: string, steps: RegistrationSteps = realSteps): Promise<void> {
  const found = await steps.discover(tenantId);
  if (!found.found) throw new Error("Ollama could not be reached to register the model.");
  const names = [...new Set([tag, tag.includes(":") ? tag : `${tag}:latest`])];
  if (!(await steps.rowExists(tenantId, names))) {
    throw new Error(`Ollama was reached, but no model entry for ${tag} exists for this tenant afterwards.`);
  }
  // The model is registered. Pointing unassigned AI tasks at it is a
  // convenience on top; if that fails the model is still usable and
  // assignable by hand, so it is reported and does not undo the registration.
  try {
    const seeded = await steps.seedTaskDefaults(tenantId);
    if (seeded.failed > 0) log.warn("Model registered, but default task assignments were not all created", { tenantId, tag, failed: seeded.failed, error: seeded.error });
  } catch (e: any) {
    log.warn("Model registered, but default task assignments could not be created", { tenantId, tag, error: e?.message ?? String(e) });
  }
}
