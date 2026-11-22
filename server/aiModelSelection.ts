/**
 * Which model a tenant gets by DEFAULT — one rule, used by both places that
 * choose without being told.
 *
 * There were two rules. The fallback (no assignment for a task) preferred a
 * local runtime when EXSIEM_PREFER_LOCAL_AI is on, and required usable
 * credentials. The automatic seeding of task assignments sorted by priority and
 * name only. An assignment outranks the fallback, so on a tenant with a hosted
 * model at priority 1 and a local Ollama at priority 2, the first boot after
 * seeding moved every task from the local model to the hosted provider — the
 * destination of incident and log text changed with nobody deciding it
 * (security review of 2.1405.0, 2026-11-21, finding A1).
 *
 * Pure and database-free on purpose: the seeding's planner imports it and must
 * stay loadable in a job that has no database.
 */

/** Runtimes that run on infrastructure the operator controls. */
export const LOCAL_MODEL_TYPES = new Set([
  'local', 'ollama', 'vllm', 'llamafile', 'gguf',
  'transformers', 'onnx', 'tensorrt',
]);

export interface SelectableModel {
  id?: string | null;
  name?: string | null;
  modelType?: string | null;
  priority?: number | null;
  apiKey?: string | null;
  endpoint?: string | null;
}

/** A hosted model needs a key; a local one needs somewhere to call. */
export function hasUsableCredentials(m: SelectableModel): boolean {
  if (m.apiKey && m.apiKey.length > 0) return true;
  if (LOCAL_MODEL_TYPES.has(String(m.modelType ?? "")) && m.endpoint) return true;
  return false;
}

/** EXSIEM_PREFER_LOCAL_AI — on unless set to "false". */
export function preferLocalAi(env: Record<string, string | undefined> = process.env): boolean {
  return env.EXSIEM_PREFER_LOCAL_AI !== "false";
}

/**
 * The default order: local runtimes first when local is preferred, then by
 * priority (1 = best, unset = last), then by name so the order is the same on
 * every call. Returns a new array.
 */
export function orderModelsForDefault<T extends SelectableModel>(models: readonly T[], preferLocal: boolean = preferLocalAi()): T[] {
  return [...models].sort((a, b) => {
    if (preferLocal) {
      const aLocal = LOCAL_MODEL_TYPES.has(String(a.modelType ?? "")) ? 0 : 1;
      const bLocal = LOCAL_MODEL_TYPES.has(String(b.modelType ?? "")) ? 0 : 1;
      if (aLocal !== bLocal) return aLocal - bLocal;
    }
    return ((a.priority || 999) - (b.priority || 999)) ||
      String(a.name ?? a.id ?? "").localeCompare(String(b.name ?? b.id ?? ""));
  });
}
