/**
 * Detection as code: a git repository of Sigma rules is the source of truth.
 *
 * WHAT WAS MISSING. A rule already exports as Sigma (sigmaExporter.ts), a
 * tenant's content already backs up to git (configGitBackup.ts), and Sigma
 * already imports — but import SKIPS a rule whose sigma id exists, so a rule
 * edited in the repository never reached the server again, and nothing ran a
 * rule's examples before it went live. The repository could hold rules; it
 * could not be where they are changed.
 *
 * WHAT THIS DOES. The repository's files go to plan(), which answers, per rule:
 *   create    — a sigma id this tenant does not have
 *   update    — it has it, and the repository's version differs (fields named)
 *   unchanged — it has it, identical
 *   retire    — a rule THIS repository created (ruleLogic.managedBy) that is no
 *               longer in it: disabled, never deleted (its alerts keep a rule)
 * and runs every rule's own test lines through the PRODUCTION evaluator
 * (ruleEvaluator.ts — the same compiled closure the engine and the editor's
 * Test button run), each raw line parsed exactly as ingest would:
 *
 *   x-exsiem-tests:
 *     match:   [ "<a raw log line this rule must match>", … ]
 *     nomatch: [ "<a raw log line it must not match>", … ]
 *
 * apply() executes the plan in one transaction, and refuses — changing nothing
 * — while any file fails to parse, any rule is refused, or any test fails. Each
 * write is recorded in the rule's version history with the repository as the
 * actor, so "who changed this rule" answers "the commit that changed its file".
 *
 * What a sync does not decide: whether an EXISTING rule is enabled. A SOC that
 * switched a noisy rule off keeps it off; enableNew applies to created rules.
 *
 * Tests are per event. A threshold or sequence rule's test says whether ONE
 * event counts toward it, which the response says next to that rule.
 */
import { and, eq, inArray, sql } from "drizzle-orm";
import { db } from "./db";
import { correlationRules } from "@shared/schema";
import { parseMultipleSigmaYaml, convertSigmaWithWarnings, isCorrelationDocument } from "./sigmaImporter";
import { unsupportedRuleRefusal, techniqueIdRefusal } from "./correlationRuleValidation";
import { compileRuleBody, entryFromRawLine, loadReferenceSetsIfUsed, matches, type RuleBody } from "./ruleEvaluator";
import { recordRuleVersion, type RuleVersionActor } from "./ruleVersioning";

export const MAX_SYNC_FILES = 2000;
export const MAX_SYNC_BYTES = 5 * 1024 * 1024;
const MAX_TEST_LINES_PER_RULE = 100;
const SOURCE_RE = /^[A-Za-z0-9._:/@-]{1,200}$/;

export interface SyncFile { path: string; yaml: string }
export interface SyncInput { source: string; files: SyncFile[]; enableNew?: boolean; retire?: boolean }

export interface TestCaseResult { expect: "match" | "nomatch"; line: string; matched: boolean; ok: boolean }
export interface PlanItem {
  key: string;
  sigmaId: string;
  title: string;
  path: string | null;
  action: "create" | "update" | "unchanged" | "retire";
  ruleId: string | null;
  changed: string[];
  warnings: string[];
  tests: TestCaseResult[];
  note: string | null;
}
export interface SyncPlan {
  source: string;
  items: PlanItem[];
  errors: string[];
  summary: { create: number; update: number; unchanged: number; retire: number; testsPassed: number; testsFailed: number; errors: number };
}

/** The fields a repository owns. Enablement and bookkeeping are the SOC's, not the file's. */
const OWNED = ["name", "description", "ruleType", "conditions", "timeWindowMinutes", "outputSeverity", "outputCategory", "alertTitle", "mitreTactics", "mitreTechniqueIds"] as const;
/** ruleLogic keys that are state, not definition. */
const VOLATILE_LOGIC = new Set(["managedBy", "provenance", "suppressedUntil"]);

function keyOf(sigmaId: string, ruleLogic: any): string {
  const v = ruleLogic?.sigmaVariant;
  return v && Number.isFinite(+v.index) ? `${sigmaId}#${+v.index}` : sigmaId;
}

function canonicalLogic(rl: any): any {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(rl ?? {}).sort()) if (!VOLATILE_LOGIC.has(k)) out[k] = rl[k];
  return out;
}

/**
 * Key order is not content: PostgreSQL's jsonb stores an object's keys in its
 * own order (a condition written {field, operator, value} reads back {field,
 * value, operator}), so a plain JSON.stringify comparison called every stored
 * rule changed and a re-run of an unchanged repository rewrote and re-versioned
 * all of them.
 */
function stable(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stable).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${stable((v as any)[k])}`).join(",")}}`;
  return JSON.stringify(v ?? null);
}
const same = (a: unknown, b: unknown) => stable(a ?? null) === stable(b ?? null);

function changedFields(live: any, next: any): string[] {
  const out: string[] = OWNED.filter((f) => !same(live[f], next[f]));
  if (!same(canonicalLogic(live.ruleLogic), canonicalLogic(next.ruleLogic))) out.push("ruleLogic");
  return out;
}

function bodyOf(rule: any, tenantId: string): RuleBody {
  return {
    id: null, name: rule.name ?? null, tenantId,
    conditions: rule.conditions, ruleLogic: rule.ruleLogic,
    timeWindowMinutes: rule.timeWindowMinutes ?? null,
    outputSeverity: rule.outputSeverity ?? null, outputCategory: rule.outputCategory ?? null,
  };
}

async function runTests(rule: any, tenantId: string, spec: any): Promise<{ results: TestCaseResult[]; error: string | null }> {
  if (spec === undefined || spec === null) return { results: [], error: null };
  if (typeof spec !== "object" || Array.isArray(spec)) return { results: [], error: "x-exsiem-tests must be a mapping with `match:` and/or `nomatch:` lists of raw log lines" };
  const lists: Array<["match" | "nomatch", unknown]> = [["match", spec.match], ["nomatch", spec.nomatch]];
  for (const [k, v] of lists) {
    if (v !== undefined && !(Array.isArray(v) && v.every((x) => typeof x === "string"))) return { results: [], error: `x-exsiem-tests.${k} must be a list of raw log lines (strings)` };
  }
  const cases = lists.flatMap(([expect, v]) => ((v as string[] | undefined) ?? []).map((line) => ({ expect, line })));
  if (cases.length > MAX_TEST_LINES_PER_RULE) return { results: [], error: `at most ${MAX_TEST_LINES_PER_RULE} test lines per rule (${cases.length})` };
  const body = bodyOf(rule, tenantId);
  let compiled;
  try { compiled = compileRuleBody(body); } catch (e: any) { return { results: [], error: `the rule cannot be evaluated: ${e?.message ?? String(e)}` }; }
  await loadReferenceSetsIfUsed(body);
  const now = new Date();
  const results = cases.map(({ expect, line }) => {
    const matched = matches(compiled, entryFromRawLine(line, tenantId, now));
    return { expect, line, matched, ok: expect === "match" ? matched : !matched };
  });
  return { results, error: null };
}

interface Desired { key: string; sigmaId: string; title: string; path: string; rule: any; warnings: string[]; tests: TestCaseResult[] }

/** Read the repository's files into the rules they define, with their test results. */
async function readRepository(tenantId: string, input: SyncInput, errors: string[]): Promise<Desired[]> {
  const desired: Desired[] = [];
  const seen = new Map<string, string>();
  for (const f of input.files) {
    let docs: any[];
    try { docs = parseMultipleSigmaYaml(f.yaml) as any[]; } catch (e: any) { errors.push(`${f.path}: not valid Sigma YAML — ${e?.message ?? String(e)}`); continue; }
    for (const doc of docs) {
      if (isCorrelationDocument(doc)) continue; // its count lives in the base rule's x-exsiem block
      const title = String(doc?.title ?? "(untitled)");
      if (typeof doc?.id !== "string" || !doc.id.trim()) { errors.push(`${f.path}: "${title}" has no \`id\` — a rule kept in git needs a stable id (a UUID) so a change updates it instead of adding a copy`); continue; }
      let converted;
      try { converted = convertSigmaWithWarnings(doc, tenantId, { isEnabled: input.enableNew === true }); } catch (e: any) { errors.push(`${f.path}: "${title}" — ${e?.message ?? String(e)}`); continue; }
      for (const rule of converted.rules) {
        const refusal = unsupportedRuleRefusal(rule.conditions, (rule.ruleLogic as any)?.groupBy, (rule.ruleLogic as any)?.uniqueField) ?? techniqueIdRefusal(rule.mitreTechniqueIds);
        if (refusal) { errors.push(`${f.path}: "${rule.name}" — ${String((refusal as any).message ?? (refusal as any).error ?? "refused by the rule validator")}`); continue; }
        const key = keyOf(doc.id, rule.ruleLogic);
        if (seen.has(key)) { errors.push(`${f.path}: id ${doc.id} is also defined in ${seen.get(key)} — each rule's id must be unique`); continue; }
        seen.set(key, f.path);
        const { results, error } = await runTests(rule, tenantId, doc["x-exsiem-tests"]);
        if (error) errors.push(`${f.path}: "${rule.name}" — ${error}`);
        desired.push({ key, sigmaId: doc.id, title: String(rule.name), path: f.path, rule, warnings: converted.warnings, tests: results });
      }
    }
  }
  return desired;
}

export function validateSyncInput(body: any): { input: SyncInput | null; error: string | null } {
  const source = String(body?.source ?? "");
  if (!SOURCE_RE.test(source)) return { input: null, error: "source must name the repository, e.g. github.com/acme/detections (letters, digits and . _ : / @ -)" };
  if (!Array.isArray(body?.files) || body.files.length === 0) return { input: null, error: "files must be a non-empty list of { path, yaml }" };
  if (body.files.length > MAX_SYNC_FILES) return { input: null, error: `at most ${MAX_SYNC_FILES} files per sync` };
  let bytes = 0;
  const files: SyncFile[] = [];
  for (const f of body.files) {
    if (typeof f?.path !== "string" || typeof f?.yaml !== "string" || !f.path) return { input: null, error: "each file needs a string path and a string yaml" };
    bytes += f.yaml.length;
    files.push({ path: f.path.slice(0, 300), yaml: f.yaml });
  }
  if (bytes > MAX_SYNC_BYTES) return { input: null, error: `the files total ${bytes} bytes; at most ${MAX_SYNC_BYTES}` };
  return { input: { source, files, enableNew: body.enableNew === true, retire: body.retire !== false }, error: null };
}

/** What a sync would do. Reads only. */
export async function planDetectionSync(tenantId: string, input: SyncInput): Promise<SyncPlan & { desired: Desired[]; live: Map<string, any> }> {
  const errors: string[] = [];
  const desired = await readRepository(tenantId, input, errors);
  const ids = [...new Set(desired.map((d) => d.sigmaId))];
  const liveRows = ids.length
    ? await db.select().from(correlationRules).where(and(eq(correlationRules.tenantId, tenantId), inArray(sql`${correlationRules.ruleLogic}->>'sigmaId'`, ids)))
    : [];
  const live = new Map<string, any>();
  for (const row of liveRows) live.set(keyOf(String((row.ruleLogic as any)?.sigmaId), row.ruleLogic), row);

  const items: PlanItem[] = desired.map((d) => {
    const row = live.get(d.key);
    const changed = row ? changedFields(row, d.rule) : [];
    const threshold = Number((d.rule.ruleLogic as any)?.threshold ?? 1);
    return {
      key: d.key, sigmaId: d.sigmaId, title: d.title, path: d.path,
      action: !row ? "create" : changed.length ? "update" : "unchanged",
      ruleId: row?.id ?? null, changed, warnings: d.warnings, tests: d.tests,
      note: threshold > 1 && d.tests.length ? `fires on ${threshold} matching events; a test says whether ONE event counts toward it` : null,
    };
  });

  if (input.retire !== false) {
    const wanted = new Set(desired.map((d) => d.key));
    const managed = await db.select().from(correlationRules).where(and(
      eq(correlationRules.tenantId, tenantId),
      sql`${correlationRules.ruleLogic}->>'managedBy' = ${input.source}`,
      eq(correlationRules.isEnabled, true),
    ));
    for (const row of managed) {
      const key = keyOf(String((row.ruleLogic as any)?.sigmaId), row.ruleLogic);
      if (wanted.has(key)) continue;
      items.push({ key, sigmaId: String((row.ruleLogic as any)?.sigmaId), title: row.name, path: null, action: "retire", ruleId: row.id, changed: ["isEnabled"], warnings: [], tests: [], note: "no longer in the repository: disabled, not deleted" });
    }
  }

  const tests = items.flatMap((i) => i.tests);
  return {
    source: input.source, items, errors, desired, live,
    summary: {
      create: items.filter((i) => i.action === "create").length,
      update: items.filter((i) => i.action === "update").length,
      unchanged: items.filter((i) => i.action === "unchanged").length,
      retire: items.filter((i) => i.action === "retire").length,
      testsPassed: tests.filter((t) => t.ok).length,
      testsFailed: tests.filter((t) => !t.ok).length,
      errors: errors.length,
    },
  };
}

/**
 * Carry out the plan, or nothing. Refused while there is any error or failing
 * test: a repository whose rule does not do what its own examples say does not
 * reach the engine.
 */
export async function applyDetectionSync(tenantId: string, input: SyncInput, actor: RuleVersionActor): Promise<{ applied: boolean; plan: SyncPlan; refused: string | null }> {
  const planned = await planDetectionSync(tenantId, input);
  const { desired: _d, live: _l, ...plan } = planned;
  if (plan.summary.errors > 0) return { applied: false, plan, refused: `${plan.summary.errors} error(s) in the repository; nothing was changed` };
  if (plan.summary.testsFailed > 0) return { applied: false, plan, refused: `${plan.summary.testsFailed} test line(s) failed; nothing was changed` };

  const byKey = new Map(planned.desired.map((d) => [d.key, d]));
  const versions: Array<Parameters<typeof recordRuleVersion>[0]> = [];
  const note = `detection sync from ${input.source}`;
  await db.transaction(async (tx: typeof db) => {
    for (const item of plan.items) {
      if (item.action === "create") {
        const d = byKey.get(item.key)!;
        const values = { ...d.rule, ruleLogic: { ...(d.rule.ruleLogic as any), managedBy: input.source } };
        const [row] = await tx.insert(correlationRules).values(values).returning();
        item.ruleId = row.id;
        versions.push({ tenantId, ruleId: row.id, rule: row as any, action: "created", actor, note });
      } else if (item.action === "update") {
        const d = byKey.get(item.key)!;
        const prev = planned.live.get(item.key);
        const set: Record<string, unknown> = { updatedAt: new Date() };
        for (const f of OWNED) set[f] = (d.rule as any)[f];
        // Keep what is state rather than definition (a suppression window, the
        // original provenance); take everything the file defines.
        const kept = Object.fromEntries(Object.entries(prev.ruleLogic ?? {}).filter(([k]) => VOLATILE_LOGIC.has(k)));
        set.ruleLogic = { ...(d.rule.ruleLogic as any), ...kept, managedBy: input.source };
        const [row] = await tx.update(correlationRules).set(set).where(and(eq(correlationRules.id, prev.id), eq(correlationRules.tenantId, tenantId))).returning();
        versions.push({ tenantId, ruleId: row.id, rule: row as any, previousRule: prev, action: "updated", actor, note: `${note}: ${item.changed.join(", ")}` });
      } else if (item.action === "retire") {
        const [prev] = await tx.select().from(correlationRules).where(and(eq(correlationRules.id, item.ruleId!), eq(correlationRules.tenantId, tenantId)));
        if (!prev) continue;
        const [row] = await tx.update(correlationRules).set({ isEnabled: false, updatedAt: new Date() }).where(eq(correlationRules.id, prev.id)).returning();
        versions.push({ tenantId, ruleId: row.id, rule: row as any, previousRule: prev, action: "disabled", actor, note: `${note}: removed from the repository` });
      }
    }
  });
  for (const v of versions) await recordRuleVersion(v);
  return { applied: true, plan, refused: null };
}
