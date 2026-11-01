/**
 * Rule evaluation routes: backtest (saved or unsaved) and the dry-run tester.
 *
 * Mounted on the /api/siem router by productionSiem.ts at the point the saved
 * backtest route used to be declared, so the route order the inventory records
 * is unchanged. Every route here answers with the production evaluator
 * (server/ruleEvaluator.ts): the page's "Test" and "Backtest" buttons and the
 * engine cannot disagree about what a rule matches, because they run one
 * compiled closure.
 *
 *   POST /correlation-rules/backtest      — an UNSAVED rule body + days
 *   POST /correlation-rules/test          — rule body + raw lines (or events)
 *   POST /correlation-rules/:id/backtest  — a saved rule + days
 */
import type { Router, Request, Response } from "express";
import { z } from "zod";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { enforceTenantIsolation, requestTenantId } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { createChildLogger } from "../logger";
import { backtestCorrelationRule, backtestRuleBody, backtestDays } from "../ruleBacktest";
import {
  type RuleBody, compileRuleBody, compileConditionChecks, matches, entryFromRawLine, flattenPayload, loadReferenceSetsIfUsed,
} from "../ruleEvaluator";

const log = createChildLogger("rule-eval");

const conditionSchema = z.object({
  field: z.string().max(200).optional(),
  operator: z.string().max(40).optional(),
  value: z.union([z.string().max(10_000), z.number(), z.null()]).optional(),
}).passthrough();

/** The editor's payload, or a stored row: enough to compile, nothing persisted. */
const ruleBodySchema = z.object({
  id: z.string().max(100).nullable().optional(),
  name: z.string().max(255).nullable().optional(),
  conditions: z.array(conditionSchema).max(100).optional(),
  ruleLogic: z.object({
    conditions: z.array(conditionSchema).max(100).optional(),
    timeWindow: z.number().min(1).max(86_400).optional(),
    threshold: z.number().min(1).optional(),
    groupBy: z.string().max(100).nullable().optional(),
    uniqueField: z.string().max(100).nullable().optional(),
  }).passthrough().optional(),
  timeWindowMinutes: z.number().min(1).max(86_400).nullable().optional(),
  timeWindow: z.number().min(1).max(86_400).optional(),
  outputSeverity: z.string().max(20).nullable().optional(),
  severity: z.string().max(20).optional(),
  outputCategory: z.string().max(100).nullable().optional(),
}).passthrough();

const MAX_TEST_LINES = 200;
const MAX_TEST_LINE_LEN = 16_384;

const testSchema = z.object({
  rule: ruleBodySchema,
  lines: z.array(z.string().max(MAX_TEST_LINE_LEN)).max(MAX_TEST_LINES).optional(),
  events: z.array(z.record(z.string(), z.unknown())).max(MAX_TEST_LINES).optional(),
});

/** The editor speaks `severity` / `timeWindow` (minutes); a stored row speaks the column names. */
function toRuleBody(raw: z.infer<typeof ruleBodySchema>, tenantId: string): RuleBody {
  const rl = (raw.ruleLogic ?? {}) as any;
  return {
    id: raw.id ?? null,
    name: raw.name ?? null,
    tenantId,
    conditions: raw.conditions,
    ruleLogic: raw.ruleLogic,
    timeWindowMinutes: raw.timeWindowMinutes ?? raw.timeWindow ?? rl.timeWindow ?? null,
    outputSeverity: raw.outputSeverity ?? raw.severity ?? null,
    outputCategory: raw.outputCategory ?? null,
  };
}

export function registerRuleEvaluationRoutes(router: Router): void {
  // POST /api/siem/correlation-rules/backtest — an unsaved rule body.
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.post("/correlation-rules/backtest", isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const parsed = ruleBodySchema.safeParse(req.body?.rule ?? req.body);
    if (!parsed.success) return res.status(400).json({ error: "Validation failed", details: parsed.error.issues });
    const body = toRuleBody(parsed.data, tenantId);
    try {
      compileRuleBody(body);
    } catch (err: any) {
      return res.status(400).json({ error: "Rule cannot be evaluated", message: err?.message ?? String(err) });
    }
    try {
      res.json(await backtestRuleBody(tenantId, body, backtestDays(req.body?.days)));
    } catch (err: any) {
      log.error(`unsaved-rule backtest failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Correlation rule backtest failed" });
    }
  }));

  // POST /api/siem/correlation-rules/test — dry run: what would the engine say
  // about these lines (parsed and normalised as ingest would) or these events?
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.post("/correlation-rules/test", isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const parsed = testSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Validation failed", details: parsed.error.issues });
    const body = toRuleBody(parsed.data.rule, tenantId);
    let compiled;
    try {
      compiled = compileRuleBody(body);
    } catch (err: any) {
      return res.status(400).json({ error: "Rule cannot be evaluated", message: err?.message ?? String(err) });
    }
    await loadReferenceSetsIfUsed(body);
    const checks = compileConditionChecks(body);
    const now = new Date();
    const lines = (parsed.data.lines ?? []).map((l) => l.trim()).filter(Boolean);
    const entries: Array<{ line: string | null; entry: any }> = [
      ...lines.map((line) => ({ line, entry: entryFromRawLine(line, tenantId, now) })),
      // An event object is taken as the stored row it claims to be (own fields
      // only): the gate feeds the backtest's rows back through this path.
      ...(parsed.data.events ?? []).map((ev) => ({ line: null, entry: { ...ev, tenantId } })),
    ];
    const results = entries.map(({ line, entry }) => ({
      line,
      matched: matches(compiled, entry),
      conditions: checks.map((check) => check(entry)),
      parsed: line === null ? null : {
        parserUsed: entry.parserUsed ?? null,
        columns: {
          source: entry.source, level: entry.level, category: entry.category, message: entry.message,
          sourceIp: entry.sourceIp, destinationIp: entry.destinationIp, port: entry.port,
          protocol: entry.protocol, action: entry.action, user: entry.user,
        },
        normalized: flattenPayload(entry.normalizedPayload),
      },
    }));
    res.json({
      rule: { name: compiled.name, threshold: compiled.threshold, timeWindowMinutes: Math.round(compiled.timeWindowMs / 60000), groupBy: compiled.groupByField, uniqueField: compiled.uniqueField ?? null },
      results,
      matched: results.filter((r) => r.matched).length,
      note: compiled.threshold > 1
        ? `This rule fires only when ${compiled.threshold} matching events${compiled.groupByField ? ` share one ${compiled.groupByField}` : ""} inside ${Math.round(compiled.timeWindowMs / 60000)} minute(s); a MATCH here is one event counting toward that.`
        : null,
    });
  }));

  // POST /api/siem/correlation-rules/:id/backtest — a saved rule against historical logs.
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  router.post("/correlation-rules/:id/backtest", isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
      // Shared with /api/correlation-rules/:id/backtest (server/ruleBacktest.ts).
      const result = await backtestCorrelationRule(tenantId, req.params.id, backtestDays(req.body?.days));
      if (!result) return res.status(404).json({ error: "Correlation rule not found" });
      res.json(result);
    } catch (error: any) {
      if (/conditions must be a non-empty array/.test(String(error?.message))) {
        return res.status(400).json({ error: "Rule cannot be evaluated", message: error.message });
      }
      log.error(`Error running correlation rule backtest: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Correlation rule backtest failed" });
    }
  }));
}
