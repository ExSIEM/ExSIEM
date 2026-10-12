// INTEGRATION REQUIRED - Add to server/index.ts:
// import { registerThreatHuntingRoutes } from "./threatHuntingRoutes";
// registerThreatHuntingRoutes(app);

import { sql, and, eq, or, desc, ilike, gte, lte, inArray } from "drizzle-orm";
import {
  pgTable, text, varchar, timestamp, jsonb, integer, boolean, real, index,
} from "drizzle-orm/pg-core";
import { randomUUID } from "crypto";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, aiSearchLimiter } from "./security";
import { isSafeRegex } from "./customParserEngine";
import { db } from "./db";
import { escapeLike } from "./storage";
import { executeExQL } from "./exqlEngine";
import { tenants, users, offenses, securityLogs } from "@shared/schema";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";
import { requireAnalyst } from "./rbac";
import { creditAnalystAction } from "./socGamificationRoutes";
import { aiModelProvider } from "./aiModelProvider";

const log = createChildLogger("threat-hunting");

// ── Schema ────────────────────────────────────────────────────────────────────

export const threatHunts = pgTable("threat_hunts", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  title: text("title").notNull(),
  hypothesis: text("hypothesis").notNull().default(""),
  status: text("status", {
    enum: ["draft", "active", "evidence_gathering", "analyzing", "concluded", "false_positive"],
  }).notNull().default("draft"),
  priority: text("priority", {
    enum: ["critical", "high", "medium", "low"],
  }).notNull().default("medium"),
  huntType: text("hunt_type", {
    enum: ["hypothesis", "ioc_sweep", "ttp_hunt", "anomaly_hunt", "scheduled"],
  }).notNull().default("hypothesis"),
  assignedTo: varchar("assigned_to").references(() => users.id),
  targetScope: jsonb("target_scope").notNull().default({}),
  queries: jsonb("queries").notNull().default([]),
  evidenceItems: jsonb("evidence_items").notNull().default([]),
  aiAnalysis: text("ai_analysis"),
  conclusion: text("conclusion"),
  severity: text("severity"),
  isTruePositive: boolean("is_true_positive"),
  mitreMapping: jsonb("mitre_mapping").notNull().default([]),
  relatedOffenseId: varchar("related_offense_id").references(() => offenses.id),
  tags: jsonb("tags").notNull().default([]),
  startedAt: timestamp("started_at"),
  concludedAt: timestamp("concluded_at"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_threat_hunts_tenant").on(table.tenantId),
  index("idx_threat_hunts_status").on(table.status),
  index("idx_threat_hunts_priority").on(table.priority),
  index("idx_threat_hunts_assigned").on(table.assignedTo),
]);

export type ThreatHunt = typeof threatHunts.$inferSelect;

// status/priority/huntType are Drizzle enums (compile-time only, no DB CHECK), so
// the create/update handlers must whitelist them at runtime — an off-enum value
// from the body otherwise persists and corrupts the status-index queries,
// dashboard filters, and MTTR math. Sibling route files already do this.
const HUNT_STATUS = new Set(["draft", "active", "evidence_gathering", "analyzing", "concluded", "false_positive"]);
const HUNT_PRIORITY = new Set(["critical", "high", "medium", "low"]);
const HUNT_TYPE = new Set(["hypothesis", "ioc_sweep", "ttp_hunt", "anomaly_hunt", "scheduled"]);

// ── DB Initialization ─────────────────────────────────────────────────────────

async function ensureTableExists() {
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS threat_hunts (
        id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
        title text NOT NULL,
        hypothesis text NOT NULL DEFAULT '',
        status text NOT NULL DEFAULT 'draft',
        priority text NOT NULL DEFAULT 'medium',
        hunt_type text NOT NULL DEFAULT 'hypothesis',
        assigned_to varchar REFERENCES users(id),
        target_scope jsonb NOT NULL DEFAULT '{}',
        queries jsonb NOT NULL DEFAULT '[]',
        evidence_items jsonb NOT NULL DEFAULT '[]',
        ai_analysis text,
        conclusion text,
        severity text,
        is_true_positive boolean,
        mitre_mapping jsonb NOT NULL DEFAULT '[]',
        related_offense_id varchar,
        tags jsonb NOT NULL DEFAULT '[]',
        started_at timestamp,
        concluded_at timestamp,
        created_at timestamp DEFAULT now(),
        updated_at timestamp DEFAULT now()
      )
    `);
    // A `pgTable` declared HERE rather than in shared/schema.ts is invisible to
    // `drizzle-kit push`, which only reads shared/schema.ts. Its `index(...)`
    // clauses are therefore decorative: nothing ever applies them, and the
    // declaration reads as a promise the database never made. Measured across
    // server/*.ts, 21 of 50 such indexes did not exist in a live database.
    // Created explicitly here, in the same DDL that creates the table.
    for (const ddl of [
      `CREATE INDEX IF NOT EXISTS idx_threat_hunts_tenant ON threat_hunts(tenant_id)`,
      `CREATE INDEX IF NOT EXISTS idx_threat_hunts_status ON threat_hunts(status)`,
      `CREATE INDEX IF NOT EXISTS idx_threat_hunts_priority ON threat_hunts(priority)`,
      `CREATE INDEX IF NOT EXISTS idx_threat_hunts_assigned ON threat_hunts(assigned_to)`,
    ]) {
      await db.execute(sql.raw(ddl)).catch(() => {});
    }
  } catch (err) {
    const _e = err as any;
    log.error(`Failed to ensure threat_hunts table: ${_e?.message ?? String(err)}${_e?.cause?.message ? ` | cause: ${_e.cause.message}` : ''}`, { stack: _e?.stack });
  }
}

// ── Helper: AI Analysis ───────────────────────────────────────────────────────

/**
 * The analysis text and WHO wrote it. The route used to return the text alone,
 * so a rule-based fallback (no model assigned, over budget, provider down) was
 * distinguishable only by its own heading; and the model call named no user,
 * so per-user model restrictions never applied here (2026-10-12).
 */
async function generateAiAnalysis(hunt: ThreatHunt, userId?: string | null): Promise<{ analysis: string; analysisSource: "model" | "rule-based"; fallbackReason: string | null }> {
  let fallbackReason: string | null = "no model answered (none assigned to threat analysis, over the monthly budget, or denied for this user)";
  const evidence = (hunt.evidenceItems as any[]) ?? [];
  const queries = (hunt.queries as any[]) ?? [];
  const hypothesis = hunt.hypothesis;

  // Use the model-phasing layer (aiModelProvider) so hunt analysis respects the
  // tenant's configured model — DB-registered or env, cloud or local/Ollama —
  // plus per-task assignment, ACLs and small-first escalation. Falls back to the
  // rule-based summary below if no model is available or the call fails.

  const prompt = `You are a threat hunting analyst. Analyze the following hunt evidence and provide a structured security assessment.

Hypothesis: ${hypothesis}

Hunt Type: ${hunt.huntType}
Priority: ${hunt.priority}

Evidence Items (${evidence.length} total):
${evidence.slice(0, 20).map((e: any, i: number) => `${i + 1}. [Relevance: ${e.relevance}/10] ${e.summary}`).join("\n")}

Queries Executed (${queries.length} total):
${queries.slice(0, 10).map((q: any, i: number) => `${i + 1}. ${q.description || q.query} — ${q.results?.length ?? 0} results`).join("\n")}

Provide:
1. Summary of findings (2-3 sentences)
2. Assessment of the hypothesis (supported/unsupported/partial)
3. Key indicators observed
4. MITRE ATT&CK techniques observed (if any)
5. Recommended next steps
6. Verdict: True Positive, False Positive, or Needs More Investigation`;

  try {
    const ai = await aiModelProvider.chat(
      [
        { role: "system", content: "You are a threat hunting analyst. Produce a concise, structured security assessment." },
        { role: "user", content: prompt },
      ],
      { tenantId: (hunt as any).tenantId ?? null, userId, taskType: "threat_analysis_high", temperature: 0.2, maxTokens: 1024 },
    );
    if (ai?.content) return { analysis: ai.content, analysisSource: "model", fallbackReason: null };
  } catch (err) {
    fallbackReason = `model call failed: ${(err as any)?.message ?? String(err)}`;
    log.warn(`AI hunt analysis failed, falling back to rule-based: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
  }

  // Rule-based fallback — single pass over evidence for both
  // highRelevanceCount and the sum that drives avgRelevance, instead of
  // a filter().length + a separate reduce() over the same array.
  const totalEvidence = evidence.length;
  let highRelevanceCount = 0;
  let relevanceSum = 0;
  for (const e of evidence as any[]) {
    if (e.relevance >= 7) highRelevanceCount++;
    relevanceSum += e.relevance ?? 5;
  }
  const avgRelevance = totalEvidence > 0
    ? (relevanceSum / totalEvidence).toFixed(1)
    : "N/A";
  const queryHits = queries.reduce((sum: number, q: any) => sum + (q.results?.length ?? 0), 0);

  let verdict = "Needs More Investigation";
  if (totalEvidence >= 5 && highRelevanceCount >= 3 && queryHits > 0) {
    verdict = "Likely True Positive — sufficient corroborating evidence";
  } else if (totalEvidence < 2 && queryHits === 0) {
    verdict = "Likely False Positive — insufficient evidence to support hypothesis";
  }

  return { analysisSource: "rule-based", fallbackReason, analysis: `## Threat Hunt Analysis (Rule-Based)

**Hypothesis Assessment:** ${hypothesis}

**Evidence Summary:**
- Total evidence items collected: ${totalEvidence}
- High-relevance items (7+/10): ${highRelevanceCount}
- Average relevance score: ${avgRelevance}/10
- Total query result rows: ${queryHits}

**Query Coverage:**
- ${queries.length} queries executed across the hunt
- ${queries.filter((q: any) => (q.results?.length ?? 0) > 0).length} queries returned results

**Key Observations:**
${evidence.slice(0, 5).map((e: any) => `- ${e.summary}`).join("\n") || "- No evidence items recorded yet"}

**Verdict:** ${verdict}

**Recommended Next Steps:**
${totalEvidence < 3
  ? "- Expand query scope to gather more data\n- Check additional log sources\n- Review time range for the hunt"
  : highRelevanceCount >= 3
  ? "- Escalate to offense creation\n- Isolate affected assets\n- Notify SOC team for containment"
  : "- Continue evidence gathering\n- Cross-reference with threat intelligence\n- Widen the investigation scope"}` };
}

// ── Execute Hunt Query ────────────────────────────────────────────────────────

/** Rows a hunt query keeps. The response says when this cap was hit. */
export const HUNT_QUERY_ROW_CAP = 50;

/**
 * The scope a hunt was given — its time window and the sources it targets —
 * as bounds every one of its queries must honour. The scope used to be stored
 * and displayed and never applied: a hunt scoped to last March over two
 * firewalls searched every row the tenant had, so its evidence was drawn from
 * outside the window the hypothesis named. Bare or unparseable values are no
 * bound at all (never a silent empty result).
 */
export interface HuntScope { start?: Date; end?: Date; sources?: string[] }
export function huntScopeOf(targetScope: unknown): HuntScope {
  const ts: any = targetScope && typeof targetScope === "object" ? targetScope : {};
  const at = (v: unknown): Date | undefined => {
    if (typeof v !== "string" || !v.trim()) return undefined;
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? undefined : d;
  };
  const sources = Array.isArray(ts.sources)
    ? ts.sources.filter((x: unknown): x is string => typeof x === "string" && x.trim().length > 0).map((x: string) => x.trim())
    : [];
  return { start: at(ts.timeRange?.start), end: at(ts.timeRange?.end), sources: sources.length ? Array.from(new Set(sources)) : undefined };
}

/**
 * The window as ExQL clauses, spliced into the search head (before any pipe)
 * so aggregation pipes see only in-scope rows. Whole seconds: the engine's
 * after/before grammar stops at the seconds, and a trailing `.123Z` would be
 * read as a free-text term that matches nothing (measured — the whole query
 * returned zero rows).
 */
export function huntScopeInstant(d: Date): string { return d.toISOString().replace(/\.\d{3}Z$/, "Z"); }
export function withHuntScope(query: string, scope: HuntScope): string {
  const clauses: string[] = [];
  if (scope.start) clauses.push(`after ${huntScopeInstant(scope.start)}`);
  if (scope.end) clauses.push(`before ${huntScopeInstant(scope.end)}`);
  if (!clauses.length) return query;
  const pipe = query.indexOf("|");
  const head = (pipe === -1 ? query : query.slice(0, pipe)).trim();
  const rest = pipe === -1 ? "" : " " + query.slice(pipe).trim();
  return `${head} ${clauses.join(" ")}${rest}`.trim();
}

async function executeHuntQuery(
  tenantId: string,
  query: string,
  queryType: "exql" | "regex" | "ioc",
  scope: HuntScope = {},
): Promise<{ rows: any[]; error?: string }> {
  // A refused ExQL query (the engine returns { success:false, error } rather
  // than throwing) and a thrown execution error both come back AS an error,
  // never as an empty row list: the route used to store `[]` as resultCount 0,
  // which read as "nothing matched" when nothing had run.
  try {
    const limit = HUNT_QUERY_ROW_CAP;
    // The scope, as predicates. Every path below carries them.
    const scoped = [
      ...(scope.start ? [gte(securityLogs.timestamp, scope.start)] : []),
      ...(scope.end ? [lte(securityLogs.timestamp, scope.end)] : []),
      ...(scope.sources ? [inArray(securityLogs.source, scope.sources)] : []),
    ];

    if (queryType === "exql") {
      // ExQL means ExQL. This path was `ILIKE %query%` over the message — the
      // page's own placeholder, `category:malware AND sourceIp:10.0.0.0/8`,
      // matched nothing because no message contains that text. The window goes
      // into the search head; the source scope is applied to the rows that
      // carry one (an aggregation's rows do not, and are left as the engine
      // returned them).
      const result = await executeExQL(withHuntScope(query, scope), tenantId);
      if (!result.success) {
        log.warn(`Hunt ExQL query refused: ${result.error ?? "unknown"}`, { query: query.slice(0, 200) });
        return { rows: [], error: result.error || "The query could not be executed." };
      }
      const rows = Array.isArray(result.rows) ? result.rows : [];
      const inScope = scope.sources
        ? rows.filter((r: any) => !(r && typeof r === "object" && "source" in r) || scope.sources!.includes(String(r.source)))
        : rows;
      return { rows: inScope.slice(0, limit) };
    }

    if (queryType === "ioc") {
      // Match the IOC in message OR source_ip. The source_ip predicate was
      // missing, so an IP IOC stored only in the source_ip column (message text
      // not literally containing it) returned 0 results — a false negative on
      // the platform's core IOC-sweep function.
      const rows = await db
        .select()
        .from(securityLogs)
        .where(
          and(
            eq(securityLogs.tenantId, tenantId),
            ...scoped,
            or(
              // escapeLike: an IOC/keyword can contain LIKE metacharacters — most
              // critically `\` in a Windows path (`C:\Users\Public\evil.exe`), which
              // Postgres ILIKE treats as its escape char, collapsing the path so the
              // sweep returns 0 rows (a false negative on the core IOC-sweep) — and
              // `_`/`%` over-match. Every other ILIKE call site escapes; this one didn't.
              ilike(securityLogs.message, `%${escapeLike(query)}%`),
              ilike(securityLogs.sourceIp, `%${escapeLike(query)}%`),
            ),
          )
        )
        .orderBy(desc(securityLogs.timestamp))
        .limit(limit);
      return { rows };
    }

    if (queryType === "regex") {
      if (!isSafeRegex(query)) {
        log.warn("Unsafe regex pattern rejected in threat hunt query", { query: query.slice(0, 100) });
        return { rows: [], error: "Unsafe regex pattern refused" };
      }
      // Use PostgreSQL regex
      const rows = await db.execute(
        sql`SELECT id, timestamp, source, level, message, source_ip, category, threat_score
            FROM security_logs
            WHERE tenant_id = ${tenantId}
              AND message ~* ${query}
              ${scope.start ? sql`AND timestamp >= ${scope.start}` : sql``}
              ${scope.end ? sql`AND timestamp <= ${scope.end}` : sql``}
              ${scope.sources ? sql`AND ${inArray(securityLogs.source, scope.sources)}` : sql``}
            ORDER BY timestamp DESC
            LIMIT ${limit}`
      );
      return { rows: rows.rows as any[] };
    }

    // Keyword search (an unknown query type lands here, as before)
    const rows = await db
      .select()
      .from(securityLogs)
      .where(
        and(
          eq(securityLogs.tenantId, tenantId),
          ...scoped,
          // escapeLike — see the IOC path above (LIKE metachars incl. `\` in paths).
          ilike(securityLogs.message, `%${escapeLike(query)}%`),
        )
      )
      .orderBy(desc(securityLogs.timestamp))
      .limit(limit);

    return { rows };
  } catch (err) {
    log.warn(`Hunt query execution failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
    return { rows: [], error: (err as any)?.message ?? "Query execution failed" };
  }
}

// ── Route Registration ────────────────────────────────────────────────────────

export function registerThreatHuntingRoutes(app: any) {
  // Ensure table exists on startup (only worker 1 to avoid DDL races)
  if (workerId() <= 1) {
    ensureTableExists().catch((err) => log.warn(`threat_hunts table init deferred to worker 1: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack }));
  }

  // GET /api/threat-hunts
  // Estate-wide hunt figures. The list below caps at 200 (updatedAt DESC), and
  // the console folded its three tiles over that array: "Total" topped out at
  // 200, and the true-positive rate and average duration were computed from
  // only the 200 most recently touched hunts — a programme with more history
  // than that measured its own effectiveness against a moving window.
  app.get("/api/threat-hunts/stats", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const result: any = await db.execute(sql`
        SELECT
          COUNT(*)::int AS total,
          COUNT(*) FILTER (
            WHERE is_true_positive = true
              AND concluded_at IS NOT NULL
              AND concluded_at > NOW() - interval '30 days'
          )::int AS true_positives_30d,
          COALESCE(ROUND(AVG(
            EXTRACT(EPOCH FROM (concluded_at - started_at)) / 3600.0
          ) FILTER (WHERE started_at IS NOT NULL AND concluded_at IS NOT NULL)), 0)::int AS avg_duration_hours
        FROM threat_hunts
        WHERE tenant_id = ${tenantId}
      `);
      const r = ((result as any).rows ?? result)[0] ?? {};
      return res.json({
        total: Number(r.total) || 0,
        truePositives30d: Number(r.true_positives_30d) || 0,
        avgDurationHours: Number(r.avg_duration_hours) || 0,
      });
    } catch (err) {
      log.error(`GET /api/threat-hunts/stats failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to fetch threat hunt stats" });
    }
  });

  app.get("/api/threat-hunts", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { status, priority, assignedTo } = req.query;

      const conditions: any[] = [eq(threatHunts.tenantId, tenantId)];
      if (status && status !== "all") conditions.push(eq(threatHunts.status, status as any));
      if (priority) conditions.push(eq(threatHunts.priority, priority as any));
      if (assignedTo) conditions.push(eq(threatHunts.assignedTo, assignedTo as any));

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(...conditions))
        .orderBy(desc(threatHunts.updatedAt))
        .limit(200);

      return res.json(rows);
    } catch (err) {
      log.error(`GET /api/threat-hunts failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to fetch threat hunts" });
    }
  });

  // POST /api/threat-hunts
  app.post("/api/threat-hunts", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { title, hypothesis, huntType, priority, assignedTo, tags } = req.body;

      if (!title) return res.status(400).json({ error: "title is required" });
      if (huntType != null && !HUNT_TYPE.has(huntType)) return res.status(400).json({ error: "Invalid huntType" });
      if (priority != null && !HUNT_PRIORITY.has(priority)) return res.status(400).json({ error: "Invalid priority" });

      const newHunt: typeof threatHunts.$inferInsert = {
        id: randomUUID(),
        tenantId,
        title,
        hypothesis: hypothesis ?? "",
        huntType: huntType ?? "hypothesis",
        priority: priority ?? "medium",
        assignedTo: assignedTo ?? userId,
        status: "draft",
        tags: tags ?? [],
        targetScope: {},
        queries: [],
        evidenceItems: [],
        mitreMapping: [],
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      await db.insert(threatHunts).values(newHunt);
      const created = await db
        .select()
        .from(threatHunts)
        .where(eq(threatHunts.id, newHunt.id!))
        .limit(1);

      return res.status(201).json(created[0]);
    } catch (err) {
      log.error(`POST /api/threat-hunts failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to create threat hunt" });
    }
  });

  // GET /api/threat-hunts/:id
  app.get("/api/threat-hunts/:id", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });
      return res.json(rows[0]);
    } catch (err) {
      log.error(`GET /api/threat-hunts/:id failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to fetch threat hunt" });
    }
  });

  // PATCH /api/threat-hunts/:id
  app.patch("/api/threat-hunts/:id", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      // Whitelist the enum-typed fields (no DB CHECK backs the Drizzle enums), so
      // a bad body value can't persist an off-enum status/priority/huntType that
      // corrupts status-index queries, filters and MTTR math.
      const b = req.body ?? {};
      if (b.status !== undefined && !HUNT_STATUS.has(b.status)) return res.status(400).json({ error: "Invalid status" });
      if (b.priority !== undefined && !HUNT_PRIORITY.has(b.priority)) return res.status(400).json({ error: "Invalid priority" });
      if (b.huntType !== undefined && !HUNT_TYPE.has(b.huntType)) return res.status(400).json({ error: "Invalid huntType" });
      // severity is intentionally free-text (no enum), so it's left unvalidated.

      const allowed = ["title", "hypothesis", "status", "priority", "huntType", "assignedTo",
        "targetScope", "conclusion", "severity", "mitreMapping", "tags", "aiAnalysis"];
      const updates: any = {};
      for (const key of allowed) {
        if (req.body[key] !== undefined) updates[key] = req.body[key];
      }
      updates.updatedAt = new Date();

      // If activating, set startedAt
      if (updates.status === "active") updates.startedAt = new Date();

      await db
        .update(threatHunts)
        .set(updates)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      // Scope the read-back by tenant too — otherwise PATCHing another tenant's
      // id (the UPDATE matches 0 rows) still returns their full record here.
      const updated = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!updated[0]) return res.status(404).json({ error: "Threat hunt not found" });
      return res.json(updated[0]);
    } catch (err) {
      log.error(`PATCH /api/threat-hunts/:id failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to update threat hunt" });
    }
  });

  // DELETE /api/threat-hunts/:id
  app.delete("/api/threat-hunts/:id", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      // Return 404 when the id isn't in the caller's tenant (or doesn't exist),
      // matching GET/PATCH /api/threat-hunts/:id and every sibling DELETE. The
      // delete is already tenant-scoped (no cross-tenant deletion is possible),
      // but the old unconditional 204 falsely reported "deleted" for a hunt the
      // caller can't see, where the read/update paths return 404.
      const deleted = await db
        .delete(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .returning({ id: threatHunts.id });
      if (!deleted.length) return res.status(404).json({ error: "Threat hunt not found" });

      return res.status(204).send();
    } catch (err) {
      log.error(`DELETE /api/threat-hunts/:id failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to delete threat hunt" });
    }
  });

  // POST /api/threat-hunts/:id/queries — add and execute
  app.post("/api/threat-hunts/:id/queries", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;
      const { query, queryType, description } = req.body;

      if (!query) return res.status(400).json({ error: "query is required" });

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });

      const hunt = rows[0];
      const { rows: results, error } = await executeHuntQuery(tenantId, query, queryType ?? "exql", huntScopeOf(hunt.targetScope));

      const newQuery = {
        id: randomUUID(),
        query,
        queryType: queryType ?? "exql",
        description: description ?? "",
        results: results.slice(0, HUNT_QUERY_ROW_CAP),
        executedAt: new Date().toISOString(),
        resultCount: results.length,
        // The count above is the cap, not the population, once the cap is hit.
        capped: results.length >= HUNT_QUERY_ROW_CAP,
        // A refused query is stored WITH its refusal, so the record never reads
        // as "0 results" for a query that did not run.
        ...(error ? { error } : {}),
      };

      const existingQueries = (hunt.queries as any[]) ?? [];
      const updatedQueries = [...existingQueries, newQuery];

      await db
        .update(threatHunts)
        .set({ queries: updatedQueries, updatedAt: new Date() })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      return res.json(newQuery);
    } catch (err) {
      log.error(`POST /api/threat-hunts/:id/queries failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to execute query" });
    }
  });

  // GET /api/threat-hunts/:id/queries
  app.get("/api/threat-hunts/:id/queries", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });
      return res.json(rows[0].queries ?? []);
    } catch (err: any) {
      log.error(`GET /api/threat-hunts/:id/queries failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Failed to fetch queries" });
    }
  });

  // POST /api/threat-hunts/:id/evidence
  app.post("/api/threat-hunts/:id/evidence", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { id } = req.params;
      const { logId, summary, relevance } = req.body;

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });

      const hunt = rows[0];
      const newEvidence = {
        id: randomUUID(),
        logId: logId ?? null,
        summary: summary ?? "Evidence item",
        relevance: Math.min(10, Math.max(1, relevance ?? 5)),
        addedAt: new Date().toISOString(),
        addedBy: userId,
      };

      const existingEvidence = (hunt.evidenceItems as any[]) ?? [];
      const updatedEvidence = [...existingEvidence, newEvidence];

      await db
        .update(threatHunts)
        .set({ evidenceItems: updatedEvidence, updatedAt: new Date() })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      return res.status(201).json(newEvidence);
    } catch (err) {
      log.error(`POST /api/threat-hunts/:id/evidence failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to add evidence" });
    }
  });

  // PATCH /api/threat-hunts/:id/evidence/:evidenceId — update relevance
  app.patch("/api/threat-hunts/:id/evidence/:evidenceId", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id, evidenceId } = req.params;
      const { relevance } = req.body;

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });

      const updatedEvidence = ((rows[0].evidenceItems as any[]) ?? []).map((e: any) =>
        e.id === evidenceId ? { ...e, relevance: Math.min(10, Math.max(1, relevance ?? e.relevance)) } : e
      );

      await db
        .update(threatHunts)
        .set({ evidenceItems: updatedEvidence, updatedAt: new Date() })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      return res.json({ success: true });
    } catch (err: any) {
      log.error(`PUT /api/threat-hunts/:id/evidence/:evidenceId failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Failed to update evidence" });
    }
  });

  // DELETE /api/threat-hunts/:id/evidence/:evidenceId
  app.delete("/api/threat-hunts/:id/evidence/:evidenceId", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id, evidenceId } = req.params;

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });

      const updatedEvidence = ((rows[0].evidenceItems as any[]) ?? []).filter(
        (e: any) => e.id !== evidenceId
      );

      await db
        .update(threatHunts)
        .set({ evidenceItems: updatedEvidence, updatedAt: new Date() })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      return res.status(204).send();
    } catch (err: any) {
      log.error(`DELETE /api/threat-hunts/:id/evidence/:evidenceId failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Failed to delete evidence" });
    }
  });

  // POST /api/threat-hunts/:id/analyze
  app.post("/api/threat-hunts/:id/analyze", aiSearchLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });

      const hunt = rows[0];

      // Set status to analyzing
      await db
        .update(threatHunts)
        .set({ status: "analyzing", updatedAt: new Date() })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      const { analysis, analysisSource, fallbackReason } = await generateAiAnalysis(hunt, req.user?.id ?? req.user?.claims?.sub ?? null);

      await db
        .update(threatHunts)
        .set({ aiAnalysis: analysis, status: "evidence_gathering", updatedAt: new Date() })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      // analysisSource says who wrote it; a rule-based text also carries its
      // own "(Rule-Based)" heading, which is what the page reads back later.
      return res.json({ analysis, analysisSource, fallbackReason });
    } catch (err) {
      log.error(`POST /api/threat-hunts/:id/analyze failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Analysis failed" });
    }
  });

  // POST /api/threat-hunts/:id/conclude
  app.post("/api/threat-hunts/:id/conclude", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;
      const { conclusion, isTruePositive, severity, mitreMapping } = req.body;

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });

      const newStatus = isTruePositive === false ? "false_positive" : "concluded";

      await db
        .update(threatHunts)
        .set({
          status: newStatus,
          conclusion: conclusion ?? "",
          isTruePositive: isTruePositive ?? null,
          severity: severity ?? null,
          mitreMapping: mitreMapping ?? [],
          concludedAt: new Date(),
          updatedAt: new Date(),
        })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      // Scope the read-back by tenant too — otherwise PATCHing another tenant's
      // id (the UPDATE matches 0 rows) still returns their full record here.
      const updated = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!updated[0]) return res.status(404).json({ error: "Threat hunt not found" });
      // Credit the hunter. verifyClaim re-checks the hunt's own row (status
      // concluded, assigned_to = caller) before awarding, so a conclude by
      // someone the hunt is not assigned to earns nothing.
      if (newStatus === "concluded") {
        creditAnalystAction(tenantId, req.user?.id ?? req.user?.claims?.sub, "threat_hunt_completed", id);
      }
      return res.json(updated[0]);
    } catch (err) {
      log.error(`POST /api/threat-hunts/:id/conclude failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to conclude hunt" });
    }
  });

  // POST /api/threat-hunts/:id/escalate — create offense from hunt
  app.post("/api/threat-hunts/:id/escalate", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { id } = req.params;

      const rows = await db
        .select()
        .from(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
        .limit(1);

      if (!rows[0]) return res.status(404).json({ error: "Hunt not found" });

      const hunt = rows[0];

      // A hunt escalates to ONE offense. This used to INSERT a fresh offense on
      // every call and re-point the hunt at the newest — nothing hid the button
      // after the first click, so the natural second click forked a duplicate
      // offense and orphaned the first. Find-or-create under a per-(tenant,
      // hunt) advisory lock: if the hunt's linked offense still exists in this
      // tenant, answer with it and say so; only otherwise create.
      const result = await db.transaction(async (tx: typeof db) => {
        await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${tenantId + ":hunt-escalate:" + id}))`);
        const current = await tx
          .select({ relatedOffenseId: threatHunts.relatedOffenseId })
          .from(threatHunts)
          .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)))
          .limit(1);
        const linked = current[0]?.relatedOffenseId;
        if (linked) {
          const exists: any = await tx.execute(sql`SELECT id FROM offenses WHERE id = ${linked} AND tenant_id = ${tenantId} LIMIT 1`);
          if ((exists.rows ?? exists).length > 0) return { offenseId: linked, existing: true };
        }

        // Create an offense record
        const offenseId = randomUUID();
        await tx.execute(sql`
          INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, created_by, created_at, last_updated)
          VALUES (
            ${offenseId},
            ${tenantId},
            ${"[Hunt Escalation] " + hunt.title},
            ${"Escalated from threat hunt. Hypothesis: " + hunt.hypothesis + "\n\n" + (hunt.conclusion ?? "")},
            ${hunt.severity ?? "medium"},
            ${"open"},
            ${"other"},
            ${"threat_hunt"},
            ${75},
            ${userId},
            ${new Date().toISOString()},
            ${new Date().toISOString()}
          )
          ON CONFLICT DO NOTHING
        `);

        await tx
          .update(threatHunts)
          .set({ relatedOffenseId: offenseId, updatedAt: new Date() })
          .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));
        return { offenseId, existing: false };
      });

      if (result.existing) return res.json({ offenseId: result.offenseId, existing: true, message: "This hunt already has an offense" });
      return res.json({ offenseId: result.offenseId, message: "Offense created from threat hunt" });
    } catch (err) {
      log.error(`POST /api/threat-hunts/:id/escalate failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to escalate hunt" });
    }
  });

  log.info("Threat hunting routes registered");
}
