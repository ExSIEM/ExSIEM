// INTEGRATION REQUIRED - Add to server/index.ts:
// import { registerThreatHuntingRoutes } from "./threatHuntingRoutes";
// registerThreatHuntingRoutes(app);

import { sql, and, eq, desc, ilike } from "drizzle-orm";
import {
  pgTable, text, varchar, timestamp, jsonb, integer, boolean, real, index,
} from "drizzle-orm/pg-core";
import { randomUUID } from "crypto";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { db } from "./db";
import { tenants, users, offenses, securityLogs } from "@shared/schema";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";
import { requireAnalyst } from "./rbac";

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
  } catch (err) {
    const _e = err as any;
    log.error(`Failed to ensure threat_hunts table: ${_e?.message ?? String(err)}${_e?.cause?.message ? ` | cause: ${_e.cause.message}` : ''}`, { stack: _e?.stack });
  }
}

// ── Helper: AI Analysis ───────────────────────────────────────────────────────

async function generateAiAnalysis(hunt: ThreatHunt): Promise<string> {
  const evidence = (hunt.evidenceItems as any[]) ?? [];
  const queries = (hunt.queries as any[]) ?? [];
  const hypothesis = hunt.hypothesis;

  // Try Anthropic first, then OpenAI, then rule-based
  const anthropicKey = process.env.ANTHROPIC_API_KEY;
  const openaiKey = process.env.OPENAI_API_KEY;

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

  if (anthropicKey) {
    try {
      const response = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": anthropicKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model: "claude-3-5-haiku-20241022",
          max_tokens: 1024,
          messages: [{ role: "user", content: prompt }],
        }),
        signal: AbortSignal.timeout(20_000),
      });

      if (response.ok) {
        const data = await response.json() as any;
        return data.content?.[0]?.text ?? "";
      }
    } catch (err) {
      log.warn(`Anthropic AI analysis failed, falling back to rule-based: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
    }
  }

  if (openaiKey) {
    try {
      const response = await fetch("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${openaiKey}`,
        },
        body: JSON.stringify({
          model: "gpt-4o-mini",
          max_tokens: 1024,
          messages: [{ role: "user", content: prompt }],
        }),
        signal: AbortSignal.timeout(20_000),
      });

      if (response.ok) {
        const data = await response.json() as any;
        return data.choices?.[0]?.message?.content ?? "";
      }
    } catch (err) {
      log.warn(`OpenAI analysis failed, falling back to rule-based: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
    }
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

  return `## Threat Hunt Analysis (Rule-Based)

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
  : "- Continue evidence gathering\n- Cross-reference with threat intelligence\n- Widen the investigation scope"}`;
}

// ── Execute Hunt Query ────────────────────────────────────────────────────────

async function executeHuntQuery(
  tenantId: string,
  query: string,
  queryType: "exql" | "regex" | "ioc",
): Promise<any[]> {
  try {
    // Simple keyword/regex search against security_logs
    const limit = 50;

    if (queryType === "ioc") {
      // Search for exact IOC match in message or source_ip
      const rows = await db
        .select()
        .from(securityLogs)
        .where(
          and(
            eq(securityLogs.tenantId, tenantId),
            ilike(securityLogs.message, `%${query}%`),
          )
        )
        .orderBy(desc(securityLogs.timestamp))
        .limit(limit);
      return rows;
    }

    if (queryType === "regex") {
      // Use PostgreSQL regex
      const rows = await db.execute(
        sql`SELECT id, timestamp, source, level, message, source_ip, category, threat_score
            FROM security_logs
            WHERE tenant_id = ${tenantId}
              AND message ~* ${query}
            ORDER BY timestamp DESC
            LIMIT ${limit}`
      );
      return rows.rows as any[];
    }

    // Default: ExQL-style - treat as keyword search
    const rows = await db
      .select()
      .from(securityLogs)
      .where(
        and(
          eq(securityLogs.tenantId, tenantId),
          ilike(securityLogs.message, `%${query}%`),
        )
      )
      .orderBy(desc(securityLogs.timestamp))
      .limit(limit);

    return rows;
  } catch (err) {
    log.warn(`Hunt query execution failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
    return [];
  }
}

// ── Route Registration ────────────────────────────────────────────────────────

export function registerThreatHuntingRoutes(app: any) {
  // Ensure table exists on startup (only worker 1 to avoid DDL races)
  if (workerId() <= 1) {
    ensureTableExists().catch((err) => log.warn(`threat_hunts table init deferred to worker 1: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack }));
  }

  // Tenant isolation for every route in this module. Without this, req.tenantId
  // is undefined and all hunts collapse into a null-tenant namespace (handlers
  // below read req.tenantId directly). Applied at the path prefix so no route
  // can be added later that forgets it.
  app.use(["/api/threat-hunts", "/api/threat-hunting"], isAuthenticated, enforceTenantIsolation);

  // GET /api/threat-hunts  (alias: /api/threat-hunting/hunts)
  app.get(["/api/threat-hunts", "/api/threat-hunting/hunts"], isAuthenticated, async (req: any, res: any) => {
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
  app.post("/api/threat-hunts", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { title, hypothesis, huntType, priority, assignedTo, tags } = req.body;

      if (!title) return res.status(400).json({ error: "title is required" });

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
  app.get("/api/threat-hunts/:id", isAuthenticated, async (req: any, res: any) => {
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
  app.patch("/api/threat-hunts/:id", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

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
  app.delete("/api/threat-hunts/:id", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const { id } = req.params;

      await db
        .delete(threatHunts)
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      return res.status(204).send();
    } catch (err) {
      log.error(`DELETE /api/threat-hunts/:id failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to delete threat hunt" });
    }
  });

  // POST /api/threat-hunts/:id/queries — add and execute
  app.post("/api/threat-hunts/:id/queries", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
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
      const results = await executeHuntQuery(tenantId, query, queryType ?? "exql");

      const newQuery = {
        id: randomUUID(),
        query,
        queryType: queryType ?? "exql",
        description: description ?? "",
        results: results.slice(0, 50),
        executedAt: new Date().toISOString(),
        resultCount: results.length,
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
  app.get("/api/threat-hunts/:id/queries", isAuthenticated, async (req: any, res: any) => {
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
  app.post("/api/threat-hunts/:id/evidence", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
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
  app.patch("/api/threat-hunts/:id/evidence/:evidenceId", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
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
  app.delete("/api/threat-hunts/:id/evidence/:evidenceId", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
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
  app.post("/api/threat-hunts/:id/analyze", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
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

      const analysis = await generateAiAnalysis(hunt);

      await db
        .update(threatHunts)
        .set({ aiAnalysis: analysis, status: "evidence_gathering", updatedAt: new Date() })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      return res.json({ analysis });
    } catch (err) {
      log.error(`POST /api/threat-hunts/:id/analyze failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Analysis failed" });
    }
  });

  // POST /api/threat-hunts/:id/conclude
  app.post("/api/threat-hunts/:id/conclude", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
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
      return res.json(updated[0]);
    } catch (err) {
      log.error(`POST /api/threat-hunts/:id/conclude failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to conclude hunt" });
    }
  });

  // POST /api/threat-hunts/:id/escalate — create offense from hunt
  app.post("/api/threat-hunts/:id/escalate", isAuthenticated, requireAnalyst, async (req: any, res: any) => {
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

      // Create an offense record
      const offenseId = randomUUID();
      await db.execute(sql`
        INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, created_by, created_at, updated_at)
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

      await db
        .update(threatHunts)
        .set({ relatedOffenseId: offenseId, updatedAt: new Date() })
        .where(and(eq(threatHunts.id, id), eq(threatHunts.tenantId, tenantId)));

      return res.json({ offenseId, message: "Offense created from threat hunt" });
    } catch (err) {
      log.error(`POST /api/threat-hunts/:id/escalate failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      return res.status(500).json({ error: "Failed to escalate hunt" });
    }
  });

  log.info("Threat hunting routes registered");
}
