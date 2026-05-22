import { sql, and, eq, or, ilike, desc, count } from "drizzle-orm";
import {
  pgTable, text, varchar, timestamp, jsonb, integer, boolean, index,
} from "drizzle-orm/pg-core";
import { randomUUID } from "crypto";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, assertTenantAccess, getEffectiveTenantId } from "./security";
import { db } from "./db";
import { tenants, users, offenses } from "@shared/schema";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";

const caseLog = createChildLogger("case-routes");

// ─── Table definitions ────────────────────────────────────────────────────────

export const cases = pgTable("cases", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  title: text("title").notNull(),
  description: text("description"),
  status: text("status", {
    enum: ["open", "in_progress", "pending", "resolved", "closed"],
  }).notNull().default("open"),
  priority: text("priority", {
    enum: ["critical", "high", "medium", "low"],
  }).notNull().default("medium"),
  severity: text("severity", {
    enum: ["critical", "high", "medium", "low"],
  }).notNull().default("medium"),
  category: text("category"),
  assignedTo: varchar("assigned_to").references(() => users.id),
  offenseId: varchar("offense_id").references(() => offenses.id),
  tags: jsonb("tags").default([]),
  slaDeadline: timestamp("sla_deadline"),
  slaBreached: boolean("sla_breached").default(false),
  resolutionNotes: text("resolution_notes"),
  closedAt: timestamp("closed_at"),
  closedBy: varchar("closed_by"),
  evidenceCount: integer("evidence_count").default(0),
  activityCount: integer("activity_count").default(0),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_cases_tenant").on(table.tenantId),
  index("idx_cases_status").on(table.status),
  index("idx_cases_priority").on(table.priority),
  index("idx_cases_assigned_to").on(table.assignedTo),
]);

export const caseActivities = pgTable("case_activities", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  caseId: varchar("case_id").references(() => cases.id, { onDelete: "cascade" }),
  tenantId: varchar("tenant_id").references(() => tenants.id),
  activityType: text("activity_type", {
    enum: ["comment", "status_change", "assignment", "evidence_added", "linked_offense", "sla_breach", "escalation", "note"],
  }).notNull(),
  content: text("content"),
  oldValue: text("old_value"),
  newValue: text("new_value"),
  performedBy: varchar("performed_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_case_activities_case").on(table.caseId),
]);

export const caseEvidence = pgTable("case_evidence", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  caseId: varchar("case_id").references(() => cases.id, { onDelete: "cascade" }),
  tenantId: varchar("tenant_id").references(() => tenants.id),
  evidenceType: text("evidence_type", {
    enum: ["log_snippet", "screenshot", "file", "ip_address", "domain", "hash", "note", "artifact"],
  }).notNull().default("note"),
  title: text("title").notNull(),
  description: text("description"),
  content: text("content"),
  source: text("source"),
  collectedBy: varchar("collected_by"),
  collectedAt: timestamp("collected_at").defaultNow(),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_case_evidence_case").on(table.caseId),
]);

// ─── Helpers ──────────────────────────────────────────────────────────────────

async function checkAndSetSlaBreached(caseId: string, tenantId: string) {
  const rows = await db
    .select({ slaDeadline: cases.slaDeadline, status: cases.status, slaBreached: cases.slaBreached })
    .from(cases)
    .where(and(eq(cases.id, caseId), eq(cases.tenantId, tenantId)))
    .limit(1);

  if (!rows.length) return;
  const c = rows[0];
  if (c.slaDeadline && !c.slaBreached && c.status !== "resolved" && c.status !== "closed") {
    if (new Date(c.slaDeadline) < new Date()) {
      await db
        .update(cases)
        .set({ slaBreached: true, updatedAt: new Date() })
        .where(eq(cases.id, caseId));
    }
  }
}

async function logActivity(
  caseId: string,
  tenantId: string,
  activityType: string,
  content: string,
  performedBy: string,
  oldValue?: string,
  newValue?: string,
) {
  await db.insert(caseActivities).values({
    id: randomUUID(),
    caseId,
    tenantId,
    activityType: activityType as any,
    content,
    oldValue: oldValue ?? null,
    newValue: newValue ?? null,
    performedBy,
    createdAt: new Date(),
  });
  // Increment activityCount
  await db
    .update(cases)
    .set({
      activityCount: sql`${cases.activityCount} + 1`,
      updatedAt: new Date(),
    })
    .where(eq(cases.id, caseId));
}

// ─── Route registration ───────────────────────────────────────────────────────

export function registerCaseRoutes(app: any) {
  // Ensure tables exist (best-effort — migrations handle this in production)
  async function ensureTables() {
    try {
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS cases (
          id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id VARCHAR REFERENCES tenants(id) ON DELETE CASCADE,
          title TEXT NOT NULL,
          description TEXT,
          status TEXT NOT NULL DEFAULT 'open',
          priority TEXT NOT NULL DEFAULT 'medium',
          severity TEXT NOT NULL DEFAULT 'medium',
          category TEXT,
          assigned_to VARCHAR REFERENCES users(id),
          offense_id VARCHAR REFERENCES offenses(id),
          tags JSONB DEFAULT '[]',
          sla_deadline TIMESTAMP,
          sla_breached BOOLEAN DEFAULT false,
          resolution_notes TEXT,
          closed_at TIMESTAMP,
          closed_by VARCHAR,
          evidence_count INTEGER DEFAULT 0,
          activity_count INTEGER DEFAULT 0,
          created_by VARCHAR REFERENCES users(id),
          created_at TIMESTAMP DEFAULT NOW(),
          updated_at TIMESTAMP DEFAULT NOW()
        )
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS case_activities (
          id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
          case_id VARCHAR REFERENCES cases(id) ON DELETE CASCADE,
          tenant_id VARCHAR REFERENCES tenants(id),
          activity_type TEXT NOT NULL,
          content TEXT,
          old_value TEXT,
          new_value TEXT,
          performed_by VARCHAR REFERENCES users(id),
          created_at TIMESTAMP DEFAULT NOW()
        )
      `);
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS case_evidence (
          id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
          case_id VARCHAR REFERENCES cases(id) ON DELETE CASCADE,
          tenant_id VARCHAR REFERENCES tenants(id),
          evidence_type TEXT NOT NULL DEFAULT 'note',
          title TEXT NOT NULL,
          description TEXT,
          content TEXT,
          source TEXT,
          collected_by VARCHAR,
          collected_at TIMESTAMP DEFAULT NOW(),
          created_at TIMESTAMP DEFAULT NOW()
        )
      `);
      // Indexes (best-effort, ignore if already exist)
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_cases_tenant ON cases(tenant_id)`);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status)`);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_cases_priority ON cases(priority)`);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_cases_assigned_to ON cases(assigned_to)`);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_case_activities_case ON case_activities(case_id)`);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_case_evidence_case ON case_evidence(case_id)`);
    } catch (err: any) {
      // Tables already exist or migration already handled — not fatal
    }
  }

  if (workerId() <= 1) ensureTables().catch(() => {});

  // ── Per-case access check helper ──────────────────────────────────────────
  // Fetches a case by ID without a tenant filter, then verifies tenant access.
  // Returns the case row on success; sends 404/403 and returns null on failure.
  async function getCaseWithAccessCheck(req: any, res: any, caseId: string): Promise<any | null> {
    const rows = await db.select().from(cases).where(eq(cases.id, caseId)).limit(1);
    if (!rows.length) {
      res.status(404).json({ error: "Case not found" });
      return null;
    }
    if (!assertTenantAccess(req, res, rows[0].tenantId, "Case")) return null;
    return rows[0];
  }

  // ── GET /api/cases/stats/summary ──────────────────────────────────────────
  // Must be defined BEFORE /api/cases/:id to avoid "stats" being treated as an id
  app.get("/api/cases/stats/summary", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = getEffectiveTenantId(req);

      const rows = await db
        .select({ status: cases.status, priority: cases.priority, slaBreached: cases.slaBreached })
        .from(cases)
        .where(tenantId ? eq(cases.tenantId, tenantId) : undefined);

      const stats = {
        total: rows.length,
        byStatus: {
          open: 0, in_progress: 0, pending: 0, resolved: 0, closed: 0,
        } as Record<string, number>,
        byPriority: {
          critical: 0, high: 0, medium: 0, low: 0,
        } as Record<string, number>,
        slaBreached: 0,
      };

      for (const r of rows) {
        if (r.status && stats.byStatus[r.status] !== undefined) stats.byStatus[r.status]++;
        if (r.priority && stats.byPriority[r.priority] !== undefined) stats.byPriority[r.priority]++;
        if (r.slaBreached) stats.slaBreached++;
      }

      res.json(stats);
    } catch (error: any) {
      caseLog.error("GET /api/cases/stats/summary failed", { error: error?.message });
      res.status(500).json({ error: "Failed to fetch case stats" });
    }
  });

  // ── GET /api/cases ────────────────────────────────────────────────────────
  app.get("/api/cases", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = getEffectiveTenantId(req);
      const { status, priority, assignedTo, search } = req.query as Record<string, string>;

      const conditions: any[] = tenantId ? [eq(cases.tenantId, tenantId)] : [];
      if (status) conditions.push(eq(cases.status, status as any));
      if (priority) conditions.push(eq(cases.priority, priority as any));
      if (assignedTo) conditions.push(eq(cases.assignedTo, assignedTo));
      if (search) {
        conditions.push(
          or(
            ilike(cases.title, `%${search}%`),
            ilike(cases.description, `%${search}%`),
          )!,
        );
      }

      const rows = await db
        .select()
        .from(cases)
        .where(and(...conditions))
        .orderBy(desc(cases.createdAt));

      res.json(rows);
    } catch (error: any) {
      caseLog.error("GET /api/cases failed", { error: error?.message });
      res.status(500).json({ error: "Failed to fetch cases" });
    }
  });

  // ── POST /api/cases ───────────────────────────────────────────────────────
  app.post("/api/cases", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const {
        title, description, priority, severity, category,
        assignedTo, offenseId, tags, slaDeadline,
      } = req.body;

      if (!title) return res.status(400).json({ error: "title is required" });

      const id = randomUUID();
      const now = new Date();

      await db.insert(cases).values({
        id,
        tenantId,
        title,
        description: description ?? null,
        status: "open",
        priority: priority ?? "medium",
        severity: severity ?? "medium",
        category: category ?? null,
        assignedTo: assignedTo ?? null,
        offenseId: offenseId ?? null,
        tags: Array.isArray(tags) ? tags.filter((t: any) => typeof t === "string") : [],
        slaDeadline: slaDeadline ? new Date(slaDeadline) : null,
        slaBreached: false,
        evidenceCount: 0,
        activityCount: 0,
        createdBy: userId,
        createdAt: now,
        updatedAt: now,
      });

      await logActivity(id, tenantId, "note", `Case created: ${title}`, userId);

      const created = await db.select().from(cases).where(eq(cases.id, id)).limit(1);
      res.status(201).json(created[0]);
    } catch (error: any) {
      caseLog.error("POST /api/cases failed", { error: error?.message, code: error?.code });
      res.status(500).json({ error: "Failed to create case" });
    }
  });

  // ── GET /api/cases/:id ────────────────────────────────────────────────────
  app.get("/api/cases/:id", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const { id } = req.params;
      const c = await getCaseWithAccessCheck(req, res, id);
      if (!c) return;
      const tenantId = c.tenantId;

      await checkAndSetSlaBreached(id, tenantId);

      const activities = await db
        .select()
        .from(caseActivities)
        .where(eq(caseActivities.caseId, id))
        .orderBy(desc(caseActivities.createdAt));

      const evidence = await db
        .select()
        .from(caseEvidence)
        .where(eq(caseEvidence.caseId, id))
        .orderBy(desc(caseEvidence.createdAt));

      // Re-fetch case after potential SLA update
      const refreshed = await db.select().from(cases).where(eq(cases.id, id)).limit(1);

      res.json({ ...refreshed[0], activities, evidence });
    } catch (error: any) {
      caseLog.error("GET /api/cases/:id failed", { error: error?.message });
      res.status(500).json({ error: "Failed to fetch case" });
    }
  });

  // ── PATCH /api/cases/:id ──────────────────────────────────────────────────
  app.patch("/api/cases/:id", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { id } = req.params;
      const prev = await getCaseWithAccessCheck(req, res, id);
      if (!prev) return;
      const tenantId = prev.tenantId;
      const {
        title, description, status, priority, severity,
        category, assignedTo, offenseId, tags, slaDeadline,
        resolutionNotes, closedBy,
      } = req.body;

      const updates: Record<string, any> = { updatedAt: new Date() };
      if (title !== undefined) updates.title = title;
      if (description !== undefined) updates.description = description;
      if (priority !== undefined) updates.priority = priority;
      if (severity !== undefined) updates.severity = severity;
      if (category !== undefined) updates.category = category;
      if (tags !== undefined) updates.tags = tags;
      if (slaDeadline !== undefined) updates.slaDeadline = slaDeadline ? new Date(slaDeadline) : null;
      if (resolutionNotes !== undefined) updates.resolutionNotes = resolutionNotes;
      if (offenseId !== undefined) updates.offenseId = offenseId;

      // Status change
      if (status !== undefined && status !== prev.status) {
        updates.status = status;
        if (status === "closed" || status === "resolved") {
          updates.closedAt = new Date();
          updates.closedBy = closedBy ?? userId;
        }
        await logActivity(id, tenantId, "status_change",
          `Status changed from ${prev.status} to ${status}`,
          userId, prev.status, status);
      }

      // Assignment change
      if (assignedTo !== undefined && assignedTo !== prev.assignedTo) {
        updates.assignedTo = assignedTo;
        await logActivity(id, tenantId, "assignment",
          `Case ${assignedTo ? `assigned to ${assignedTo}` : "unassigned"}`,
          userId, prev.assignedTo ?? "", assignedTo ?? "");
      }

      // SLA check
      const deadlineToCheck = updates.slaDeadline ?? prev.slaDeadline;
      const statusToCheck = updates.status ?? prev.status;
      if (deadlineToCheck && statusToCheck !== "resolved" && statusToCheck !== "closed") {
        if (new Date(deadlineToCheck) < new Date()) {
          updates.slaBreached = true;
        }
      }

      await db.update(cases).set(updates).where(eq(cases.id, id));

      const updated = await db.select().from(cases).where(eq(cases.id, id)).limit(1);
      res.json(updated[0]);
    } catch (error: any) {
      caseLog.error("PATCH /api/cases/:id failed", { error: error?.message });
      res.status(500).json({ error: "Failed to update case" });
    }
  });

  // ── DELETE /api/cases/:id ─────────────────────────────────────────────────
  app.delete("/api/cases/:id", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const { id } = req.params;
      const c = await getCaseWithAccessCheck(req, res, id);
      if (!c) return;

      await db.delete(caseEvidence).where(eq(caseEvidence.caseId, id));
      await db.delete(caseActivities).where(eq(caseActivities.caseId, id));
      await db.delete(cases).where(eq(cases.id, id));

      res.json({ message: "Case deleted" });
    } catch (error: any) {
      caseLog.error("DELETE /api/cases/:id failed", { error: error?.message });
      res.status(500).json({ error: "Failed to delete case" });
    }
  });

  // ── POST /api/cases/:id/activities ────────────────────────────────────────
  app.post("/api/cases/:id/activities", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { id } = req.params;
      const { content, activityType } = req.body;

      if (!content) return res.status(400).json({ error: "content is required" });

      const c = await getCaseWithAccessCheck(req, res, id);
      if (!c) return;
      const tenantId = c.tenantId;

      await logActivity(id, tenantId, activityType ?? "comment", content, userId);

      const activities = await db
        .select()
        .from(caseActivities)
        .where(eq(caseActivities.caseId, id))
        .orderBy(desc(caseActivities.createdAt));

      res.status(201).json(activities[0]);
    } catch (error: any) {
      caseLog.error("POST /api/cases/:id/activities failed", { error: error?.message });
      res.status(500).json({ error: "Failed to add activity" });
    }
  });

  // ── GET /api/cases/:id/activities ─────────────────────────────────────────
  app.get("/api/cases/:id/activities", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const { id } = req.params;
      const c = await getCaseWithAccessCheck(req, res, id);
      if (!c) return;

      const activities = await db
        .select()
        .from(caseActivities)
        .where(eq(caseActivities.caseId, id))
        .orderBy(desc(caseActivities.createdAt));

      res.json(activities);
    } catch (error: any) {
      caseLog.error("GET /api/cases/:id/activities failed", { error: error?.message });
      res.status(500).json({ error: "Failed to fetch activities" });
    }
  });

  // ── POST /api/cases/:id/evidence ──────────────────────────────────────────
  app.post("/api/cases/:id/evidence", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { id } = req.params;
      const { evidenceType, title, description, content, source } = req.body;

      if (!title) return res.status(400).json({ error: "title is required" });

      const c = await getCaseWithAccessCheck(req, res, id);
      if (!c) return;
      const tenantId = c.tenantId;

      const evidenceId = randomUUID();
      await db.insert(caseEvidence).values({
        id: evidenceId,
        caseId: id,
        tenantId,
        evidenceType: evidenceType ?? "note",
        title,
        description: description ?? null,
        content: content ?? null,
        source: source ?? null,
        collectedBy: userId,
        collectedAt: new Date(),
        createdAt: new Date(),
      });

      // Increment evidenceCount
      await db
        .update(cases)
        .set({ evidenceCount: sql`${cases.evidenceCount} + 1`, updatedAt: new Date() })
        .where(eq(cases.id, id));

      await logActivity(id, tenantId, "evidence_added", `Evidence added: ${title}`, userId);

      const ev = await db.select().from(caseEvidence).where(eq(caseEvidence.id, evidenceId)).limit(1);
      res.status(201).json(ev[0]);
    } catch (error: any) {
      caseLog.error("POST /api/cases/:id/evidence failed", { error: error?.message });
      res.status(500).json({ error: "Failed to add evidence" });
    }
  });

  // ── GET /api/cases/:id/evidence ───────────────────────────────────────────
  app.get("/api/cases/:id/evidence", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const { id } = req.params;
      const c = await getCaseWithAccessCheck(req, res, id);
      if (!c) return;

      const evidence = await db
        .select()
        .from(caseEvidence)
        .where(eq(caseEvidence.caseId, id))
        .orderBy(desc(caseEvidence.createdAt));

      res.json(evidence);
    } catch (error: any) {
      caseLog.error("GET /api/cases/:id/evidence failed", { error: error?.message });
      res.status(500).json({ error: "Failed to fetch evidence" });
    }
  });

  // ── DELETE /api/cases/:id/evidence/:evidenceId ────────────────────────────
  app.delete("/api/cases/:id/evidence/:evidenceId", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { id, evidenceId } = req.params;
      const c = await getCaseWithAccessCheck(req, res, id);
      if (!c) return;
      const tenantId = c.tenantId;

      const ev = await db
        .select({ id: caseEvidence.id, title: caseEvidence.title })
        .from(caseEvidence)
        .where(and(eq(caseEvidence.id, evidenceId), eq(caseEvidence.caseId, id)))
        .limit(1);

      if (!ev.length) return res.status(404).json({ error: "Evidence not found" });

      await db.delete(caseEvidence).where(eq(caseEvidence.id, evidenceId));

      await db
        .update(cases)
        .set({ evidenceCount: sql`GREATEST(${cases.evidenceCount} - 1, 0)`, updatedAt: new Date() })
        .where(eq(cases.id, id));

      await logActivity(id, tenantId, "note", `Evidence removed: ${ev[0].title}`, userId);

      res.json({ message: "Evidence removed" });
    } catch (error: any) {
      caseLog.error("DELETE /api/cases/:id/evidence/:evidenceId failed", { error: error?.message });
      res.status(500).json({ error: "Failed to remove evidence" });
    }
  });

  // ── POST /api/cases/:id/assign ────────────────────────────────────────────
  app.post("/api/cases/:id/assign", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { id } = req.params;
      const { assignedTo } = req.body;
      const prev = await getCaseWithAccessCheck(req, res, id);
      if (!prev) return;
      const tenantId = prev.tenantId;
      await db.update(cases).set({ assignedTo: assignedTo ?? null, updatedAt: new Date() }).where(eq(cases.id, id));

      await logActivity(id, tenantId, "assignment",
        `Case ${assignedTo ? `assigned to ${assignedTo}` : "unassigned"}`,
        userId, prev.assignedTo ?? "", assignedTo ?? "");

      const updated = await db.select().from(cases).where(eq(cases.id, id)).limit(1);
      res.json(updated[0]);
    } catch (error: any) {
      caseLog.error("POST /api/cases/:id/assign failed", { error: error?.message });
      res.status(500).json({ error: "Failed to assign case" });
    }
  });

  // ── POST /api/cases/:id/link-offense ──────────────────────────────────────
  app.post("/api/cases/:id/link-offense", isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId: string = req.user?.claims?.sub ?? req.user?.id;
      const { id } = req.params;
      const { offenseId } = req.body;

      if (!offenseId) return res.status(400).json({ error: "offenseId is required" });

      const c = await getCaseWithAccessCheck(req, res, id);
      if (!c) return;
      const tenantId = c.tenantId;

      await db.update(cases).set({ offenseId, updatedAt: new Date() }).where(eq(cases.id, id));

      await logActivity(id, tenantId, "linked_offense", `Linked to offense ${offenseId}`, userId, "", offenseId);

      const updated = await db.select().from(cases).where(eq(cases.id, id)).limit(1);
      res.json(updated[0]);
    } catch (error: any) {
      caseLog.error("POST /api/cases/:id/link-offense failed", { error: error?.message });
      res.status(500).json({ error: "Failed to link offense" });
    }
  });
}

// ─── Auto case creation ───────────────────────────────────────────────────────

const caseAutoLog = createChildLogger("case-auto");

/**
 * Automatically creates a linked case for a high or critical offense.
 * Non-fatal — errors are logged but not thrown.
 */
export async function autoCreateCaseForOffense(
  offenseId: string,
  tenantId: string,
  severity: string,
): Promise<void> {
  try {
    if (severity !== "critical" && severity !== "high") return;

    // Check for existing case linked to this offense to avoid duplicates
    const existing = await db
      .select({ id: cases.id })
      .from(cases)
      .where(and(eq(cases.offenseId, offenseId), eq(cases.tenantId, tenantId)))
      .limit(1);

    if (existing.length > 0) {
      caseAutoLog.info("Case already exists for offense, skipping auto-creation", { offenseId });
      return;
    }

    // Fetch offense title
    const offenseRows = await db
      .select({ title: offenses.title })
      .from(offenses)
      .where(eq(offenses.id, offenseId))
      .limit(1);

    const offenseTitle = offenseRows.length > 0 ? offenseRows[0].title : `Offense ${offenseId}`;

    const priority = severity === "critical" ? "P1" : "P2";
    const now = new Date();
    const slaDeadline = new Date(now);
    if (severity === "critical") {
      slaDeadline.setHours(slaDeadline.getHours() + 4);
    } else {
      slaDeadline.setHours(slaDeadline.getHours() + 24);
    }

    const id = randomUUID();
    await db.insert(cases).values({
      id,
      tenantId,
      title: offenseTitle,
      description: "Auto-created from offense escalation",
      status: "open",
      priority: severity as "critical" | "high" | "medium" | "low",
      severity: severity as "critical" | "high" | "medium" | "low",
      offenseId,
      slaDeadline,
      slaBreached: false,
      evidenceCount: 0,
      activityCount: 0,
      createdAt: now,
      updatedAt: now,
    });

    caseAutoLog.info("Auto-created case for offense", { caseId: id, offenseId, severity, priority });
  } catch (err: any) {
    caseAutoLog.error("Failed to auto-create case for offense", { offenseId, error: err?.message });
  }
}
