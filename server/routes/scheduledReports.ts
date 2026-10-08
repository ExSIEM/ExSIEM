/**
 * Scheduled reports — recurring report delivery. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { db } from "../db";
import { effectiveRoleFor, requireAnalyst, roleAtLeast } from "../rbac";
import { cancelScheduledReport, nextCronRun, runReportNow, scheduleReport, validateCronExpression, validateReportRecipients } from "../reportScheduler";
import { COMPLIANCE_FRAMEWORKS, normalizeComplianceFramework } from "../complianceReportRender";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { sql } from "drizzle-orm";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:scheduled-reports");

export function registerScheduledReportRoutes(app: Express): void {
app.get("/api/scheduled-reports", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const result = await db.execute(
      sql`SELECT * FROM scheduled_reports WHERE tenant_id = ${tenantId} ORDER BY created_at DESC LIMIT 500`
    );
    const rows = ((result as any).rows ?? result) as any[];
    res.json(rows);
  } catch (error: any) {
    routeLog.error(`GET /api/scheduled-reports failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch scheduled reports" });
  }
});

// POST /api/scheduled-reports — create a new schedule
// The scheduled-report run attaches the full executive PDF to the mail. An
// analyst-chosen recipient list was checked for SYNTAX only, which left an
// exfiltration channel to any mailbox. Analysts may address the tenant's own
// users; sending outside that set takes an admin (on the effective role).
async function recipientsOutsideTenant(req: any, tenantId: string, list: string[]): Promise<string[]> {
  if (roleAtLeast(effectiveRoleFor(req), "admin")) return [];
  if (list.length === 0) return [];
  const rows: any = await db.execute(sql`SELECT lower(email) AS email FROM users WHERE tenant_id = ${tenantId} AND email IS NOT NULL`);
  const members = new Set(((rows.rows ?? rows) as any[]).map((r) => String(r.email)));
  return list.filter((r) => !members.has(String(r).toLowerCase()));
}

app.post("/api/scheduled-reports", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    // Accept both camelCase (UI convention) and snake_case (raw SQL convention)
    const b = req.body ?? {};
    const name = b.name;
    const report_type = b.report_type ?? b.reportType;
    const framework = b.framework;
    const schedule = b.schedule;
    const recipients = b.recipients;
    const format = b.format;
    if (!name || !report_type || !schedule) {
      return res.status(400).json({ error: "name, reportType (or report_type), and schedule are required" });
    }
    if (!validateCronExpression(schedule)) {
      return res.status(400).json({ error: "Invalid cron expression" });
    }
    // A compliance schedule renders its framework's control attestation, so the
    // framework must be one the report can render; hyphenated spellings fold.
    let frameworkStored: string | null = framework ?? null;
    if (String(report_type).toLowerCase() === "compliance") {
      const fw = normalizeComplianceFramework(framework);
      if (!fw) return res.status(400).json({ error: `A compliance report needs a framework the report can render: one of ${COMPLIANCE_FRAMEWORKS.join(", ")}` });
      frameworkStored = fw;
    }
    // Validate + normalize recipients before persisting: an analyst-controlled
    // list that emails the tenant PDF out is an exfiltration/spam channel unless
    // every entry is a well-formed address and the list is bounded. The strict
    // addr-spec also guarantees the values are safe inside the PG array literal.
    const recipCheck = validateReportRecipients(recipients);
    if (!recipCheck.ok) return res.status(400).json({ error: recipCheck.error });
    const recipientList = recipCheck.recipients!;
    const outside = await recipientsOutsideTenant(req, tenantId, recipientList);
    if (outside.length > 0) {
      return res.status(403).json({ error: `Only an admin may send reports outside the tenant's own users (${outside.slice(0, 3).join(", ")}${outside.length > 3 ? ", …" : ""})` });
    }
    const recipientPg = `{${recipientList.map(r => `"${r}"`).join(',')}}`;
    // next_run_at is computed on save (and again after every run), so the page
    // can say when the report next goes out; nothing but the demo seeder wrote it.
    const result = await db.execute(
      sql`INSERT INTO scheduled_reports (tenant_id, name, report_type, framework, schedule, recipients, format, next_run_at)
          VALUES (${tenantId}, ${name}, ${report_type}, ${frameworkStored}, ${schedule},
                  ${recipientPg}::text[], ${format ?? 'json'}, ${nextCronRun(schedule)})
          RETURNING *`
    );
    const rows = ((result as any).rows ?? result) as any[];
    const created = rows[0];
    scheduleReport(created);
    res.status(201).json(created);
  } catch (error: any) {
    routeLog.error(`POST /api/scheduled-reports failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create scheduled report" });
  }
});

// PUT /api/scheduled-reports/:id — update a schedule
// Single-item GET (API_GAPS backlog closure). Tenant-scoped in the query, so a
// cross-tenant id returns 404 — same boundary as the PUT/DELETE below.
app.get("/api/scheduled-reports/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { id } = req.params;
    const result = await db.execute(
      sql`SELECT * FROM scheduled_reports WHERE id = ${id} AND tenant_id = ${tenantId} LIMIT 1`
    );
    const rows = ((result as any).rows ?? result) as any[];
    if (!rows.length) return res.status(404).json({ error: "Scheduled report not found" });
    res.json(rows[0]);
  } catch (error: any) {
    routeLog.error(`GET /api/scheduled-reports/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch scheduled report" });
  }
});

app.put("/api/scheduled-reports/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { id } = req.params;
    // Accept camelCase aliases on PUT for consistency with the POST handler.
    const b = req.body ?? {};
    const name = b.name;
    const report_type = b.report_type ?? b.reportType;
    const framework = b.framework;
    const schedule = b.schedule;
    const recipients = b.recipients;
    const format = b.format;
    const is_active = b.is_active ?? b.isActive;
    if (schedule !== undefined && !validateCronExpression(schedule)) {
      return res.status(400).json({ error: "Invalid cron expression" });
    }
    // The row as it will be after this update must still name a renderable
    // framework when it is (or becomes) a compliance schedule.
    let frameworkStored: string | null = framework ?? null;
    {
      const cur: any = await db.execute(sql`SELECT report_type, framework FROM scheduled_reports WHERE id = ${id} AND tenant_id = ${tenantId} LIMIT 1`);
      const row = ((cur as any).rows ?? cur)[0];
      if (!row) return res.status(404).json({ error: "Scheduled report not found" });
      if (String(report_type ?? row.report_type).toLowerCase() === "compliance") {
        const fw = normalizeComplianceFramework(framework ?? row.framework);
        if (!fw) return res.status(400).json({ error: `A compliance report needs a framework the report can render: one of ${COMPLIANCE_FRAMEWORKS.join(", ")}` });
        frameworkStored = fw;
      }
    }
    // Build the PG array literal the same way the POST handler does, but only
    // when recipients was supplied — a null leaves the column untouched via
    // COALESCE. Previously the PUT read `recipients` but never wrote it, so a
    // recipient-list update returned 200 yet the report kept emailing the old
    // list forever (create persisted recipients, update silently didn't).
    // Same validation as POST; recipients===undefined leaves the column
    // untouched via COALESCE, an empty/invalid list is rejected 400.
    let recipientPg: string | null = null;
    if (recipients !== undefined) {
      const recipCheck = validateReportRecipients(recipients);
      if (!recipCheck.ok) return res.status(400).json({ error: recipCheck.error });
      const outside = await recipientsOutsideTenant(req, tenantId, recipCheck.recipients!);
      if (outside.length > 0) {
        return res.status(403).json({ error: `Only an admin may send reports outside the tenant's own users (${outside.slice(0, 3).join(", ")}${outside.length > 3 ? ", …" : ""})` });
      }
      recipientPg = `{${recipCheck.recipients!.map(r => `"${r}"`).join(',')}}`;
    }
    const result = await db.execute(
      sql`UPDATE scheduled_reports
          SET name        = COALESCE(${name ?? null}, name),
              report_type = COALESCE(${report_type ?? null}, report_type),
              framework   = COALESCE(${frameworkStored}, framework),
              schedule    = COALESCE(${schedule ?? null}, schedule),
              format      = COALESCE(${format ?? null}, format),
              recipients  = COALESCE(${recipientPg}::text[], recipients),
              is_active   = COALESCE(${is_active !== undefined ? is_active : null}, is_active),
              next_run_at = COALESCE(${schedule !== undefined ? nextCronRun(schedule) : null}, next_run_at)
          WHERE id = ${id} AND tenant_id = ${tenantId}
          RETURNING *`
    );
    const rows = ((result as any).rows ?? result) as any[];
    if (!rows.length) return res.status(404).json({ error: "Scheduled report not found" });
    const updated = rows[0];
    cancelScheduledReport(id);
    if (updated.is_active) scheduleReport(updated);
    res.json(updated);
  } catch (error: any) {
    routeLog.error(`PUT /api/scheduled-reports/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update scheduled report" });
  }
});

// DELETE /api/scheduled-reports/:id — delete a schedule (admin only)
app.delete("/api/scheduled-reports/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { id } = req.params;
    const callerUser = await storage.getUser(req.user?.claims?.sub ?? req.user?.id);
    if (!roleAtLeast(effectiveRoleFor(req), "admin")) {
      return res.status(403).json({ message: "Admin access required" });
    }
    const delResult = await db.execute(
      sql`DELETE FROM scheduled_reports WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id`
    );
    const delRows = ((delResult as any).rows ?? delResult) as any[];
    if (!delRows.length) return res.status(404).json({ error: "Scheduled report not found" });
    cancelScheduledReport(id);
    res.json({ success: true });
  } catch (error: any) {
    routeLog.error(`DELETE /api/scheduled-reports/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete scheduled report" });
  }
});

// POST /api/scheduled-reports/:id/run-now — trigger immediately
app.post("/api/scheduled-reports/:id/run-now", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { id } = req.params;
    // 404 only when the schedule is not this tenant's; a run that happened is
    // answered 200 with how it went (success false + delivery when the e-mail
    // did not go out), so the page can show the outcome and the artifact.
    const result = await runReportNow(id, tenantId);
    if (!result.found) return res.status(404).json(result);
    res.json(result);
  } catch (error: any) {
    routeLog.error(`POST /api/scheduled-reports/:id/run-now failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to run scheduled report" });
  }
});
}
