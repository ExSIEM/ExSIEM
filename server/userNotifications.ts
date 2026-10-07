/**
 * The personal inbox — what happened TO you, as opposed to in the tenant.
 *
 * WHAT WAS WRONG (round-8 analyst survey, item 42). The top-bar bell was a link
 * to the offense queue with a dot on it whenever ANY active offense existed.
 * There was no per-user store on the server, so nothing anywhere told an
 * analyst that a case had been handed to them, that the manager had answered
 * the question they raised on a case, or that a case of theirs was four hours
 * from breaching its SLA. Each of those was visible only to someone who
 * happened to open the right page.
 *
 * WHAT THIS IS. One table, user_notifications (shared/schema.ts; migration
 * 0037), written from the real write paths and read by the bell:
 *
 *   case_assigned          PATCH /api/cases/:id, POST /api/cases/:id/assign
 *   offense_assigned       PATCH /api/offenses/:id, POST /offenses/bulk/update
 *   info_request_answered  POST /api/cases/:id/info-requests/:rid/answer
 *   case_sla_warning       the once-a-minute case SLA sweeper, on SLA_AT_RISK —
 *                          the queue's own "about to breach" predicate
 *   case_sla_breached      the same sweeper, on the rows it latches as breached
 *
 * Every producer notifies the AFFECTED user and never the actor: taking a case
 * yourself, answering your own request, assigning an offense to yourself are
 * things you already know. @mentions are not a producer because case comments
 * do not parse them — content is stored as typed, on both sides.
 *
 * DEDUPE. (user_id, dedupe_key) is UNIQUE and the producer names the event
 * (`case-assigned:<caseId>`). An event-driven producer re-raising the same key
 * (B assigned, unassigned, assigned again) brings the one row back unread
 * instead of adding a second; a periodic producer (the SLA warning, which the
 * sweeper would otherwise re-raise every minute) inserts once and never again,
 * so marking it read sticks.
 *
 * SCOPE. Rows are read and written by user_id — a notification follows the
 * person, not the tenant view they are looking at; tenant_id records which
 * tenant's record it is about and lets a tenant delete take its rows with it.
 * The routes answer only the caller's own rows: another user's id is a 404,
 * not a 403, so a foreign id learns nothing.
 *
 * Gate: tests/personal-inbox.test.ts (drives the real routes over HTTP).
 *
 * #StumpIndustriesLLC;)
 */
import type { Express } from "express";
import { sql, and, eq, desc, isNull, count } from "drizzle-orm";
import { db, withStartupDdlLock } from "./db";
import { userNotifications, type UserNotification } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { asyncHandler } from "./lib/asyncHandler";
import { createChildLogger } from "./logger";
import { SLA_AT_RISK } from "./caseQuery";

const log = createChildLogger("user-notifications");

export type UserNotificationKind =
  | "case_assigned"
  | "offense_assigned"
  | "info_request_answered"
  | "case_sla_warning"
  | "case_sla_breached";

/** GET /api/me/notifications: the default page and the most it will hand back. */
export const NOTIFICATION_LIST_DEFAULT = 20;
export const NOTIFICATION_LIST_MAX = 100;
/** SLA warnings written per sweeper tick; a larger backlog drains over the next minutes. */
export const SLA_WARNINGS_PER_SWEEP = 200;

// ── Schema ─────────────────────────────────────────────────────────────────────

let _ready: Promise<void> | null = null;

/**
 * The same DDL as migrations/0037_user_notifications.sql and shared/schema.ts,
 * with the same column, index AND constraint names, so a worker that restarts
 * onto this code before db:push or the migration has run still has the table,
 * and a later db:push finds nothing to add or drop. Memoised: one DDL round
 * trip per process, under the startup DDL lock like the case tables.
 */
export function ensureUserNotificationsSchema(): Promise<void> {
  if (!_ready) {
    _ready = withStartupDdlLock(async () => {
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS user_notifications (
          id          varchar PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id   varchar,
          user_id     varchar NOT NULL,
          kind        text NOT NULL,
          title       text NOT NULL,
          body        text,
          href        text,
          dedupe_key  text NOT NULL,
          read_at     timestamp,
          created_at  timestamp NOT NULL DEFAULT now(),
          CONSTRAINT user_notifications_tenant_id_tenants_id_fk FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
          CONSTRAINT user_notifications_user_id_users_id_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
      `);
      await db.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS user_notifications_user_dedupe_uniq ON user_notifications (user_id, dedupe_key)`);
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_user_notifications_user_created ON user_notifications (user_id, created_at)`);
    }).catch((err) => {
      _ready = null; // let the next caller retry rather than caching a failure
      throw err;
    });
  }
  return _ready;
}

// ── The one write ──────────────────────────────────────────────────────────────

export interface NotifyInput {
  tenantId: string | null | undefined;
  userId: string;
  kind: UserNotificationKind;
  title: string;
  body?: string | null;
  href: string;
  /** Names the event. A second raise of the same key for the same user never makes a second row. */
  dedupeKey: string;
  /**
   * true  — an event that genuinely happened again (re-assigned after an
   *         unassign) brings the existing row back unread, newest-first;
   * false — once is enough: the row keeps its read state (periodic producers).
   */
  resurface: boolean;
}

export type NotifyOutcome = "inserted" | "resurfaced" | "deduped";

export async function notifyUser(input: NotifyInput): Promise<NotifyOutcome> {
  await ensureUserNotificationsSchema();
  const body = input.body ? input.body.slice(0, 1000) : null;
  const title = input.title.slice(0, 300);
  if (input.resurface) {
    // xmax = 0 on the returned row means the INSERT won; anything else is the
    // DO UPDATE branch, i.e. the row already existed and was brought back.
    const res: any = await db.execute(sql`
      INSERT INTO user_notifications (tenant_id, user_id, kind, title, body, href, dedupe_key)
      VALUES (${input.tenantId ?? null}, ${input.userId}, ${input.kind}, ${title}, ${body}, ${input.href}, ${input.dedupeKey})
      ON CONFLICT (user_id, dedupe_key) DO UPDATE
        SET title = EXCLUDED.title, body = EXCLUDED.body, href = EXCLUDED.href,
            tenant_id = EXCLUDED.tenant_id, kind = EXCLUDED.kind,
            read_at = NULL, created_at = NOW()
      RETURNING (xmax = 0) AS inserted
    `);
    return res.rows?.[0]?.inserted ? "inserted" : "resurfaced";
  }
  const res: any = await db.execute(sql`
    INSERT INTO user_notifications (tenant_id, user_id, kind, title, body, href, dedupe_key)
    VALUES (${input.tenantId ?? null}, ${input.userId}, ${input.kind}, ${title}, ${body}, ${input.href}, ${input.dedupeKey})
    ON CONFLICT (user_id, dedupe_key) DO NOTHING
    RETURNING id
  `);
  return (res.rows?.length ?? 0) > 0 ? "inserted" : "deduped";
}

/** A producer never fails the write it follows: log and move on. */
async function guarded(what: string, fn: () => Promise<unknown>): Promise<void> {
  try {
    await fn();
  } catch (err: any) {
    log.warn(`${what}: notification not written: ${err?.message ?? String(err)}`);
  }
}

// ── Producers ──────────────────────────────────────────────────────────────────

export interface AssignmentEvent {
  tenantId: string | null | undefined;
  /** The case or offense id. */
  id: string;
  title: string | null | undefined;
  assigneeId: string | null | undefined;
  previousAssigneeId: string | null | undefined;
  /** Who made the change. The actor is never notified of their own action. */
  actorId: string | null | undefined;
}

/**
 * Should this assignment reach anyone? Pure, so the gate can pin the three
 * silences: no assignee (an unassign), the same assignee as before (a PATCH
 * that restated it), and the actor assigning to themselves (Take next, `a`).
 */
export function assignmentRecipient(e: AssignmentEvent): string | null {
  const next = e.assigneeId ?? null;
  if (!next) return null;
  if (next === (e.previousAssigneeId ?? null)) return null;
  if (next === (e.actorId ?? null)) return null;
  return next;
}

export async function notifyCaseAssigned(e: AssignmentEvent): Promise<void> {
  const to = assignmentRecipient(e);
  if (!to) return;
  await guarded(`case ${e.id} assigned`, () => notifyUser({
    tenantId: e.tenantId, userId: to, kind: "case_assigned",
    title: `Case assigned to you: ${e.title ?? e.id}`,
    body: null,
    href: `/cases/${e.id}`,
    dedupeKey: `case-assigned:${e.id}`,
    resurface: true,
  }));
}

export async function notifyOffenseAssigned(e: AssignmentEvent): Promise<void> {
  const to = assignmentRecipient(e);
  if (!to) return;
  await guarded(`offense ${e.id} assigned`, () => notifyUser({
    tenantId: e.tenantId, userId: to, kind: "offense_assigned",
    title: `Offense assigned to you: ${e.title ?? e.id}`,
    body: null,
    href: `/offenses/${e.id}`,
    dedupeKey: `offense-assigned:${e.id}`,
    resurface: true,
  }));
}

export interface InfoRequestOutcome {
  tenantId: string | null | undefined;
  caseId: string;
  caseTitle: string | null | undefined;
  requestId: string;
  /** case_info_requests.requested_by — the analyst who asked. */
  requesterId: string | null | undefined;
  /** Who recorded the outcome. */
  actorId: string | null | undefined;
  recipient: string;
  status: "answered" | "declined" | "cancelled";
  answer: string | null | undefined;
}

export async function notifyInfoRequestAnswered(o: InfoRequestOutcome): Promise<void> {
  const to = o.requesterId ?? null;
  if (!to || to === (o.actorId ?? null)) return;
  const title = o.status === "answered"
    ? `${o.recipient} answered your information request on "${o.caseTitle ?? o.caseId}"`
    : `Your information request to ${o.recipient} on "${o.caseTitle ?? o.caseId}" was ${o.status}`;
  await guarded(`info request ${o.requestId} ${o.status}`, () => notifyUser({
    tenantId: o.tenantId, userId: to, kind: "info_request_answered",
    title,
    body: o.status === "answered" && o.answer ? o.answer.slice(0, 300) : null,
    href: `/cases/${o.caseId}`,
    dedupeKey: `info-request-answered:${o.requestId}`,
    resurface: true,
  }));
}

export interface SlaBreachedRow {
  id: string;
  tenant_id: string | null;
  title: string;
  sla_deadline: string | Date;
  assigned_to: string | null;
}

/**
 * Called by the sweeper with the rows it just latched as breached. One row per
 * assigned case, once: a breach is a single event however many sweeps follow.
 */
export async function notifyAssigneesOfSlaBreach(rows: SlaBreachedRow[]): Promise<number> {
  let written = 0;
  for (const r of rows) {
    if (!r.assigned_to) continue;
    await guarded(`case ${r.id} SLA breached`, async () => {
      const outcome = await notifyUser({
        tenantId: r.tenant_id, userId: r.assigned_to!, kind: "case_sla_breached",
        title: `SLA breached: ${r.title}`,
        body: `The deadline ${new Date(r.sla_deadline).toISOString()} passed with the case still open.`,
        href: `/cases/${r.id}`,
        dedupeKey: `case-sla-breached:${r.id}`,
        resurface: false,
      });
      if (outcome === "inserted") written++;
    });
  }
  return written;
}

/**
 * One warning per assigned case inside the queue's own at-risk window
 * (SLA_AT_RISK: under four hours to the deadline, not yet past it, still
 * open). A single INSERT … SELECT, bounded, deduped by the unique index, so a
 * tick costs one statement however many cases are at risk and a warning the
 * analyst has read is not raised again next minute.
 */
export async function warnAssigneesOfSlaRisk(limit = SLA_WARNINGS_PER_SWEEP): Promise<number> {
  await ensureUserNotificationsSchema();
  const res: any = await db.execute(sql`
    INSERT INTO user_notifications (tenant_id, user_id, kind, title, body, href, dedupe_key)
    SELECT tenant_id, assigned_to, 'case_sla_warning',
           'SLA at risk: ' || title,
           'Under four hours to the deadline (' || to_char(sla_deadline, 'YYYY-MM-DD HH24:MI') || ' UTC).',
           '/cases/' || id,
           'case-sla-warning:' || id
      FROM (
        SELECT cases.id, cases.tenant_id, cases.title, cases.sla_deadline, cases.assigned_to
          FROM cases
         WHERE ${SLA_AT_RISK}
           AND cases.assigned_to IS NOT NULL
           AND NOT EXISTS (
             SELECT 1 FROM user_notifications n
              WHERE n.user_id = cases.assigned_to AND n.dedupe_key = 'case-sla-warning:' || cases.id
           )
         ORDER BY cases.sla_deadline ASC
         LIMIT ${limit}
      ) at_risk
    ON CONFLICT (user_id, dedupe_key) DO NOTHING
    RETURNING id
  `);
  const written = res.rows?.length ?? 0;
  if (written) log.info(`SLA warnings written for ${written} assigned case(s)`);
  return written;
}

// ── Reads ──────────────────────────────────────────────────────────────────────

export async function listNotifications(
  userId: string,
  opts: { limit?: number; unreadOnly?: boolean } = {},
): Promise<UserNotification[]> {
  await ensureUserNotificationsSchema();
  const limit = Math.min(NOTIFICATION_LIST_MAX, Math.max(1, opts.limit ?? NOTIFICATION_LIST_DEFAULT));
  const where = opts.unreadOnly
    ? and(eq(userNotifications.userId, userId), isNull(userNotifications.readAt))
    : eq(userNotifications.userId, userId);
  return db.select().from(userNotifications).where(where)
    .orderBy(desc(userNotifications.createdAt), desc(userNotifications.id))
    .limit(limit);
}

export async function countUnread(userId: string): Promise<number> {
  await ensureUserNotificationsSchema();
  const [row] = await db.select({ n: count() }).from(userNotifications)
    .where(and(eq(userNotifications.userId, userId), isNull(userNotifications.readAt)));
  return Number(row?.n ?? 0);
}

/** Marks one of the caller's rows read. Returns null when no such row is THEIRS. */
export async function markRead(userId: string, id: string): Promise<UserNotification | null> {
  await ensureUserNotificationsSchema();
  const [row] = await db.update(userNotifications)
    .set({ readAt: sql`COALESCE(${userNotifications.readAt}, NOW())` })
    .where(and(eq(userNotifications.id, id), eq(userNotifications.userId, userId)))
    .returning();
  return row ?? null;
}

/** Marks every unread row of the caller's read; returns how many changed. */
export async function markAllRead(userId: string): Promise<number> {
  await ensureUserNotificationsSchema();
  const rows = await db.update(userNotifications)
    .set({ readAt: new Date() })
    .where(and(eq(userNotifications.userId, userId), isNull(userNotifications.readAt)))
    .returning({ id: userNotifications.id });
  return rows.length;
}

// ── Routes ─────────────────────────────────────────────────────────────────────

function callerId(req: any): string | null {
  return req.user?.id ?? req.user?.claims?.sub ?? null;
}

/** Registered from server/index.ts after registerRoutes, beside registerCaseRoutes. */
export function registerUserNotificationRoutes(app: Express): void {
  // enforceTenantIsolation is async; asyncHandler hands a rejection to next().
  // It keeps the guard's NAME so the route inventory and the scope ratchet
  // still record these routes as tenant-isolated.
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

  // GET /api/me/notifications?limit=20&unread=true → { items, unread }
  app.get("/api/me/notifications", isAuthenticated, tenantIsolation, asyncHandler(async (req, res) => {
    const me = callerId(req);
    if (!me) return res.status(401).json({ error: "Authentication required" });
    const rawLimit = Number.parseInt(String(req.query.limit ?? ""), 10);
    const limit = Number.isFinite(rawLimit) ? rawLimit : NOTIFICATION_LIST_DEFAULT;
    const unreadOnly = req.query.unread === "true" || req.query.unread === "1";
    const [items, unread] = await Promise.all([
      listNotifications(me, { limit, unreadOnly }),
      countUnread(me),
    ]);
    res.json({ items, unread });
  }));

  // Literal before the :id sibling, so it can never be read as an id.
  app.post("/api/me/notifications/read-all", isAuthenticated, tenantIsolation, asyncHandler(async (req, res) => {
    const me = callerId(req);
    if (!me) return res.status(401).json({ error: "Authentication required" });
    const marked = await markAllRead(me);
    res.json({ marked, unread: 0 });
  }));

  app.post("/api/me/notifications/:id/read", isAuthenticated, tenantIsolation, asyncHandler(async (req, res) => {
    const me = callerId(req);
    if (!me) return res.status(401).json({ error: "Authentication required" });
    const row = await markRead(me, String(req.params.id));
    // Someone else's row and a row that does not exist are the same 404.
    if (!row) return res.status(404).json({ error: "Notification not found" });
    res.json({ ...row, unread: await countUnread(me) });
  }));
}
