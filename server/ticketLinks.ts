/**
 * case_ticket_links — the durable link between an ExSIEM case and the external
 * ticket (Jira issue / ServiceNow incident) that was raised for it.
 *
 * Before this table a ticket was fire-and-forget: the sender returned
 * `{ success }`, the key Jira handed back was dropped on the floor, and nothing
 * in the product could say "this case IS SEC-1234". Every later capability —
 * the inbound status webhook, the poll fallback, the outbound resolve — needs
 * exactly this row: WHICH tenant, WHICH case, WHICH ticket, and what status the
 * ticket was last seen in (the idempotency watermark).
 *
 * This module holds only the table definition and its writes. It deliberately
 * imports nothing from integrationService or caseRoutes, so both of those can
 * import it without a cycle: the sender records a link after a successful
 * create, the case routes read links for the detail page, and ticketSync (the
 * two-way half) imports all three.
 *
 * The table is boot-created by caseRoutes.ensureCaseTables (beside its sibling
 * case tables, under the startup DDL lock) and listed in drizzle.config.ts's
 * BOOT_CREATED_TABLES so db:push never proposes dropping it.
 */
import { sql, and, eq } from "drizzle-orm";
import { pgTable, text, varchar, timestamp, jsonb, index, uniqueIndex } from "drizzle-orm/pg-core";
import { db } from "./db";

export const TICKET_PROVIDERS = ["jira", "servicenow"] as const;
export type TicketProvider = (typeof TICKET_PROVIDERS)[number];
export function isTicketProvider(v: unknown): v is TicketProvider {
  return typeof v === "string" && (TICKET_PROVIDERS as readonly string[]).includes(v);
}

/** The largest provider payload kept on the row (the LAST one, for diagnosis). */
export const TICKET_LINK_PAYLOAD_CAP_BYTES = 8 * 1024;

export const caseTicketLinks = pgTable("case_ticket_links", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").notNull(),
  caseId: varchar("case_id").notNull(),
  // The connector that raised the ticket. Nullable: the connector may be deleted
  // later (ON DELETE SET NULL) and the link still says which ticket this was.
  integrationId: varchar("integration_id"),
  provider: text("provider").notNull(),
  // Jira issue id / ServiceNow sys_id — the stable identifier.
  externalId: text("external_id").notNull(),
  // Jira key (SEC-123) / ServiceNow number (INC0010001) — the human one.
  externalKey: text("external_key").notNull(),
  url: text("url"),
  // The provider's OWN status as last seen (Jira status name, ServiceNow state
  // number). The inbound paths compare against this: same value → no-op.
  lastStatus: text("last_status"),
  // The case status that status mapped to (or null when unmapped).
  lastCaseStatus: text("last_case_status"),
  lastSyncedAt: timestamp("last_synced_at"),
  // create | webhook | poll | outbound
  lastSyncSource: text("last_sync_source"),
  lastError: text("last_error"),
  lastPayload: jsonb("last_payload"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (t) => [
  uniqueIndex("uq_case_ticket_links_case_provider").on(t.caseId, t.provider),
  index("idx_case_ticket_links_tenant_key").on(t.tenantId, t.provider, t.externalKey),
  index("idx_case_ticket_links_tenant_ext").on(t.tenantId, t.provider, t.externalId),
]);

export type CaseTicketLinkRow = typeof caseTicketLinks.$inferSelect;

/**
 * Bound a provider payload before it lands in jsonb. A Jira issue_updated event
 * routinely carries the whole issue (tens of KB of fields); the row keeps the
 * head of it for diagnosis, never the lot.
 */
export function boundedPayload(payload: unknown, capBytes = TICKET_LINK_PAYLOAD_CAP_BYTES): unknown {
  let text: string;
  try { text = JSON.stringify(payload ?? null); } catch { return { _unserializable: true }; }
  if (text === undefined) return null;
  if (Buffer.byteLength(text, "utf8") <= capBytes) return payload ?? null;
  return { _truncated: true, bytes: Buffer.byteLength(text, "utf8"), head: text.slice(0, capBytes) };
}

/** The shape every sanitized API response uses (no raw payload, no internals). */
export function publicTicketLink(row: CaseTicketLinkRow) {
  return {
    id: row.id,
    caseId: row.caseId,
    integrationId: row.integrationId,
    provider: row.provider,
    externalId: row.externalId,
    externalKey: row.externalKey,
    url: row.url,
    lastStatus: row.lastStatus,
    lastCaseStatus: row.lastCaseStatus,
    lastSyncedAt: row.lastSyncedAt,
    lastSyncSource: row.lastSyncSource,
    lastError: row.lastError,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export async function listTicketLinksForCase(tenantId: string, caseId: string): Promise<CaseTicketLinkRow[]> {
  return db.select().from(caseTicketLinks)
    .where(and(eq(caseTicketLinks.tenantId, tenantId), eq(caseTicketLinks.caseId, caseId)))
    .limit(10);
}

/**
 * Record (or refresh) the link for a freshly created ticket. One ticket per
 * provider per case: a re-create for the same case+provider updates the row
 * rather than leaving two competing identities for one case.
 */
export async function upsertTicketLink(opts: {
  tenantId: string;
  caseId: string;
  integrationId: string | null;
  provider: TicketProvider;
  externalId: string;
  externalKey: string;
  url: string | null;
  status?: string | null;
  caseStatus?: string | null;
  source?: string;
  payload?: unknown;
}): Promise<CaseTicketLinkRow> {
  const now = new Date();
  const values = {
    tenantId: opts.tenantId,
    caseId: opts.caseId,
    integrationId: opts.integrationId,
    provider: opts.provider,
    externalId: opts.externalId,
    externalKey: opts.externalKey,
    url: opts.url,
    lastStatus: opts.status ?? null,
    lastCaseStatus: opts.caseStatus ?? null,
    lastSyncedAt: now,
    lastSyncSource: opts.source ?? "create",
    lastError: null,
    lastPayload: opts.payload === undefined ? null : boundedPayload(opts.payload),
    createdAt: now,
    updatedAt: now,
  };
  const [row] = await db.insert(caseTicketLinks).values(values)
    .onConflictDoUpdate({
      target: [caseTicketLinks.caseId, caseTicketLinks.provider],
      set: {
        integrationId: values.integrationId,
        externalId: values.externalId,
        externalKey: values.externalKey,
        url: values.url,
        lastStatus: values.lastStatus,
        lastCaseStatus: values.lastCaseStatus,
        lastSyncedAt: now,
        lastSyncSource: values.lastSyncSource,
        lastError: null,
        lastPayload: values.lastPayload,
        updatedAt: now,
      },
    })
    .returning();
  return row;
}
