/**
 * Who an alert is escalated to.
 *
 * `alerts.escalated_to` is a foreign key to `users.id`. The alerts page used to
 * send the literal label "security-team" there, so every per-alert Escalate
 * ended in a foreign-key violation and a 500 "Failed to escalate alert" — the
 * one row action on the page that never once worked. The route now resolves
 * the target HERE, before the update: a user id in the alert's own tenant is
 * accepted, nothing at all means "escalated, to no one in particular" (status
 * and level still move), and anything else is refused with a 400 that says
 * why, instead of being left for Postgres to refuse as a 500.
 *
 * Tenant-scoped on purpose: the column has no tenant component of its own, so
 * without the check an alert could be escalated to a user who cannot open it.
 */
import { and, eq } from "drizzle-orm";
import { db } from "../db";
import { users } from "@shared/schema";

export type EscalationTarget =
  | { ok: true; userId: string | null; label: string }
  | { ok: false; error: string };

export const ESCALATION_TARGET_ERROR =
  "escalatedTo must be the id of a user in this tenant (or omitted to escalate to the next level)";

/** How a user is named in the escalation note the route writes. */
export function escalationLabel(u: { firstName?: string | null; lastName?: string | null; email?: string | null; id: string }): string {
  if (u.firstName && u.lastName) return `${u.firstName} ${u.lastName}`;
  return u.email ?? u.id;
}

export async function resolveEscalationTarget(tenantId: string, escalatedTo: unknown): Promise<EscalationTarget> {
  if (escalatedTo === undefined || escalatedTo === null || escalatedTo === "") {
    return { ok: true, userId: null, label: "next level" };
  }
  if (typeof escalatedTo !== "string") return { ok: false, error: ESCALATION_TARGET_ERROR };
  const [target] = await db
    .select({ id: users.id, firstName: users.firstName, lastName: users.lastName, email: users.email })
    .from(users)
    .where(and(eq(users.id, escalatedTo), eq(users.tenantId, tenantId)))
    .limit(1);
  if (!target) return { ok: false, error: ESCALATION_TARGET_ERROR };
  return { ok: true, userId: target.id, label: escalationLabel(target) };
}
