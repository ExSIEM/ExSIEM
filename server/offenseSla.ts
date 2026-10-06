/**
 * An offense's SLA deadline, from the one policy the product has.
 *
 * Three clocks ran for one incident: the offense page hard-coded 8/24/72h
 * from createdAt, the SOC Command Center hard-coded 8/24/72/168h, and
 * cases read the tenant's sla_configurations row (resolution minutes per
 * severity, the policy the /sla-config page edits). Manual and offense-
 * created cases got no deadline at all, so they never reached SLA At Risk.
 *
 * The server now computes the offense deadline from the SAME policy source
 * the cases use — getCaseSlaMinutes, tenant policy with the original
 * fallback — and returns it as `slaDeadline` on every GET /api/offenses row
 * and on GET /api/offenses/:id. The pages read it; they hold no constants.
 */
import { getCaseSlaMinutes } from "./caseRoutes";

export interface OffenseSlaInput {
  tenantId?: string | null;
  severity?: string | null;
  createdAt?: Date | string | null;
}

/** ISO deadline, or null when the row has no usable createdAt. */
export async function offenseSlaDeadline(tenantId: string | null | undefined, offense: OffenseSlaInput): Promise<string | null> {
  const created = offense.createdAt instanceof Date ? offense.createdAt : offense.createdAt ? new Date(offense.createdAt) : null;
  if (!created || !Number.isFinite(created.getTime())) return null;
  const minutes = await getCaseSlaMinutes(tenantId ?? offense.tenantId ?? null, offense.severity ?? "medium");
  return new Date(created.getTime() + minutes * 60_000).toISOString();
}

/**
 * Every row with its deadline. One policy lookup per tenant and severity
 * (getCaseSlaMinutes caches per tenant for a minute besides), so a page of
 * 500 rows costs at most a handful of queries.
 */
export async function withOffenseSlaDeadlines<T extends OffenseSlaInput>(
  tenantId: string | null | undefined,
  rows: T[],
): Promise<Array<T & { slaDeadline: string | null }>> {
  const minutesFor = new Map<string, number>();
  const out: Array<T & { slaDeadline: string | null }> = [];
  for (const row of rows) {
    const created = row.createdAt instanceof Date ? row.createdAt : row.createdAt ? new Date(row.createdAt) : null;
    if (!created || !Number.isFinite(created.getTime())) { out.push({ ...row, slaDeadline: null }); continue; }
    const t = tenantId ?? row.tenantId ?? null;
    const sev = row.severity ?? "medium";
    const key = `${t ?? ""}:${sev}`;
    let minutes = minutesFor.get(key);
    if (minutes === undefined) { minutes = await getCaseSlaMinutes(t, sev); minutesFor.set(key, minutes); }
    out.push({ ...row, slaDeadline: new Date(created.getTime() + minutes * 60_000).toISOString() });
  }
  return out;
}
