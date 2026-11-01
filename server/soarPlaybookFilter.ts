/**
 * The WHERE clause the SOAR playbook list and its count share: tenant, an
 * optional category, enabled and template flags, and a search over name /
 * description / category. LIKE wildcards in the term are escaped so "%" and
 * "_" mean themselves.
 *
 * GET /api/soar/playbooks used to answer the newest 200 per tenant as a bare
 * array, and the Playbooks tab ran its search box and filters over that
 * page in the browser: a playbook beyond the 200 was armed — the engine
 * never consults the list — but nothing on the page could find, toggle or
 * disable it. The route now takes the term and the filters, limit and
 * offset, and answers X-Total-Count; the page pages by offset.
 */
import { and, eq, ilike, inArray, or, type SQL } from "drizzle-orm";
import { soarPlaybooks } from "@shared/schema";

export interface SoarPlaybookFilter {
  search?: string;
  category?: string;
  enabled?: boolean;
  template?: boolean;
  limit?: number;
  offset?: number;
  /**
   * Policy propagation (phase 2b): the tenants above the viewer whose
   * propagated, enabled playbooks it may SEE. Their rows join the viewer's
   * own in the same page and count, so paging and the search box cover both.
   */
  inheritedOwners?: string[];
}

export function soarPlaybookWhere(tenantId?: string, f?: SoarPlaybookFilter): SQL | undefined {
  const conds: SQL[] = [];
  if (tenantId) {
    const own = eq(soarPlaybooks.tenantId, tenantId);
    const inherited = f?.inheritedOwners?.length
      ? and(inArray(soarPlaybooks.tenantId, f.inheritedOwners), eq(soarPlaybooks.appliesToChildren, true), eq(soarPlaybooks.isEnabled, true))!
      : null;
    conds.push(inherited ? or(own, inherited)! : own);
  }
  if (f?.category) conds.push(eq(soarPlaybooks.category, f.category));
  if (f?.enabled !== undefined) conds.push(eq(soarPlaybooks.isEnabled, f.enabled));
  if (f?.template !== undefined) conds.push(eq(soarPlaybooks.isTemplate, f.template));
  const term = (f?.search ?? "").trim();
  if (term) {
    const like = `%${term.replace(/[\\%_]/g, "\\$&")}%`;
    conds.push(or(ilike(soarPlaybooks.name, like), ilike(soarPlaybooks.description, like), ilike(soarPlaybooks.category, like))!);
  }
  return conds.length ? and(...conds) : undefined;
}

/** The query string → a filter. Limit is 1..500 when given (the storage default applies otherwise). */
export function parseSoarPlaybookFilter(q: Record<string, unknown>): SoarPlaybookFilter {
  const str = (k: string) => (typeof q[k] === "string" ? String(q[k]).trim() : "");
  const bool = (k: string) => (str(k) === "true" ? true : str(k) === "false" ? false : undefined);
  const int = (k: string, lo: number, hi: number) => {
    const n = parseInt(str(k), 10);
    return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : undefined;
  };
  return {
    search: str("search").slice(0, 200) || undefined,
    category: str("category").slice(0, 100) || undefined,
    enabled: bool("enabled"),
    template: bool("template"),
    limit: int("limit", 1, 500),
    offset: int("offset", 0, 1_000_000),
  };
}
