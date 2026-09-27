/**
 * The WHERE clause the UEBA profile list and its count share: tenant, risk
 * level and a search over username / email / department. LIKE wildcards in
 * the term are escaped so "%" and "_" mean themselves.
 *
 * The User Profiles page used to fetch the first 500 profiles (riskScore
 * DESC) and run its search box over them in the browser, so on a tenant with
 * more than 500 profiles the rest could not be found at all. The route now
 * takes the term and answers X-Total-Count, and the page pages by offset.
 */
import { and, eq, ilike, or, type SQL } from "drizzle-orm";
import { uebaUserProfiles } from "@shared/schema";

export function uebaProfileWhere(tenantId?: string, riskLevel?: string, search?: string): SQL | undefined {
  const conds: SQL[] = [];
  if (tenantId) conds.push(eq(uebaUserProfiles.tenantId, tenantId));
  if (riskLevel) conds.push(eq(uebaUserProfiles.riskLevel, riskLevel));
  const term = (search ?? "").trim();
  if (term) {
    const like = `%${term.replace(/[\\%_]/g, "\\$&")}%`;
    conds.push(or(ilike(uebaUserProfiles.username, like), ilike(uebaUserProfiles.email, like), ilike(uebaUserProfiles.department, like))!);
  }
  return conds.length ? and(...conds) : undefined;
}
