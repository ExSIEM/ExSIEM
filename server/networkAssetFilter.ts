/**
 * The WHERE clause the network-asset list and its count share: tenant, an
 * optional segment, and a search over name / hostname / IP / MAC / owner.
 * LIKE wildcards in the term are escaped so "%" and "_" mean themselves.
 *
 * GET /api/network-assets used to answer the newest 1,000 assets as a bare
 * array, and the Assets page rendered every one of them with only a segment
 * filter: on a larger estate the rest were silently gone and nothing could be
 * found by name or IP. The route now takes the term, the segment, limit and
 * offset, and answers X-Total-Count; the page pages by offset.
 */
import { and, eq, ilike, or, type SQL } from "drizzle-orm";
import { networkAssets } from "@shared/schema";

export interface NetworkAssetFilter {
  search?: string;
  segmentId?: string;
  limit?: number;
  offset?: number;
}

export function networkAssetWhere(tenantId?: string, f?: NetworkAssetFilter): SQL | undefined {
  const conds: SQL[] = [];
  if (tenantId) conds.push(eq(networkAssets.tenantId, tenantId));
  if (f?.segmentId) conds.push(eq(networkAssets.segmentId, f.segmentId));
  const term = (f?.search ?? "").trim();
  if (term) {
    const like = `%${term.replace(/[\\%_]/g, "\\$&")}%`;
    conds.push(or(
      ilike(networkAssets.name, like), ilike(networkAssets.hostname, like), ilike(networkAssets.ipAddress, like),
      ilike(networkAssets.macAddress, like), ilike(networkAssets.owner, like),
    )!);
  }
  return conds.length ? and(...conds) : undefined;
}
