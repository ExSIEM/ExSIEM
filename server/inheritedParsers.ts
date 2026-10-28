/**
 * Custom parsers across the tenant hierarchy (phase 2b, policy propagation):
 * what a tenant's API lists and answers by id, on the model
 * server/inheritedContent.ts sets for detection rules.
 *
 * THE ENGINE already parses a child's events with the parsers it inherits:
 * server/customParserEngine.ts places a propagated parser — the same
 * compiled object — in the bucket of every tenant its owner's links reach,
 * and its match counter lands on the owner's row. This module is the API's
 * half: an inherited parser is listed in the child only when every link on
 * the path has parent_visible_to_child on, read-only, under the child's own
 * tenant id with the owner's NAME — never the owner's tenant id, never its
 * author, never the match counter the owner's row keeps for the estate.
 * While hidden it is a 404 by id, as if it did not exist, and still parses.
 * A NULL-tenant parser is a platform parser, which every tenant already
 * sees as "Global": a different thing, untouched here.
 */
import { and, eq, inArray } from "drizzle-orm";
import { db } from "./db";
import { customParsers } from "@shared/schema";
import {
  PARSER_CONTENT, answerInheritedReadOnly, inheritedRowFor, inheritedRowsFor, optOutCountsFor, presentInherited,
  propagationFactsFor, tenantNames, type InheritedRow,
} from "./inheritedContent";

export type ParserRow = typeof customParsers.$inferSelect;

const loadPropagated = async (owners: string[]): Promise<ParserRow[]> =>
  db.select().from(customParsers)
    .where(and(inArray(customParsers.tenantId, owners), eq(customParsers.appliesToChildren, true), eq(customParsers.isEnabled, true)))
    .orderBy(customParsers.priority)
    .limit(1000);

/** The inherited parser a child may SEE, by id — null while hidden, not reaching, or unknown. */
export async function inheritedParserFor(viewer: string, id: string): Promise<{ item: InheritedRow<ParserRow>; ownerName: string | null } | null> {
  return inheritedRowFor<ParserRow>(viewer, PARSER_CONTENT, async (visibleOwners) => {
    const [row] = await db.select().from(customParsers)
      .where(and(eq(customParsers.id, id), inArray(customParsers.tenantId, visibleOwners), eq(customParsers.appliesToChildren, true)))
      .limit(1);
    return row ?? null;
  });
}

/** The shape an inherited parser takes in a CHILD's response: no author, and none of the owner's estate-wide match statistics. */
export function presentInheritedParser(item: InheritedRow<ParserRow>, viewer: string, ownerName: string | null): Record<string, unknown> {
  return {
    ...presentInherited(item, viewer, ownerName, ["createdBy"]),
    matchCount: null, lastMatchAt: null, errorCount: null, lastError: null,
  };
}

/** The rows a tenant's list carries beyond its own and the platform-global ones: the inherited parsers it may see, presented. */
export async function inheritedParserRowsFor(tenantId: string): Promise<Record<string, unknown>[]> {
  const { scope } = await propagationFactsFor(tenantId);
  if (scope.visibleOwners.length === 0) return [];
  const inherited = await inheritedRowsFor<ParserRow>(tenantId, PARSER_CONTENT, loadPropagated, { visibleOnly: true, scope });
  const names = await tenantNames(inherited.map((r) => r.ownerTenantId));
  return inherited.map((item) => presentInheritedParser(item, tenantId, names.get(item.ownerTenantId) ?? null));
}

/** An own propagated row's reach and opt-outs, for the owner's list. */
export async function ownParserMarks(tenantId: string, rows: ParserRow[]): Promise<Map<string, { inheritedBy: number; optOutCount: number }>> {
  const out = new Map<string, { inheritedBy: number; optOutCount: number }>();
  const { targets } = await propagationFactsFor(tenantId);
  const propagated = rows.filter((r) => r.tenantId === tenantId && r.appliesToChildren);
  const counts = targets.length && propagated.length ? await optOutCountsFor(propagated.map((r) => r.id), PARSER_CONTENT) : new Map<string, number>();
  for (const r of rows) {
    const mine = r.tenantId === tenantId && r.appliesToChildren;
    out.set(r.id, { inheritedBy: mine ? targets.length : 0, optOutCount: mine ? (counts.get(r.id) ?? 0) : 0 });
  }
  return out;
}

/**
 * The answer for a write to a parser the tenant does not own: 403 for an
 * inherited parser it may see (saying where to change it), the 404 it
 * always was for anything else — a hidden inherited parser included.
 */
export async function answerParserNotOwned(res: any, tenantId: string | null | undefined, id: string): Promise<void> {
  const hit = tenantId ? await inheritedParserFor(tenantId, id).catch(() => null) : null;
  if (hit) return answerInheritedReadOnly(res, PARSER_CONTENT, hit);
  res.status(404).json({ error: "Parser not found" });
}
