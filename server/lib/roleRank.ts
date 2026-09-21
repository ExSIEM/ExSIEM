/**
 * The role ladder, and nothing else.
 *
 * WHAT WENT WRONG. `server/rbac.ts` owns the ordered privilege levels, and it
 * also imports `./db` at the top of the file to read the custom-role table. ES
 * module imports are hoisted, so importing *anything* from rbac — including the
 * five-element ordering and the pure comparison that reads it — executes
 * `server/db.ts`, which throws when `DATABASE_URL` is unset. Two DB-free gates
 * went red on CI the moment `server/liveLogBus.ts` imported `roleAtLeast` from
 * there for the SSE role-loss check, and `liveLogBus.ts`'s own header says it is
 * on the ingest hot path and must not pull the storage layer in.
 *
 * So the ladder lives here: no imports, no I/O, nothing to configure.
 * `server/rbac.ts` re-exports all three so every existing caller is unchanged,
 * and a module that needs only the comparison can take it without taking a
 * database with it.
 *
 * ONE SPELLING. The order is declared once, here. A second copy inlined into a
 * caller to dodge the import is the failure this module exists to prevent:
 * privilege ordering that disagrees with itself is a security defect, not a
 * style problem.
 *
 * #StumpIndustriesLLC;)
 */

export type Role = "viewer" | "analyst" | "content_developer" | "admin" | "superadmin";

/** Ordered privilege levels — higher index = more privilege. */
export const ROLE_ORDER: Role[] = ["viewer", "analyst", "content_developer", "admin", "superadmin"];

/** True when `userRole` meets or exceeds `minimumRole`. */
export function roleAtLeast(userRole: string | null | undefined, minimumRole: Role): boolean {
  // An unknown or absent role reads as viewer — fail-safe, minimal privilege.
  const userIdx = ROLE_ORDER.indexOf((userRole ?? "viewer") as Role);
  const minIdx = ROLE_ORDER.indexOf(minimumRole);
  return userIdx >= 0 && minIdx >= 0 && userIdx >= minIdx;
}
