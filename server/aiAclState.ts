/**
 * The three answers an AI access-control lookup can give — and why two of them
 * used to be one.
 *
 * `getAllowedModelIds()` and `getAllowedTaskTypes()` both returned `Set | null`,
 * where `null` meant "this user has no rows, so they are unrestricted". Both also
 * returned `null` from their catch blocks, so `null` ALSO meant "the query
 * failed and we have no idea". Every consumer read `null` as unrestricted:
 *
 *     const allowed = await getAllowedModelIds(userId);
 *     if (allowed) enabled = enabled.filter(m => allowed.has(m.id));
 *
 * That is a fail-open authorization control. A user deliberately confined to one
 * approved model — for data residency, for cost, for an approved-provider policy
 * — silently gained the whole tenant model set during an ACL-table or database
 * error, which is precisely the moment the restriction matters most. The task
 * ACL had the identical shape, so a user confined to `log_search` could invoke
 * any AI task while the table was unreachable.
 *
 * The model ACL's own docstring argued this was safe because "tenant isolation
 * still applies; this layer only narrows further". Tenant isolation does still
 * apply, and that is not the boundary being crossed: the one that fails is the
 * per-user governance boundary, and it fails silently, in the open direction.
 *
 * So the states are named. A consumer that cannot obtain an answer must deny;
 * it can no longer confuse "no restriction" with "no answer" because they are
 * no longer the same value.
 *
 * WHAT DENYING COSTS. An ACL-table outage now disables AI features for
 * unrestricted users too — on an error we genuinely cannot tell an unrestricted
 * user from a restricted one, because the rows are what distinguishes them. That
 * is the correct trade for an authorization control, and the blast radius is
 * bounded: this is one indexed single-table read on the pool the request is
 * already using, so if it fails the database is broadly unavailable and the AI
 * path is impaired regardless. It is logged at error, not warn, so the condition
 * is visible rather than a silent feature outage.
 *
 * #StumpIndustriesLLC;)
 */

/** An access-control answer. `unavailable` is NOT `unrestricted`. */
export type AclState =
  | { status: "unrestricted" }
  | { status: "restricted"; allowed: Set<string> }
  | { status: "unavailable"; reason: string };

export const ACL_UNRESTRICTED: AclState = { status: "unrestricted" };

/** True when the state permits this id. `unavailable` permits nothing. */
export function aclPermits(state: AclState, id: string): boolean {
  if (state.status === "unrestricted") return true;
  if (state.status === "restricted") return state.allowed.has(id);
  return false;
}

/**
 * Narrow a candidate list by an ACL state.
 *
 * `unavailable` yields the EMPTY list rather than the input — the whole point of
 * the tri-state is that an unanswered authorization question denies.
 */
export function aclFilter<T>(state: AclState, items: T[], idOf: (item: T) => string): T[] {
  if (state.status === "unrestricted") return items;
  if (state.status === "unavailable") return [];
  return items.filter((i) => state.allowed.has(idOf(i)));
}

/** True only when we positively determined the user carries no restriction. */
export function aclIsKnownUnrestricted(state: AclState): boolean {
  return state.status === "unrestricted";
}
