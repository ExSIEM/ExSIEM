/**
 * A playbook runs at most once per EVENT — and every distinct playbook an
 * event matches still runs.
 *
 * Several correlation rules can match one log line (a mimikatz execution
 * matches five), and each writes its own alert. The pipeline used to dedup the
 * whole SOAR fan-out per event: the first alert to dispatch marked the event
 * done BEFORE anyone knew which playbooks it matched. A playbook keyed on one
 * rule (`ruleNames: ["Shadow Copies"]`, the out-of-box "Malware Outbreak
 * Response") then ran only if THAT rule's alert happened to dispatch first; if
 * a generic critical rule on the same event won the race, its alert matched no
 * ruleNames playbook and the "Shadow Copies" alert was suppressed as a repeat.
 *
 * So the key is (tenant, event, playbook), claimed inside checkPlaybookTriggers
 * after the playbook's own trigger conditions have matched. Claim-and-mark is
 * synchronous, so two alerts on one event racing through the async trigger
 * path cannot both claim the same playbook.
 *
 * Per worker and bounded (TTL + hard cap), like the notification dedup it was
 * split from: every rule matching an event is evaluated in one worker's flush.
 */
const TTL_MS = 10 * 60 * 1000;
const MAX = 20_000;
const _claimed = new Map<string, number>();

function keyOf(tenantId: string, eventKey: string, playbookId: string): string {
  return `${tenantId}\u0000${eventKey}\u0000${playbookId}`;
}

/** True when this playbook may run for this event (and it is now claimed); false when it already ran for it. */
export function claimPlaybookForEvent(tenantId: string, eventKey: string | null | undefined, playbookId: string): boolean {
  if (!eventKey) return true; // no event identity — never suppress
  const k = keyOf(tenantId, eventKey, playbookId);
  const now = Date.now();
  const at = _claimed.get(k);
  if (at !== undefined && now - at < TTL_MS) return false;
  if (_claimed.size >= MAX) {
    const cutoff = now - TTL_MS;
    for (const [kk, v] of _claimed) {
      if (v < cutoff) _claimed.delete(kk);
      if (_claimed.size < MAX * 0.8) break;
    }
    if (_claimed.size >= MAX) _claimed.clear();
  }
  _claimed.set(k, now);
  return true;
}

/** Give a claim back — the run never started (a database error), so a later alert on the event may try again. */
export function releasePlaybookForEvent(tenantId: string, eventKey: string | null | undefined, playbookId: string): void {
  if (eventKey) _claimed.delete(keyOf(tenantId, eventKey, playbookId));
}

/** Test hook. */
export function _resetPlaybookEventDedup(): void { _claimed.clear(); }
