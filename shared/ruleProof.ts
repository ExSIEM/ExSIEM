/**
 * Has a shipped rule ever been seen to fire on a real record?
 *
 * WHY THIS EXISTS. The coverage report already refuses to call a technique
 * covered when the telemetry its rules need is not arriving. It still called
 * one covered when the telemetry WAS arriving and the only rule for it had never
 * matched anything anyone had fed it — and a third of the library was in that
 * state (tests/fixtures/rule-verification-ledger.json: UNTESTED). A rule that
 * exists, is enabled and has data is not thereby a rule that works; several
 * turned out to match prose no vendor writes.
 *
 * The verification ledger measures each built-in rule against real vendor
 * records with the production matcher. Its verdicts are generated into
 * ./ruleProof.generated.ts by the same run that writes the ledger, so the
 * product states them instead of leaving them in a test fixture.
 *
 *   proven          a real record reached the rule and it fired
 *   producer_gated  no raw line can carry its event (server-built), but a gate
 *                   drives the real producer through the matcher and it fires
 *   unexamined      nothing has ever reached it — unknown, NOT failing
 *   unlisted        not in the ledger: tenant-authored, or shipped switched off
 *                   (the ledger measures the rules that run by default)
 *
 * Proof is of the rule AS SHIPPED, looked up by name. A tenant that edits a
 * built-in rule's conditions keeps the name; the report says so in a caveat
 * rather than pretending the lookup can tell.
 *
 * #StumpIndustriesLLC;)
 */
import { RULE_PROOF, type RuleProofStatus } from "./ruleProof.generated";

export type RuleProof = RuleProofStatus | "unlisted";

export function ruleProofOf(name: string | null | undefined): RuleProof {
  if (!name) return "unlisted";
  return Object.prototype.hasOwnProperty.call(RULE_PROOF, name) ? RULE_PROOF[name] : "unlisted";
}

/** True when the shipped rule has been observed to fire, by a record or by its producer. */
export function isObservedToFire(name: string | null | undefined): boolean {
  const p = ruleProofOf(name);
  return p === "proven" || p === "producer_gated";
}

export function ruleProofCounts(): Record<RuleProofStatus, number> {
  const out: Record<RuleProofStatus, number> = { proven: 0, producer_gated: 0, unexamined: 0 };
  for (const v of Object.values(RULE_PROOF)) out[v]++;
  return out;
}
