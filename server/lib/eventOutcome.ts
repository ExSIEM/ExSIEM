/**
 * What an event says HAPPENED, for the wording of a search's summary.
 *
 * Release report EXSIEM-120-01 (2026-12-27): an exact search returned one
 * event — `action: allow`, level info, a successful sign-in — and the summary
 * beside it said "Authentication failures detected" and recommended reviewing
 * the account lockout policy. The summary was derived from the event's
 * CATEGORY: any result containing an `authentication` row was a failure, any
 * containing a `firewall` row was "Firewall blocks observed".
 *
 * A category says what kind of event it is. Whether it failed is said by its
 * action, its normalized outcome, its Windows event code or — last — the
 * message. This module reads those and counts; the summary states the counts.
 * An event whose outcome is not recorded is counted as unknown and is never
 * called a failure.
 *
 * tests/a-summary-follows-the-outcome.test.ts
 */

export type Outcome = "failure" | "success" | "unknown";

const FAILURE_WORD = /^(?:fail(?:ed|ure)?|den(?:y|ied)|block(?:ed)?|reject(?:ed)?|drop(?:ped)?|invalid|unauthori[sz]ed|forbidden|locked(?:[ _-]?out)?|error|bad[ _-]?password|refused|disallow(?:ed)?)$/i;
const SUCCESS_WORD = /^(?:success(?:ful)?|succeeded|allow(?:ed)?|accept(?:ed)?|permit(?:ted)?|pass(?:ed)?|ok|granted|logged[ _-]?in|authenticated)$/i;
const FAILURE_TEXT = /\b(?:fail(?:ed|ure)s?|invalid (?:user|password|credentials?)|incorrect password|authentication (?:error|denied)|access denied|permission denied|login denied|locked out|account lockout|bad password|unauthori[sz]ed)\b/i;
const SUCCESS_TEXT = /\b(?:accepted (?:password|publickey|keyboard-interactive)|success(?:ful(?:ly)?)?|succeeded|logged in|session opened|authenticated)\b/i;
const WINDOWS_FAILURE = new Set(["4625", "4771", "4776", "4740", "529", "530", "531", "532", "533", "534", "535", "536", "537", "539"]);
const WINDOWS_SUCCESS = new Set(["4624", "4768", "4769", "528", "540"]);

const read = (o: any, path: string): unknown => path.split(".").reduce((v: any, k) => (v == null ? undefined : v[k]), o);
const word = (v: unknown): string => (typeof v === "string" || typeof v === "number" ? String(v).trim() : "");

/** The explicit outcome fields of a row, most specific first. */
function statedOutcome(row: any): Outcome {
  const np = row?.normalizedPayload, rp = row?.rawPayload;
  const stated = [
    read(np, "event.outcome"), np?.["event.outcome"], row?.["event.outcome"], row?.outcome,
    row?.action, read(np, "event.action"), rp?.outcome, rp?.action, rp?.result, rp?.status,
  ].map(word).filter(Boolean);
  for (const s of stated) {
    if (FAILURE_WORD.test(s)) return "failure";
    if (SUCCESS_WORD.test(s)) return "success";
  }
  const code = word(read(np, "event.code") ?? row?.eventId ?? rp?.EventID ?? rp?.event_id);
  if (WINDOWS_FAILURE.has(code)) return "failure";
  if (WINDOWS_SUCCESS.has(code)) return "success";
  return "unknown";
}

/** Did this event fail, succeed, or not say? Stated fields first, then the message. */
export function outcomeOf(row: any): Outcome {
  const stated = statedOutcome(row);
  if (stated !== "unknown") return stated;
  const text = word(row?.message);
  // A failure phrase wins: "Failed password … (previously accepted)" is a failure.
  if (FAILURE_TEXT.test(text)) return "failure";
  if (SUCCESS_TEXT.test(text)) return "success";
  return "unknown";
}

const BLOCK_WORD = /^(?:block(?:ed)?|den(?:y|ied)|drop(?:ped)?|reject(?:ed)?|reset|refused|disallow(?:ed)?)$/i;
const BLOCK_TEXT = /\b(?:DENY|DENIED|BLOCK(?:ED)?|DROP(?:PED)?|REJECT(?:ED)?)\b/;

/** Is this firewall event a block (as opposed to an allowed or merely logged flow)? */
export function isFirewallBlock(row: any): boolean {
  const stated = [row?.action, read(row?.normalizedPayload, "event.action"), row?.rawPayload?.action].map(word).filter(Boolean);
  if (stated.length > 0) return stated.some((s) => BLOCK_WORD.test(s));
  return BLOCK_TEXT.test(word(row?.message));
}

export interface OutcomeCounts {
  authEvents: number; authFailures: number; authSuccesses: number; authUnknown: number;
  firewallEvents: number; firewallBlocks: number;
}

/** Count outcomes over whole rows — call BEFORE a display projection strips the fields. */
export function outcomeCounts(rows: readonly any[]): OutcomeCounts {
  const c: OutcomeCounts = { authEvents: 0, authFailures: 0, authSuccesses: 0, authUnknown: 0, firewallEvents: 0, firewallBlocks: 0 };
  for (const r of rows) {
    if (r?.category === "authentication") {
      c.authEvents++;
      const o = outcomeOf(r);
      if (o === "failure") c.authFailures++; else if (o === "success") c.authSuccesses++; else c.authUnknown++;
    } else if (r?.category === "firewall") {
      c.firewallEvents++;
      if (isFirewallBlock(r)) c.firewallBlocks++;
    }
  }
  return c;
}

/** The summary's sentence about authentication, or null when nothing failed. */
export function authFailureLine(c: OutcomeCounts): string | null {
  if (c.authFailures <= 0) return null;
  return `Authentication failures detected (${c.authFailures.toLocaleString("en-US")} of ${c.authEvents.toLocaleString("en-US")} authentication event${c.authEvents === 1 ? "" : "s"})`;
}

/** The summary's sentence about the firewall, or null when nothing was blocked. */
export function firewallBlockLine(c: OutcomeCounts): string | null {
  if (c.firewallBlocks <= 0) return null;
  return `Firewall blocks observed (${c.firewallBlocks.toLocaleString("en-US")} of ${c.firewallEvents.toLocaleString("en-US")} firewall event${c.firewallEvents === 1 ? "" : "s"})`;
}
