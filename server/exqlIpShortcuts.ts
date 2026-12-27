/**
 * The `ip:` shortcut when a query carries more than one.
 *
 * `ip:X` means "X as source OR destination". The parser emits it as an
 * equal-valued sourceIp/destinationIp PAIR marked `ipEither`, and every
 * executor (logs, alerts, offenses, the historical residual pass) detects
 * that pair in the FIRST TWO ip filters and OR-joins it.
 *
 * Only the first `ip:` used to be read at all (a non-global match), so
 * `ip:10.0.0.5 ip:10.0.0.9` — "traffic between these two", and what the
 * plain-English translator writes for it — returned everything touching
 * 10.0.0.5, and `NOT ip:A NOT ip:B` excluded A only. Now:
 *
 *   - the first POSITIVE address keeps the historical pair shape, and is
 *     pushed first so the detectors still find it;
 *   - every other positive address is its own "source OR destination"
 *     `where_or` group (no pair marker);
 *   - every negated address is src!=X AND dst!=X (De Morgan), never marked,
 *     so no detector can OR-join it — OR-ing a negated pair matches every row.
 *
 * tests/exql-every-ip-and-negated-comparison-applies.test.ts runs each shape
 * against seeded rows.
 */
import type { Filter } from "./exqlEngine";

export const IP_SHORTCUT_RE = /\bip:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:\/\d{1,2})?|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){1,7}(?:\/\d{1,3})?)/g;

/** A value that follows one of these belongs to that comparison, not to the address pivot. */
const OPERATOR_BEFORE = /(?:[=<>!,:]|\b(?:contains|not_contains|starts_?with|ends_?with|regex|not_regex|in|not_in|like|ilike|not_like|not_ilike|between|in_referenceset|not_in_referenceset))\s*$/i;
const BARE_IPV4 = /(?<![\w.:/"'-])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.:/"'-])/g;

/**
 * Every address a base segment pivots on: each `ip:` shortcut, and each IPv4
 * address typed by itself. The keyword pass strips a bare address ("handled by
 * the ip: filter"), but only the Log Search translator ever rewrote one to
 * `ip:` — and only when the query had no pipe. Everywhere else
 * (`203.0.113.6 last 7d | stats count`, the ExQL Explorer, the API) the address
 * was removed and nothing took its place, so the search answered with every
 * log of the window. A bare address is now the same condition as `ip:` with
 * that address: source or destination, `NOT` in front of it excludes it.
 * An address inside quotes, the operand of a comparison
 * (`message contains 10.0.0.5`, `sourceIp in 10.0.0.5,10.0.0.6`) or one side of
 * an `OR` is left alone.
 */
export function ipShortcutMatches(text: string): RegExpMatchArray[] {
  const out = Array.from(text.matchAll(IP_SHORTCUT_RE));
  const taken = out.map((m) => [m.index ?? 0, (m.index ?? 0) + m[0].length]);
  for (const m of text.matchAll(BARE_IPV4)) {
    const at = m.index ?? 0;
    if (taken.some(([a, b]) => at >= a && at < b)) continue;
    const before = text.slice(0, at);
    if ((before.match(/"/g)?.length ?? 0) % 2 === 1 || (before.match(/'/g)?.length ?? 0) % 2 === 1) continue;
    if (OPERATOR_BEFORE.test(before)) continue;
    // One side of an OR stays the keyword search it always was (`A OR B`).
    if (/\bOR\s*$/i.test(before) || /^\s*OR\b/i.test(text.slice(at + m[0].length))) continue;
    if (m[1].split(".").some((o) => Number(o) > 255)) continue;
    out.push(m);
  }
  return out.sort((x, y) => (x.index ?? 0) - (y.index ?? 0));
}

/** The match that becomes the OR-joined pair: the first positive single address, else the first match. */
export function primaryIpShortcut(matches: RegExpMatchArray[], negated: (m: RegExpMatchArray) => boolean): RegExpMatchArray | undefined {
  return matches.find((m) => !negated(m) && !m[1].includes("/")) ?? matches[0];
}

/** Base filters and `where_or` groups for every `ip:` after the primary one. */
export function secondaryIpShortcuts(
  matches: RegExpMatchArray[], primary: RegExpMatchArray | undefined, negated: (m: RegExpMatchArray) => boolean,
): { filters: Filter[]; orGroups: Filter[][][] } {
  const filters: Filter[] = [];
  const orGroups: Filter[][][] = [];
  for (const m of matches) {
    if (m === primary) continue;
    const neg = negated(m);
    if (m[1].includes("/")) filters.push({ field: "_cidr", operator: neg ? "!=" : "=", value: m[1] });
    else if (neg) filters.push({ field: "sourceIp", operator: "!=", value: m[1] }, { field: "destinationIp", operator: "!=", value: m[1] });
    else orGroups.push([[{ field: "sourceIp", operator: "=", value: m[1] }], [{ field: "destinationIp", operator: "=", value: m[1] }]]);
  }
  return { filters, orGroups };
}

/**
 * True when the first two ip filters are the POSITIVE pair `ip:X` emits (equal
 * value, both marked, both `=`). Each executor ORs that pair and ANDs every
 * other ip filter; a negated pair must never be OR-joined.
 */
export function isIpEitherPair(fs: readonly Filter[]): boolean {
  return fs.length >= 2 && fs[0].value === fs[1].value && !!fs[0].ipEither && !!fs[1].ipEither
    && fs[0].operator === "=" && fs[1].operator === "=";
}

/**
 * A subnet given to a field that holds one address.
 *
 * `sourceIp:10.0.2.0/24` compares the stored address with the text
 * "10.0.2.0/24". No address equals it, so the search returned nothing, with no
 * word about why — while `net:10.0.2.0/24` and `ip:10.0.2.0/24` are the subnet
 * filters and found 100 events (2026-12-27). The query still runs as written;
 * the result now says what it compared and what the analyst meant.
 */
export function subnetOnAddressFieldWarnings(query: string): string[] {
  const out: string[] = [];
  const rx = /\b(sourceIp|source_ip|srcip|src|destinationIp|destination_ip|dstip|dst|dest)\s*(?::|!?==?)\s*["']?(\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2})\b/gi;
  for (const m of query.matchAll(rx)) {
    const w = `${m[1]} holds a single address, so comparing it with the subnet ${m[2]} matches nothing. For "source or destination inside ${m[2]}" write net:${m[2]}; for one side only, | where cidrmatch("${m[2]}", ${/^d/i.test(m[1]) ? "destinationIp" : "sourceIp"}).`;
    if (!out.includes(w)) out.push(w);
  }
  return out;
}

