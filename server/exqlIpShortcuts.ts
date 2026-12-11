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
