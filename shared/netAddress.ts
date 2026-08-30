/**
 * IPv4 / IPv6 / CIDR grammar, shared by every ingress path that stores an address.
 *
 * Three v78 findings had the same shape: a column the UI documents as an IP or a
 * CIDR is a plain `text` column, `createInsertSchema` faithfully reproduces "any
 * string", and so `POST /api/network-assets {"ipAddress":"not-an-ip"}` and
 * `POST /api/siem/log-sources {"sourceIp":"not-an-ip"}` both returned 2xx and
 * persisted the garbage. The storage type was never the contract; the UI's label
 * was. This module is that contract, in one place, so REST, PATCH, the CSV
 * importers and any future automation cannot each drift their own version of it.
 *
 * Deliberately dependency-free (no `net`, no npm parser) — `shared/` is imported
 * by the browser bundle as well as the server, so it must run in both.
 *
 * Strictness notes, all of them chosen to reject ambiguity rather than guess:
 *   - Leading zeros in an IPv4 octet are REJECTED (`010.1.1.1`). Some resolvers
 *     read a leading zero as octal, so the same text means two addresses.
 *   - An IPv6 zone index (`fe80::1%eth0`) is REJECTED: it names a local interface,
 *     which is meaningless as a stored device identity on another host.
 *   - A CIDR REQUIRES an explicit prefix length. A bare address in a range field is
 *     ambiguous (host route? typo? /24 the author forgot?), and guessing is how a
 *     range silently covers more or less than its author wrote. `isIpOrCidr`
 *     accepts either form; `isCidr` accepts only the explicit one.
 *   - Host bits are NOT required to be zero (`10.0.0.5/24` parses). Operators
 *     routinely record a segment by an address inside it, and rejecting that would
 *     fail valid imports for no integrity gain.
 */

/** One IPv4 octet: 0-255, no leading zeros, at most 3 digits. */
function isOctet(part: string): boolean {
  if (!/^\d{1,3}$/.test(part)) return false;
  if (part.length > 1 && part[0] === "0") return false;
  return Number(part) <= 255;
}

/** Dotted-quad IPv4, e.g. `10.0.0.1`. */
export function isIPv4(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const parts = value.split(".");
  return parts.length === 4 && parts.every(isOctet);
}

/**
 * Count the 16-bit groups a colon-separated run represents, or null if any group
 * is malformed. An embedded IPv4 tail (`::ffff:192.168.1.1`) counts as two groups.
 *
 * `allowV4Tail` must be false for the run to the LEFT of a `::`, because such a run
 * does not end the address. Judging "final position" per-run instead of per-address
 * accepted `1.2.3.4::`, which is not an IPv6 address (net.isIP agrees).
 */
function groupCount(parts: string[], allowV4Tail: boolean): number | null {
  let n = 0;
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (p.includes(".")) {
      if (!allowV4Tail || i !== parts.length - 1) return null;
      if (!isIPv4(p)) return null;
      n += 2;
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null;
      n += 1;
    }
  }
  return n;
}

/** IPv6, including `::` compression and a v4-mapped tail. No zone index. */
export function isIPv6(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const s = value;
  if (s.length === 0 || s.length > 45) return false;
  if (s.includes("%")) return false;

  const first = s.indexOf("::");
  if (first === -1) {
    // No compression: exactly 8 groups, and a lone leading/trailing colon (which
    // would produce an empty group) is rejected by groupCount's per-group regex.
    const parts = s.split(":");
    if (parts.length < 3) return false;
    return groupCount(parts, true) === 8;
  }
  // At most one `::`. This also rejects `:::` (indexOf 0, lastIndexOf 1).
  if (first !== s.lastIndexOf("::")) return false;

  const left = s.slice(0, first);
  const right = s.slice(first + 2);
  // A single leading/trailing colon beside the `::` (`:::`-adjacent forms such as
  // `1:::2` are already gone above; `:1::` still has to die here).
  if (left.endsWith(":") || right.startsWith(":")) return false;

  // Only the right-hand run ends the address, so only it may carry a v4 tail.
  const l = left === "" ? 0 : groupCount(left.split(":"), false);
  const r = right === "" ? 0 : groupCount(right.split(":"), true);
  if (l === null || r === null) return false;
  // `::` stands for one or more zero groups, so the written groups can total 7.
  return l + r <= 7;
}

/** Either address family, without a prefix. */
export function isIpAddress(value: unknown): boolean {
  return isIPv4(value) || isIPv6(value);
}

/**
 * `address/prefix` with an explicit, in-range prefix length.
 * IPv4 accepts /0../32, IPv6 /0../128.
 */
export function isCidr(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const slash = value.lastIndexOf("/");
  if (slash <= 0 || slash === value.length - 1) return false;
  const addr = value.slice(0, slash);
  const len = value.slice(slash + 1);
  // No leading zeros, no sign, no "+8" — a prefix length is a plain decimal.
  if (!/^\d{1,3}$/.test(len)) return false;
  if (len.length > 1 && len[0] === "0") return false;
  const bits = Number(len);
  if (isIPv4(addr)) return bits <= 32;
  if (isIPv6(addr)) return bits <= 128;
  return false;
}

/** A bare address or a CIDR — what the "Device IP address or CIDR" fields accept. */
export function isIpOrCidr(value: unknown): boolean {
  return isIpAddress(value) || isCidr(value);
}

/**
 * Normalise the "field left empty" spellings to undefined so an optional address
 * field stays optional. The forms all bind `""` for an untouched input, and the
 * CSV importers hand through whatever the cell held, so `""` and `"   "` must mean
 * "not provided" rather than "provided, and invalid".
 */
export function blankToUndefined(value: unknown): unknown {
  if (typeof value === "string" && value.trim() === "") return undefined;
  return value;
}

/** Human-readable rejection text, reused by every schema so errors read alike. */
export const IP_OR_CIDR_MESSAGE =
  "must be an IPv4 address, an IPv6 address, or a CIDR range (e.g. 10.0.0.5, 2001:db8::1, 10.0.0.0/24)";
export const CIDR_MESSAGE =
  "must be a CIDR range with an explicit prefix length (e.g. 10.0.0.0/24 or 2001:db8::/32)";
