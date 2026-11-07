/**
 * One address grammar for every ingest path (audit 110 ING-07 / ING-08).
 *
 * Three hand-written validators disagreed about what an IP address is:
 * `safeIp` (parsers/common.ts) accepted `1::2::3`, `1:2:3:4:5:6:7:8::` and
 * `10.0.0.1/not-a-prefix` because its IPv6 test was "hex and colons with a
 * `::` somewhere" and it never looked at a prefix suffix; the shared merge
 * (pushIngestRow.ts) checked a record's structured address with `net.isIP` but
 * trusted the parser's fallback as-is; and the ExNorm normalizer string-coerced
 * whatever a pushed record carried, so `not-an-ip` and `999.999.999.999` were
 * stored in the typed column and the document alike on the direct push and
 * webhook routes.
 *
 * The standard parser decides here — `net.isIP`, i.e. the same grammar Node's
 * sockets use — after two deliberate normalisations both callers already
 * documented:
 *
 *   · IPv4-mapped IPv6 (`::ffff:10.0.0.1`) is the bare IPv4: a dual-stack
 *     listener writes it for a plain IPv4 peer, and IP-keyed thresholds must
 *     see one address whichever form the log used.
 *   · An IPv6 zone index (`fe80::1%eth0`) is local-interface scope, not part
 *     of the address; it is removed.
 *
 * `endpointIp` is for the columns that hold a CONNECTION ENDPOINT
 * (source_ip / destination_ip, and the document's source.ip /
 * destination.ip): a network prefix is not an endpoint, so a CIDR is refused.
 * `addressOrCidr` keeps a well-formed prefix — the parser-level contract
 * `safeIp` has always had for vendors that log a rule's network — but
 * validates both halves.
 *
 * Pure; no I/O.
 */
import { isIP } from "node:net";

const MAPPED_V4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i;

/** Mapped-IPv4 → IPv4, zone stripped, brackets removed; `undefined` when not an address. */
function canonicalAddress(raw: string): string | undefined {
  let s = raw;
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (s.includes(":") && s.includes("%")) s = s.replace(/%[0-9A-Za-z._-]+$/, "");
  const mapped = MAPPED_V4.exec(s);
  if (mapped) s = mapped[1];
  return isIP(s) !== 0 ? s : undefined;
}

/**
 * A connection endpoint's address, or `undefined`. Strings only (a number or
 * an object is never an address); trimmed; no CIDR.
 */
export function endpointIp(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim();
  if (!s || s.includes("/")) return undefined;
  return canonicalAddress(s);
}

/**
 * An address, or an address with a well-formed prefix length (`/0`–`/32` for
 * IPv4, `/0`–`/128` for IPv6). Everything else is `undefined`.
 */
export function addressOrCidr(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim();
  if (!s) return undefined;
  const slash = s.indexOf("/");
  if (slash < 0) return canonicalAddress(s);
  const addrPart = s.slice(0, slash);
  const prefix = s.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefix)) return undefined;
  // A mapped prefix keeps its IPv4 meaning only if it is an IPv4 prefix length.
  const addr = canonicalAddress(addrPart);
  if (!addr) return undefined;
  const max = isIP(addr) === 4 ? 32 : 128;
  return Number(prefix) <= max ? `${addr}/${prefix}` : undefined;
}
