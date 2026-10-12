/**
 * THE DNS RR TYPE REGISTRY, IN ONE PLACE.
 *
 * `dns.question.type` is vocabulary-guarded at two independent read sites —
 * the raw harvest in `server/parsers/common.ts` and the ingest read site in
 * `server/logNormalizer.ts` — because `record_type=login_credential` is a
 * Keeper Security vault entry kind and `qtype="direct"` is a firewall verdict,
 * both of which a permissive capture would have stored as DNS query types.
 * The guard is right and stays.
 *
 * It was WRITTEN TWICE, verbatim, as a 33-entry hand-picked subset of a
 * published registry — and a hand-picked subset omits whatever the picker did
 * not think of. It omitted AXFR and IXFR, which is to say zone transfer: the
 * one DNS query type this product's own detection content hunts for by name.
 *
 *     server/rules/pack06-supply-chain-third-party-risk.ts  "Passive DNS Enumeration via AXFR"
 *     server/rules/pack13-kubernetes-container-advanced.ts   "DNS Zone Transfer Unauthorized"
 *     server/mitreAttackLibrary.ts                           /\b(zone\s+transfer|AXFR|IXFR)\b/i
 *     server/logParsers.ts                                   the ISC BIND detector's own keyword list
 *
 * Both rules match on the `message` text, which is the only thing left when the
 * structured field cannot hold the value: `where dns.question.type = AXFR`
 * answered nothing, for every record, forever. So the rule here is the
 * REGISTRY, not a selection from it, and both read sites import this one copy.
 *
 * LEFT OUT DELIBERATELY, and this is the whole of the judgement in this file:
 * nine registry names that are ordinary words far more likely to arrive as some
 * other product's record kind than as a DNS question — `UINFO`, `UID`, `GID`,
 * `UNSPEC` (reserved, never given a presentation use; `uid` and `gid` are
 * ordinary field names on every POSIX audit record), `SINK`, `WALLET`, `CLA`,
 * `IPN` (private-use and recent registrations whose names are plain English on
 * fintech and logistics records), and `*` (the wildcard spelling of `ANY`,
 * which no vendor writes into a log field). Admitting them would trade a real
 * false-positive risk for query types no DNS telemetry emits.
 *
 * NUMERIC RR CODES ARE STILL REFUSED — `RecordType=15` is not mapped to `MX` on
 * a guess, for the reason `_rawRegistryAdjacentFields` records: nothing on such
 * a record says which product's registry the number indexes. That refusal needs
 * no mapping now, because the vendor that writes the number also writes the
 * name beside it (Zeek: `qtype: 28, qtype_name: "AAAA"`), and the name is what
 * is read.
 */
export const DNS_RR_TYPES: ReadonlySet<string> = new Set([
  "A", "A6", "AAAA", "AFSDB", "AMTRELAY", "ANY", "APL", "ATMA", "AVC", "AXFR",
  "CAA", "CDNSKEY", "CDS", "CERT", "CNAME", "CSYNC", "DHCID", "DLV", "DNAME",
  "DNSKEY", "DOA", "DS", "DSYNC", "EID", "EUI48", "EUI64", "GPOS", "HINFO",
  "HIP", "HTTPS", "IPSECKEY", "ISDN", "IXFR", "KEY", "KX", "L32", "L64", "LOC",
  "LP", "MAILA", "MAILB", "MB", "MD", "MF", "MG", "MINFO", "MR", "MX", "NAPTR",
  "NID", "NIMLOC", "NS", "NSAP", "NSAP-PTR", "NSEC", "NSEC3", "NSEC3PARAM",
  "NULL", "NXT", "OPENPGPKEY", "OPT", "PTR", "PX", "RESINFO", "RKEY", "RP",
  "RRSIG", "RT", "SIG", "SMIMEA", "SOA", "SPF", "SRV", "SSHFP", "SVCB", "TA",
  "TALINK", "TKEY", "TLSA", "TSIG", "TXT", "URI", "WKS", "X25", "ZONEMD",
]);

/**
 * The first candidate value that IS a DNS query type, upper-cased.
 *
 * WHY THE FIRST *KNOWN* ONE AND NOT THE FIRST ONE PRESENT: Zeek's dns.log
 * carries the query type twice — `qtype` is the numeric code point and
 * `qtype_name` is the presentation name — and a reader that stops at the first
 * spelling it finds stops at `qtype: 28`, which the registry then refuses. The
 * record names its own query type in full and the field came back empty. Taking
 * the first candidate the registry recognises reads `AAAA` off the same record
 * and does not depend on the order of the ingest list.
 */
export function firstDnsRrType(candidates: readonly unknown[]): string | undefined {
  for (const c of candidates) {
    if (typeof c !== "string" && typeof c !== "number") continue;
    const up = String(c).trim().toUpperCase();
    if (DNS_RR_TYPES.has(up)) return up;
  }
  return undefined;
}
