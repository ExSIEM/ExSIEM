/**
 * Generic key=value fallback (dispatch step 30).
 *
 * vendor-specific marker (devname=, ESM-NSM, hostname=fortinet…). If the line
 * is unambiguously key=value-shaped but matches no vendor signature, harvest
 * the IPs / action / msg / port at least so the gate sees the threat text and
 * doesn't drop the line as opaque unknown. Uses the same key-position slicing
 * as parseCEF / parseFortinet so msg= values can span spaces.
 * Gate at 2 pairs (not 3) — short kv lines like `src=… action=deny` are common
 * from minimal firewall logs. Returns null below the pair gate so the affinity
 * memo's miss-fallthrough contract holds. (Underscore-prefixed on purpose: the
 * parser-count consistency test counts `function parse[A-Z]` definitions.)
 *
 * Lifted verbatim out of server/logParsers.ts under the module-size ratchet
 * (tests/module-size-ratchet.test.ts, M-15): the dispatcher is its only
 * caller, and tests/security-regression.test.ts reads the parser corpus, so
 * its pins follow the code here. Underscore-prefixed on purpose: the
 * parser-count consistency gate counts `function parse[A-Z]` definitions.
 */
import { NormalizedLog, USER_PROSE_STOPWORDS, _keyRe, normalizeAction, safeIp, safePort, safeProto, safeUser } from "./common";
import { KV_LANE_DST_IP_KEYS, KV_LANE_DST_PORT_KEYS, KV_LANE_PROTO_KEYS, KV_LANE_SRC_IP_KEYS, KV_LANE_USER_KEYS } from "./jsonFallbackFields";

export function _parseKvGenericFallback(text: string, raw?: string): NormalizedLog | null {
  if ((text.match(/\b\w+=/g) || []).length < 2) return null;
  const fields: Record<string, string> = {};
  // Hyphens are ordinary in vendor kv keys (Proofpoint `hops-ip=`, HAProxy
  // `client-ip=`). Excluding them meant `hops-ip=203.0.113.45` keyed as plain
  // `ip` — with the orphaned `hops-` glued onto the PREVIOUS value — so the
  // first hyphenated key on a line silently claimed a generic slot in the
  // lookups below (`ip`, `host`, `port`…) and mis-assigned the address.
  const KEY = /\b(\w[\w.-]*)=/g;
  const bounds: Array<{ key: string; valStart: number; matchStart: number }> = [];
  for (const m of text.matchAll(KEY)) {
    bounds.push({ key: m[1], valStart: m.index! + m[0].length, matchStart: m.index! });
  }
  for (let bi = 0; bi < bounds.length; bi++) {
    const start = bounds[bi].valStart;
    const end = bi + 1 < bounds.length ? bounds[bi + 1].matchStart : text.length;
    let v = text.slice(start, end).trim();
    // Strip surrounding quotes if present
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    if (v && fields[bounds[bi].key] === undefined) fields[bounds[bi].key] = v;
  }
  // Lookups below are spelled with underscores; fold `client-ip` → `client_ip`
  // so hyphenated and underscored spellings of the same key resolve alike.
  // The original spelling stays in `fields` for the reconstructed message.
  const f: Record<string, string> = {};
  for (const [k, v] of Object.entries(fields)) {
    const nk = k.toLowerCase().replace(/-/g, "_");
    if (f[nk] === undefined) f[nk] = v;
  }
  const rawSip = f["src"] ?? f["srcip"] ?? f["src_ip"] ?? f["sourceip"]
            ?? f["client"] ?? f["client_ip"] ?? f["clientip"]
            ?? f["rhost"] ?? f["remote_addr"] ?? f["remoteaddr"]
            ?? f["remote"] ?? f["remote_ip"] ?? f["remoteip"]
            ?? f["peer"] ?? f["peeraddr"] ?? f["addr"]
            ?? f["hops_ip"]
            ?? f["ip"]
            ?? f["host"];
  // Only treat as a source IP if the value parses as IPv4 or IPv6 —
  // bare 'addr=0x100' / 'host=server01' shouldn't poison sourceIp.
  const _isIp = (v: string | undefined): v is string =>
    typeof v === "string" && (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v) || /^[0-9a-fA-F:]+:[0-9a-fA-F:]*$/.test(v));
  // Last resort for the long tail of vendor spellings this fixed list cannot
  // enumerate: take the first key that NAMES itself a client/source address and
  // whose value actually parses as one. Name-gated so a `dst_ip=` or a bare
  // numeric field can never be promoted to sourceIp.
  const _named = _isIp(rawSip) ? undefined : Object.entries(f).find(
    ([k, v]) => /(?:^|_)(?:src|source|client|remote|peer|orig|hops)[a-z0-9_]*(?:ip|addr|address)$/.test(k) && _isIp(v),
  )?.[1];
  const sip = _isIp(rawSip) ? rawSip : _named;
  const dip = f["dst"] ?? f["dstip"] ?? f["dst_ip"] ?? f["destinationip"]
           ?? f["serverip"] ?? f["server_ip"];
  const port = f["dstport"] ?? f["dst_port"] ?? f["port"];
  const action = f["action"] ?? f["status"] ?? f["outcome"];
  // Prefer explicit msg/message/description; otherwise synthesize
  // something descriptive from the structured fields rather than dumping
  // the raw line. Helps the scorer see the security signal.
  // When there is no msg= to lead with, the old synthesis emitted ONLY the
  // action and the address tuple — a Zscaler block whose `threatname=` carried
  // "Win32.Trojan.Generic" became the message "Blocked src=… dst=…", with the
  // malware name nowhere a rule could read it. The tuple stays as the readable
  // lead; the remaining pairs follow so nothing is discarded.
  const synthesisedLead = action
    ? `${action}${sip ? ` src=${sip}` : ""}${dip ? ` dst=${dip}` : ""}${port ? ` port=${port}` : ""}`
    : "";
  // This is the LAST parser to see a line, so whatever it drops is dropped for
  // good. Collapsing the record down to the msg= value alone did exactly that:
  // a Proofpoint filter log whose `msg=1of1` is an SMTP segment counter became
  // the message "1of1", while `cmd=data rule=allowed action=continue
  // module=access` — the only fields a detection rule could match — never
  // reached the message column. Lead with the explicit description, then carry
  // the remaining pairs verbatim.
  const explicit = f["msg"] ?? f["message"] ?? f["description"];
  const MSG_KEYS = new Set(["msg", "message", "description"]);
  const rest = Object.keys(fields)
    .filter((k) => !MSG_KEYS.has(k.toLowerCase()))
    .map((k) => `${k}=${fields[k]}`)
    .join(" ");
  const lead = explicit ?? synthesisedLead;
  const message = (lead ? (rest ? `${lead} ${rest}` : lead) : text).substring(0, 2000);
  return {
    timestamp: new Date(),
    source: "kv",
    level: /error|fail|denied|blocked|reject|deny/i.test(action + " " + message) ? "warn" : "info",
    category: action && /deny|block|reject|drop/i.test(action) ? "firewall" : "general",
    message,
    sourceIp: safeIp(sip),
    destinationIp: safeIp(dip),
    port: safePort(port),
    action,
    user: safeUser(f["user"] ?? f["username"] ?? f["suser"]),
    rawLine: raw ?? text,
    parserUsed: "kv-generic",
  };
}

// ── Public entry point — applies action normalization across all parsers ──────

/** Parsers that mean "nobody claimed this" — reaching one is a fallthrough, not
 *  a vendor identification. */

// The backfill's lookup pattern for one key, compiled once (see _keyRe).
const _backfillReCache = new Map<string, RegExp>();
const _backfillSrc = (k: string): string => `(?:^|[\\s,;(\\[])${k}\\s*[=:]\\s*(?:"([^"\\n]{1,128})"|([^\\s",;)\\]]+))`;

/**
 * The key=value backfill parseLogLine runs on every non-JSON record after the
 * vendor parser: it fills ONLY the fields the parser left empty, from the
 * record's own `key=value` / `key: value` pairs, through safeIp/safeUser/
 * safePort so a malformed value is dropped rather than written through as a
 * bogus grouping key. Moved here verbatim from server/logParsers.ts (module-
 * size ratchet); each rule's history is in the comments below.
 */
export function harvestKvBackfill(line: string, result: NormalizedLog): void {
  // The value class accepted an OPENING quote and then forbade whitespace, so
  // a quoted value was cut at its first space — and this backfill is what
  // fills the user column for every non-JSON record whose parser left it
  // empty. `user_name="John Doe"` arrived as "John": a principal that joins
  // to nothing, splits a threshold window, and reads as a different person.
  //
  // Whitespace still ends an UNQUOTED value, which is load-bearing — without
  // it `user=jdoe action=login` would file "jdoe action=login" — so spaces
  // are admitted only where the record delimited the value itself and
  // therefore said where it ends. The same helper harvests IPs and ports,
  // where the bare branch is the only one that ever matches, so those are
  // untouched by construction.
  const kv = (keys: string[]): string | undefined => {
    for (const k of keys) {
      const m = _keyRe(_backfillReCache, k, _backfillSrc).exec(line);
      const v = m?.[1] ?? m?.[2];
      if (v) return v;
    }
    return undefined;
  };
  if (!result.user) {
    const u = safeUser(kv(KV_LANE_USER_KEYS));
    if (u) result.user = u;
  }
  // Space-separated principal, e.g. CUPS' `Sent 3 pages … for user alice`.
  // Kept separate from the `key=value` harvest above and much tighter, because
  // "user" followed by a space is also ordinary English: "no user found",
  // "the user was notified". A stopword guard rejects those rather than
  // writing `found` in as a grouping key — a wrong `user` is worse than an
  // absent one, since it splits a threshold window instead of leaving it empty.
  if (!result.user) {
    const m = /(?:^|[\s,;(\[])(?:for\s+)?user(?:name)?\s+([A-Za-z0-9._\\@-]{2,64})(?=[,;)\]\s]|$)/i.exec(line);
    const cand = m?.[1];
    // The stop-list is shared with the generic syslog parser's own harvest of
    // this shape (server/parsers/common.ts). It used to be a separate copy
    // here, missing "directory" among others, so a word stopped there still
    // arrived through this path: "for the user directory service" wrote
    // `directory` into the user column of a record that names no principal.
    if (cand && !USER_PROSE_STOPWORDS.test(cand)) {
      const u = safeUser(cand);
      if (u) result.user = u;
    }
  }
  if (!result.sourceIp) {
    const ip = safeIp(kv(KV_LANE_SRC_IP_KEYS));
    if (ip) result.sourceIp = ip;
  }
  if (!result.destinationIp) {
    const ip = safeIp(kv(KV_LANE_DST_IP_KEYS));
    if (ip) result.destinationIp = ip;
  }
  if (result.port == null) {
    const pt = safePort(kv(KV_LANE_DST_PORT_KEYS));
    if (pt != null) result.port = pt;
  }
  if (!result.protocol) {
    const pr = safeProto(kv(KV_LANE_PROTO_KEYS));
    if (pr) result.protocol = pr;
  }
  if (!result.hostname) {
    const h = kv(["hostname", "host_name", "dvchost", "dvc", "computername", "device_name", "devname"]);
    // …unless the parser already said this token is the REMOTE PEER. auditd
    // writes `hostname=` for the party that connected, not for the machine
    // being connected to, and files it as `sourceHostname` for that reason.
    // Without this the backfill put it straight back into the asset column —
    // and because it runs ahead of the syslog-header fill below, the server
    // actually named in the header never got the chance. A vendor that means
    // its own device by `hostname=` sets no sourceHostname and is unaffected.
    // …and never when the candidate is the record's own SOURCE ADDRESS. On
    // auditd's PAM records `hostname=` and `addr=` are both the peer and carry
    // the same value, so the asset column came out holding the attacker's IP —
    // identical to sourceIp, which is the tell. A machine is not the address
    // that connected to it, whoever wrote the field.
    const peer = (result.fields as Record<string, unknown> | undefined)?.sourceHostname;
    const isPeer = (peer != null && String(peer) === h) || (result.sourceIp != null && String(result.sourceIp) === h);
    if (h && h.length <= 253 && !isPeer) result.hostname = h;
  }
  if (!result.action) {
    const a = kv(["action", "act", "disposition", "verdict", "outcome"]);
    if (a) result.action = normalizeAction(a);
  }
}
