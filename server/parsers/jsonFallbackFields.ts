/**
 * The generic JSON fallback's nested and case-variant field reads.
 *
 * WHY THIS IS ITS OWN MODULE. server/logParsers.ts holds the dispatch for
 * every parser in the product and is capped by the module-size ratchet
 * (tests/module-size-ratchet.test.ts, M-15): its recorded line count may only
 * go down. These reads are where the fallback grows — every audit that finds a
 * product whose peer address or actor was dropped adds a spelling here — so
 * they are the part that most needs somewhere to grow that is not the dispatch
 * file. This is the fourth such move, after the headered-CSV helpers, the
 * generic key=value fallback and the CEF pack.
 *
 * WHAT IT IS. Pure reads off one parsed JSON object, lifted verbatim out of
 * parseJSON's last-resort branch. No dispatch, no normalisation beyond what
 * was already here: the caller still passes every value through safeIp(),
 * normalizeLevel() and the rest. A product that reaches this branch has no
 * parser of its own, so a field is either read here or lost.
 *
 * WHAT DOES NOT BELONG HERE. A key is added only when it is a case or
 * separator sibling of a spelling this fallback already accepts. Keys that
 * merely look plausible (`addr`, `address`, `peerAddress`, `userIp`) are
 * refused — a wrong user or a MAC read as an IP is worse than an empty field,
 * because an empty field cannot be counted while a fabricated one is treated
 * as real. tests/a-field-survives-its-own-spelling.test.ts pins both halves.
 *
 * #StumpIndustriesLLC;)
 */
import { _str } from "./common";

export interface JsonFallbackFields {
  /** Peer address from a nested path (ECS, Okta, GCP, Suricata, MongoDB …). */
  srcIp: string | undefined;
  /** Destination address from a nested path. */
  dstIp: string | undefined;
  /** Principal from a nested path. */
  user: unknown;
  /** Peer address under a case or separator variant of an accepted key. */
  caseSrcIp: string | undefined;
  /** Principal under a case or separator variant of an accepted key. */
  caseUser: string | undefined;
  /** Action from a nested path. */
  action: unknown;
  /** Severity under a case variant, a nested path, or the syslog code. */
  level: string | undefined;
}

/**
 * Envelope keys that a forwarder or a cloud event bus wraps a whole event in.
 *
 * The nested reads below grew as a hand-rolled CROSS-PRODUCT of envelope and
 * key: `detail.sourceIPAddress`, `detail.clientIp` and `detail.callerIp` are
 * read but `detail.source_ip` is not; `data.srcip`, `data.src_ip` and
 * `data.client_ip` are read but `data.ip` is not. Every pair someone happened
 * to hit was added, so the gap is combinatorial rather than a missing spelling,
 * and it widens every time either list grows.
 *
 * Measured with a marker no vendor parser claims, so only this fallback answers:
 * a record carrying `source_ip` and `user` one level down inside any of
 * nineteen real envelope names lost BOTH fields — 0 of 19 found.
 *
 * This replaces the cross-product with one rule: descend into a named envelope
 * and apply the SAME key lists the top level uses. The list is an allow-list
 * with a real product behind each entry — EventBridge `detail`, Splunk HEC
 * `event`, Azure `properties`, Elasticsearch `_source`, Fluentd `record`,
 * Pub/Sub and Datadog `attributes` — and not "any object", because descending
 * into an arbitrary sub-object is how a destination gets read as a source.
 *
 * Applied LAST, after every existing path. Nothing that resolved before
 * resolves differently now; this only fills in where the answer was nothing.
 */
const _ENVELOPE_KEYS = [
  "detail", "data", "event", "properties", "Properties", "attributes", "details",
  "context", "record", "payload", "_source", "body", "entry", "log", "logEvent", "fields",
] as const;

/** Sub-objects worth one more level inside an envelope — ECS under `_source`. */
const _ENVELOPE_SUBKEYS = ["client", "source", "destination", "server", "actor", "user", "request", "http"] as const;

/**
 * `subKeys` is separate from `keys` on purpose. Inside a `client` or `user`
 * sub-object the bare names `ip`, `address` and `name` are unambiguous — ECS
 * writes exactly `client.ip` and `user.name`. At ENVELOPE level they are not:
 * `detail.name` is an event's name, not a person, and reading it as the actor
 * would put a confident wrong principal in the record. So the short names are
 * accepted one level deeper and refused one level up.
 */
function _fromEnvelope(obj: any, keys: readonly string[], subKeys: readonly string[] = []): string | undefined {
  for (const env of _ENVELOPE_KEYS) {
    const inner = obj?.[env];
    if (!inner || typeof inner !== "object" || Array.isArray(inner)) continue;
    for (const k of keys) {
      const v = _str(inner[k]);
      if (v) return v;
    }
    // One more level, for `_source.client.ip` — Filebeat wrapping ECS.
    for (const sub of _ENVELOPE_SUBKEYS) {
      const deeper = inner[sub];
      if (!deeper || typeof deeper !== "object" || Array.isArray(deeper)) continue;
      for (const k of [...keys, ...subKeys]) {
        const v = _str(deeper[k]);
        if (v) return v;
      }
    }
  }
  return undefined;
}

/**
 * Severity, wherever the product put it.
 *
 * The fallback read exactly two spellings — `level` and `severity` — and the
 * schema REQUIRES a level, so everything else did not go missing, it came out
 * `info`. That is worse than an absent field: an empty field cannot be counted,
 * but a confident `info` sits below every alerting threshold while the product
 * plainly said ERROR. Measured: ECS `log.level`, ECS
 * `log.syslog.severity.name`, OTel `severityText`, and even bare `Level`,
 * `LogLevel` and `loglevel` all arrived as `info`.
 *
 * The strings are case and separator siblings of what is already accepted, plus
 * OTel's `severityText`, and go through normalizeLevel like every other string.
 *
 * The one NUMBER accepted here is `log.syslog.severity.code`, and it is mapped
 * explicitly rather than handed to normalizeLevel — because syslog numbers run
 * the OTHER WAY. normalizeLevel reads a bare number on the CEF scale, where
 * higher is worse (10 -> error, 0 -> debug); syslog severity 0 is an EMERGENCY
 * and 7 is debug. Passing the code through would inv­ert it, turning an
 * emergency into a debug line. The syslog3164 parser already decodes the PRI in
 * the correct direction, which is where this mapping comes from.
 *
 * WHAT IS REFUSED, and why it is not an oversight:
 *   - `event.severity` — ECS defines this as the PRODUCT's own severity and
 *     fixes no direction for it, so any reading is a guess.
 *   - `severityNumber` — OTel defines 1..24, which OVERLAPS the CEF range with
 *     the opposite meaning at the bottom: OTel 4 is TRACE, the least severe
 *     thing there is, while 4 on the CEF scale is a warning. A number alone
 *     cannot say which scale it is on.
 */
const _SYSLOG_CODE_LEVEL = ["error", "error", "error", "error", "warn", "warn", "info", "debug"] as const;

function _fallbackLevel(obj: any): string | undefined {
  const named = _str(obj.Level) || _str(obj.LogLevel) || _str(obj.logLevel) || _str(obj.loglevel)
    || _str(obj.Severity) || _str(obj.severityText) || _str(obj.SeverityText)
    || _str(obj.severity_label) || _str(obj.severityLabel)
    || _str(obj?.log?.level) || _str(obj?.log?.syslog?.severity?.name);
  if (named) return named;
  const code = obj?.log?.syslog?.severity?.code;
  if (typeof code === "number" && Number.isInteger(code) && code >= 0 && code <= 7) {
    return _SYSLOG_CODE_LEVEL[code];
  }
  return undefined;
}

/** Read the fallback's nested and case-variant fields off one parsed object. */
export function jsonFallbackFields(obj: any): JsonFallbackFields {
  // Common nested IP paths used by MongoDB (attr.client = "ip:port"),
  // Kibana / ECS (client.ip), Okta-style (client.ipAddress, actor.ipAddress),
  // GCP (requestMetadata.callerIp), Suricata/EVE (data.srcip).
  const srcIp = (() => {
    const cand =
      obj?.attr?.client ?? obj?.attr?.remote ?? obj?.attr?.from
      ?? obj?.client?.ip ?? obj?.client?.ipAddress ?? obj?.client?.address
      ?? obj?.client?.ip_address ?? obj?.actor?.ip_address
      ?? obj?.actor?.ipAddress ?? obj?.actor?.ip
      ?? obj?.requestMetadata?.callerIp
      ?? obj?.data?.srcip ?? obj?.data?.src_ip ?? obj?.data?.client_ip
      ?? obj?.http?.remote_ip ?? obj?.connection?.remote_ip
      ?? obj?.network?.client?.ip
      ?? obj?.req?.remoteAddress ?? obj?.req?.ip ?? obj?.req?.connection?.remoteAddress
      ?? obj?.request?.remote_address ?? obj?.request?.clientIp ?? obj?.request?.remote_ip
      ?? obj?.httpRequest?.remoteIp ?? obj?.httpRequest?.clientIp
      // `typeof null === "object"`, so this guard used to let `"user": null`
      // through and then dereference it — the one place in the parser library
      // that tested for an object without also testing for null. It threw
      // inside the generic reader, which is the LAST thing standing between a
      // record and `raw`: a Gurucul line whose `user` arrived null lost its
      // vendor parser to the throw and then lost the salvage to this one.
      ?? (obj?.user !== null && typeof obj?.user === "object" ? (obj.user.ip_address ?? obj.user.ip) : undefined)
      ?? obj?.Properties?.ClientIP ?? obj?.properties?.clientIP ?? obj?.properties?.clientIp
      ?? obj?.properties?.callerIpAddress ?? obj?.properties?.sourceIPAddress
      ?? obj?.request?.headers?.["x-forwarded-for"] ?? obj?.request?.headers?.["X-Forwarded-For"]
      ?? (Array.isArray(obj?.request?.clientIPs) ? obj.request.clientIPs[0] : undefined)
      ?? (Array.isArray(obj?.clientIps) ? obj.clientIps[0] : undefined)
      ?? (Array.isArray(obj?.sourceIPs) ? obj.sourceIPs[0] : undefined)
      ?? obj?.source?.ip ?? obj?.source?.address
      ?? obj?.client?.address
      ?? obj?.attributes?.ip ?? obj?.attributes?.clientIp ?? obj?.attributes?.client_ip
      ?? obj?.details?.ip ?? obj?.details?.ipAddress ?? obj?.details?.ip_address ?? obj?.details?.clientIp
      ?? (Array.isArray(obj?.asset?.ipv4) ? obj.asset.ipv4[0] : obj?.asset?.ipv4)
      ?? obj?.asset?.ip ?? obj?.asset?.ip_address
      ?? obj?.detail?.sourceIPAddress ?? obj?.detail?.clientIp ?? obj?.detail?.callerIp
      ?? obj?.data?.clientIp ?? obj?.data?.callerIp ?? obj?.data?.client_ip
      ?? obj?.context?.ip ?? obj?.context?.clientIp ?? obj?.context?.client_ip
      ?? (Array.isArray(obj?.records) ? (obj.records[0]?.properties?.clientIp ?? obj.records[0]?.properties?.callerIpAddress ?? obj.records[0]?.callerIpAddress) : undefined);
    if (typeof cand !== "string") return undefined;
    // x-forwarded-for can be 'origin, proxy1, proxy2' — take the first.
    const first = cand.split(",")[0].trim();
    // strip ":port" suffix MongoDB uses ("192.168.1.100:54321")
    return first.replace(/:\d+$/, "");
  })();
  const dstIp = (() => {
    const cand = obj?.server?.ip ?? obj?.destination?.ip ?? obj?.data?.dest_ip ?? obj?.data?.destip;
    if (typeof cand !== "string") return undefined;
    return cand.replace(/:\d+$/, "");
  })();
  const user = obj?.user?.name ?? obj?.actor?.name ?? obj?.actor?.alternateId ?? obj?.attr?.principalName ?? obj?.attr?.user;
  // Casing and spelling variants of keys this fallback ALREADY claims to read.
  // A Citrix ShareFile audit row carries `UserEmail` and `IpAddress` in plain
  // sight, and both were dropped — `ipAddress` was on the list, `IpAddress`
  // was not, so an anonymous external download of a forecast workbook landed
  // with no actor and no address. Products that reach this fallback are by
  // definition the ones with no parser of their own, so the actor is either
  // read here or lost. Only unambiguous actor spellings are added: an email,
  // a UPN, and a bare string `actor` all name the principal who acted. IDs
  // and account/tenant keys are deliberately left out — a wrong user is worse
  // than an empty one, because an empty field cannot be counted while a
  // fabricated one is treated as a real principal.
  // These lists grew one spelling at a time, so they accept a key in one case
  // convention and drop its sibling: `source_ip` was read and `sourceIp` — the
  // canonical name — was not; `client_ip`, `ClientIP` and `clientIP` were read
  // and `clientIp` was not; `remoteIp` was read and `remote_ip` was not. A
  // JSON product with no dedicated parser therefore lost its peer address,
  // which is what IP-keyed thresholds, geo enrichment and threat-intel
  // matching all run on. Measured over 34 real-world spellings: 9 kept, 25
  // lost.
  //
  // Only SIBLINGS of spellings already accepted are added, which makes the
  // existing policy consistent rather than widening it. Deliberately still
  // absent, under the rule the comment below states: `addr` and `address`
  // (could be a MAC, an email or a street), `peerAddress`, `userIp`,
  // `loginIp`, `deviceIp` (no evidence any product sends them), and `hostIp`
  // — which names the ASSET, not the peer, and filing it here would be the
  // same asset-versus-peer confusion the hostname work already had to undo.
  const caseSrcIp = _str(obj.IpAddress) || _str(obj.IPAddress) || _str(obj.ip_address)
    || _str(obj.IP) || _str(obj.SourceIPAddress) || _str(obj.RemoteIp) || _str(obj.remoteIp)
    || _str(obj.sourceIp) || _str(obj.srcIp) || _str(obj.clientIp) || _str(obj.remote_ip)
    || _str(obj.caller_ip) || _str(obj.remoteAddress) || _str(obj.remote_address);
  const caseUser = _str(obj.User) || _str(obj.userEmail) || _str(obj.UserEmail) || _str(obj.user_email)
    || _str(obj.userPrincipalName) || _str(obj.UserPrincipalName)
    || _str(obj.user_principal_name) || _str(obj.upn) || _str(obj.UPN)
    || (typeof obj?.actor === "string" ? obj.actor : undefined);
  const action = obj?.event?.action ?? obj?.event?.outcome ?? obj?.action;
  // The envelope descent runs only where everything above came back empty, so
  // it cannot change an answer that already resolved.
  const envSrcIp = (srcIp || caseSrcIp) ? undefined
    : _fromEnvelope(obj, [...KV_LANE_SRC_IP_KEYS, "sourceIp", "srcIp", "clientIp", "remoteIp",
      "remoteAddress", "ipAddress", "IpAddress", "callerIp", "callerIpAddress", "sourceIPAddress",
      "SourceIP", "srcaddr", "x_forwarded_for", "ip"], ["ip", "address"])
      ?.split(",")[0].trim().replace(/:\d+$/, "");
  const envDstIp = dstIp ? undefined
    : _fromEnvelope(obj, [...KV_LANE_DST_IP_KEYS, "destinationIp", "dstIp", "destIp",
      "destinationAddress", "dstaddr"], ["ip", "address"])?.replace(/:\d+$/, "");
  const envUser = (user || caseUser) ? undefined
    : _fromEnvelope(obj, [...KV_LANE_USER_KEYS, "userName", "Username", "User", "UserName",
      "userEmail", "UserEmail", "user_email", "userPrincipalName", "UserPrincipalName", "accountName"],
      // `name` and `alternateId` are the actor only inside a `user`/`actor`
      // object — ECS `user.name`, Okta `actor.alternateId`.
      ["name", "alternateId", "email"]);
  return {
    srcIp: srcIp ?? envSrcIp,
    dstIp: dstIp ?? envDstIp,
    user: user ?? envUser,
    caseSrcIp, caseUser, action,
    level: _fallbackLevel(obj),
  };
}

// ── The key=value lane's synonyms ────────────────────────────────────────────
// parseLogLine's key=value harvest (server/logParsers.ts) reads these lists.
// They live beside the JSON lane's reads so the two lanes are extended in one
// place: the fallback lanes disagreed about the same logical key more than
// once, and each time the fix reached one encoding and not the other.
export const KV_LANE_USER_KEYS = ["user", "username", "user_name", "usr", "suser", "account", "accountname", "principal", "upn",
  "user_principal_name", "account_name"];
export const KV_LANE_SRC_IP_KEYS = ["src_ip", "srcip", "src", "source_ip", "sourceip", "client_ip", "clientip", "remote_addr", "remoteip",
  // Read by the JSON lane and not here, so the same logical key survived one
  // encoding and not the other.
  "remote_ip", "caller_ip", "callerip", "ip_address", "ipaddress"];
export const KV_LANE_DST_IP_KEYS = ["dst_ip", "dstip", "dst", "dest_ip", "destination_ip", "destip", "target_ip", "server_ip"];
export const KV_LANE_DST_PORT_KEYS = ["dst_port", "dstport", "dport", "dpt", "destination_port", "destport", "server_port",
  // `destport` and `dst_port` were read and `dest_port` was not.
  "dest_port", "destinationport"];
export const KV_LANE_PROTO_KEYS = ["proto", "protocol", "ip_proto", "ipproto", "transport"];
