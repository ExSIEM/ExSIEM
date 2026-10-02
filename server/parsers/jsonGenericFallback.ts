/**
 * The generic JSON fallback — the reader that answers for a JSON record no
 * vendor parser claimed.
 *
 * WHY THIS IS ITS OWN MODULE. There were THREE doors into this fallback and
 * only one of them led to the real reader:
 *
 *   1. the generic-only fast path near the top of parseJSON, which skips the
 *      ~3,000-parser dispatch chain when every top-level key is a universal log
 *      field (`_GENERIC_JSON_KEYS` below),
 *   2. the end of the dispatch chain, where a record no parser claimed lands,
 *   3. the catch, which salvages a record whose vendor parser threw.
 *
 * Doors 1 and 3 called a COPY of the reader that carried the comment "Mirrors
 * the inline fallback at the bottom of parseJSON; shared so the fast-path and
 * the after-chain path produce identical results". It had stopped mirroring it.
 * Door 2 grew for release after release — case-variant and nested peer
 * addresses, the actor, `application`, the destination, port, protocol, action,
 * fifteen message spellings, the severity fallback — and none of that reached
 * the copy, which still read two IP spellings and no user at all.
 *
 * So the answer depended on which door a record came through. Measured, with
 * each record sent twice, once as-is and once with one unclaimed key added to
 * push it off the fast path:
 *
 *   ECS {"@timestamp","log":{"level":"error"},"message"}  fast: info   chain: error
 *   {"@timestamp","log":{"syslog":{"severity":{"name"}}}} fast: info   chain: warn
 *   {"timestamp","app":"nginx","message","level"}         fast: —      chain: application=nginx
 *   {"timestamp","message","fields":{"src_ip","user"}}    fast: —      chain: 198.51.100.22 / alice
 *
 * Six of seven shapes answered differently. The first two are the worst of
 * them: `level` is a REQUIRED column, so an ECS record stating `error` did not
 * arrive without a level — it arrived as `info`, below every alerting
 * threshold, and the shape is Filebeat's default, three keys wide.
 *
 * The salvage door was wrong in the same way, and its own comment overstated
 * it: it promised "the source, level, message, addresses and user" and the copy
 * it called read no user, no destination and no nested level.
 *
 * WHAT KEEPS IT FIXED. One reader, in one place, called by all three doors — so
 * a spelling added here reaches every door by construction rather than by
 * someone remembering the other two exist. A copy is what drifted; the fix is
 * to not have one. tests/one-json-reader-answers-every-door.test.ts asserts the
 * three doors agree, field by field, and that the corpus still parses the same.
 *
 * No corpus line took the fast path — 0 of the corpus's 1,225 top-level JSON
 * objects satisfied its trigger — which is why the drift was invisible to every
 * corpus gate. The gate above exercises both doors directly instead.
 *
 * #StumpIndustriesLLC;)
 */
import {
  NormalizedLog, _ecsDetectionFields, _str, normalizeLevel, safeIp, safePort, safeProto, safeUser,
} from "./common";
import { jsonFallbackFields } from "./jsonFallbackFields";
import { _houseCategory } from "./pack18-pingone";

/**
 * Top-level JSON keys that appear in EVERY generic log shape — and never alone
 * signal a specific vendor parser. If an input's keys are all in this set the
 * dispatch chain is guaranteed to fall through; parseJSON routes it straight
 * here. Real bench: json-minimal {"message":"x","level":"info"} drops from
 * 240µs to ~10µs.
 *
 * The fast path is a performance shortcut, so it must be INDISTINGUISHABLE from
 * the long way round. It is safe only because it calls the same reader.
 */
export const _GENERIC_JSON_KEYS = new Set([
  "message", "msg", "log", "level", "severity", "timestamp", "time", "ts",
  "@timestamp", "created_at", "host", "hostname", "source", "service", "app",
  "application", "category", "type", "facility", "logger", "tag", "tags",
  "fields", "labels", "thread", "pid", "file", "line", "function", "stack",
]);

/** Read a JSON record no vendor parser claimed. The only generic reader. */
export function _buildGenericJsonResult(obj: any, line: string): NormalizedLog {
  // Generic JSON fallback. MongoDB structured logs put the timestamp at
  // t.$date (canonical extended JSON); honor that nested shape too.
  const _rawTs = obj.timestamp || obj.time || obj["@timestamp"] || obj.ts || obj.created_at || obj.eventTime || obj.event_time || obj?.t?.$date || obj?.t?.["$date"];
  // Handle Unix epoch in number AND string form (10-digit = seconds, 13-digit = ms).
  // A string like "1717459200" is otherwise parsed as NaN by new Date().
  const _ts = (() => {
    if (typeof _rawTs === "number") {
      if (_rawTs > 1e9 && _rawTs < 1e11) return new Date(_rawTs * 1000); // seconds
      if (_rawTs >= 1e12 && _rawTs < 1e14) return new Date(_rawTs);       // millis
      return new Date(_rawTs);
    }
    if (typeof _rawTs === "string") {
      const trimmed = _rawTs.trim();
      if (/^\d{10}$/.test(trimmed)) return new Date(parseInt(trimmed, 10) * 1000);
      if (/^\d{13}$/.test(trimmed)) return new Date(parseInt(trimmed, 10));
      return new Date(trimmed);
    }
    return new Date();
  })();
  // The nested and case-variant reads live in a bounded module — see
  // server/parsers/jsonFallbackFields.ts for what may be added to them.
  const { srcIp: _nestedSrcIp, dstIp: _nestedDstIp, user: _nestedUser,
          caseSrcIp: _caseSrcIp, caseUser: _caseUser, action: _nestedAction,
          level: _altLevel } = jsonFallbackFields(obj);
  return {
    timestamp: _ts,
    // `source` is REQUIRED, so a product whose name is under any other key did
    // not arrive empty — it arrived as the literal string "json", which cannot
    // be filtered, grouped or attributed to anything. Splunk's `sourcetype`,
    // CEF's `deviceProduct` and a plain `product` all landed there.
    //
    // Appended AFTER the existing four, not merged into them: the current
    // order prefers a MACHINE name (`hostname`, `host`) over a PRODUCT name,
    // which is arguably backwards for a column that attributes the log
    // source — but changing it moves records that resolve today, so it is a
    // separate decision needing its own evidence. Recorded rather than taken.
    source: _str(obj.source) || _str(obj.hostname) || _str(obj.host) || _str(obj.service)
      || _str(obj.product) || _str(obj.Product) || _str(obj.sourcetype)
      || _str(obj.logSource) || _str(obj.log_source)
      || _str(obj.deviceProduct) || _str(obj.device_product) || _str(obj.serviceName)
      || _str(obj.vendor) || _str(obj.Vendor) || "json",
    // `_altLevel` is last, so a product that states `level` or `severity`
    // outright is unaffected. Without it everything else came out `info` —
    // and the schema requires a level, so that was a confident wrong value
    // sitting below every alerting threshold, not an empty field.
    level: normalizeLevel(_str(obj.level) || _str(obj.severity) || _str(obj.log_level)
      || _str(obj.s) || _altLevel || "info"),
    // Same shape: `category` is REQUIRED, so a record whose product said
    // "authentication" under a different key arrived as "application" — a
    // confident wrong value in a column used for filtering and grouping.
    // `Category`/`Type` are case siblings of keys already read; `event_type`
    // and `eventType` are siblings of `type`; `event_category` and
    // `eventCategory` are siblings of `category`.
    //
    // `kind` and `event.kind` are NOT added. ECS defines `event.kind` as a
    // small fixed vocabulary — alert, event, metric, state, signal — which
    // says what KIND of record this is, not what domain it belongs to. It is
    // a different field, not another spelling of this one.
    //
    // Safe to widen because _houseCategory answers undefined for anything
    // outside the house vocabulary, so a junk value falls through rather than
    // landing in the column.
    category: _houseCategory(obj.category) || _houseCategory(obj.Category)
      || _houseCategory(obj.type) || _houseCategory(obj.Type)
      || _houseCategory(obj.facility) || _houseCategory(obj?.event?.category)
      || _houseCategory(obj.event_type) || _houseCategory(obj.eventType)
      || _houseCategory(obj.event_category) || _houseCategory(obj.eventCategory)
      || _houseCategory(obj.c) || "application",
    // `message` is REQUIRED, and its fallback is a raw JSON dump — so a product
    // whose sentence sat under any other spelling did not lose it, it buried
    // it: the column an analyst reads showed serialised JSON instead of
    // "Failed login for user alice from 203.0.113.9". Fifteen spellings did
    // that, including `Message` (what Windows and Azure write), `short_message`
    // (REQUIRED by GELF, so every Graylog shipper) and `@message` (Logstash).
    //
    // GELF order is deliberate: `short_message` is the summary line and
    // `full_message` the long form with the backtrace, so the summary wins.
    //
    // REFUSED, because each names something narrower or different, and a JSON
    // dump at least does not misrepresent which field is the event's sentence:
    // `description` and `summary` (in a vulnerability record these are static
    // prose about the finding, not a narrative of what happened), `reason` (a
    // fragment presented as the whole message) and `text` (no specification
    // behind it — it is whatever the producer felt like).
    message: _str(obj.message) || _str(obj.msg) || _str(obj.log)
      || _str(obj.Message) || _str(obj.MSG)
      || _str(obj.messageText) || _str(obj.MessageText)
      || _str(obj.logMessage) || _str(obj.eventMessage) || _str(obj.event_message)
      || _str(obj["@message"]) || _str(obj.short_message) || _str(obj.full_message)
      || JSON.stringify(obj).substring(0, 500),
    sourceIp: safeIp(_str(obj.source_ip) || _str(obj.src_ip) || _str(obj.src) || _str(obj.client_ip) || _str(obj.remote_addr) || _str(obj.ClientIP) || _str(obj.clientIP) || _str(obj.remotehost) || _str(obj.remote_host) || _str(obj.sourceIPAddress) || _str(obj.SourceIP) || _str(obj.ip) || _str(obj.ipAddress) || _str(obj.callerIpAddress) || _str(obj.callerIp) || _str(obj.srcaddr) || _str(obj.aip) || _str(obj.x_forwarded_for) || _str(obj.reqEndUserIP) || _str(obj.PROXY_HOST) || _caseSrcIp || _nestedSrcIp),
    destinationIp: safeIp(_str(obj.dest_ip) || _str(obj.dst_ip) || _str(obj.destination_ip)
      || _str(obj.destinationIp) || _str(obj.dstIp) || _str(obj.destIp) || _nestedDstIp),
    // The schema carries ONE port and it is the destination, so every spelling
    // here is a destination spelling. `dport` is the iptables/CEF short form.
    port: safePort(typeof obj.port === "number" ? obj.port
      : safePort(obj.port ?? obj.Port ?? obj.dst_port ?? obj.dest_port ?? obj.destination_port
        ?? obj.destinationPort ?? obj.DestinationPort ?? obj.dstPort ?? obj.dport)),
    // `ip_proto` / `ipproto` are read by the KV lane; the agreement section of
    // the spelling gate caught this lane not reading them.
    protocol: safeProto(_str(obj.protocol) || _str(obj.Protocol) || _str(obj.proto) || _str(obj.Proto)
      || _str(obj.ip_proto) || _str(obj.ipProto) || _str(obj.ipproto)),
    // `Action` and `eventAction` are spellings of `action`. `outcome`,
    // `result`, `verdict`, `disposition` and `status` are NOT — they are
    // different fields with their own meanings, and `status` is an HTTP code
    // as often as it is a verdict, so reading them here would invent one.
    action: _str(obj.action) || _str(obj.Action) || _str(obj.event_action)
      || _str(obj.eventAction) || _str(_nestedAction),
    // `user_name` and `UserName` were read and `userName` was not; `upn` was
    // read and `UPN` was not.
    //
    // `account`, `accountName`, `account_name` and `principal` were refused
    // here one release ago, on the grounds that an account may name a tenant
    // and that neither had an accepted sibling to be consistent with. The
    // second half of that was simply wrong: the generic KV lane has always
    // read `account`, `accountname` and `principal` into this same column, so
    // the two lanes disagreed about the same logical key and a record's user
    // depended on whether the vendor shipped JSON or key=value. The first
    // half is not borne out either — every real corpus line using those keys
    // carries a person or a service account (pfischer, svc_sql, root, jsmith,
    // jdoe@EXAMPLE.COM), none a tenant. Aligned to the lane that had the
    // precedent.
    //
    // `login`, `subject`, `userid` and `user_id` stay out, and stay out of
    // BOTH lanes: neither lane reads them, `subject` may be an email's
    // subject line, and an id is not a principal — the rule the comment above
    // states, that a fabricated user is worse than an empty one.
    // The fallback set no `application` at all, so the producing program was
    // dropped even when the record named it outright. Unlike the columns
    // above this one is OPTIONAL, so the old behaviour was an honest absence
    // rather than a wrong value — but `app`, `appName` and `process.name` are
    // in front of us and cost nothing to read.
    //
    // `service` is NOT read here: the source chain already claims it, and
    // filing one value as both the log source and the producing program
    // states twice over something the record said once.
    application: _str(obj.application) || _str(obj.app) || _str(obj.appName)
      || _str(obj.app_name) || _str(obj.AppName) || _str(obj.program)
      || _str(obj.processName) || _str(obj.process_name) || _str(obj.ProcessName)
      || _str(obj?.process?.name) || (typeof obj.process === "string" ? obj.process : undefined)
      || undefined,
    user: safeUser(_str(obj.user) || _str(obj.username) || _str(obj.userName) || _str(obj.Username)
      || _str(obj.user_name) || _str(obj.UserName) || _str(obj.account) || _str(obj.accountName)
      || _str(obj.account_name) || _str(obj.principal) || _str(_nestedUser) || _caseUser),
    // Siblings of what is already read: `hostname` -> Hostname/HostName/
    // hostName/host_name, `computer` -> Computer/ComputerName/computerName,
    // `MachineName` -> machineName/machine_name.
    //
    // Bare `Host` is deliberately NOT added even though lowercase `host` is
    // read here. In a JSON web log `Host` is the HTTP Host header, which names
    // the DESTINATION the client asked for, not the machine that wrote the
    // line — the exact confusion the asset-column work had to undo for
    // WatchGuard, squid and postfix. The lowercase key already carries that
    // exposure; widening it to a second spelling would double it for nothing.
    hostname: _str(obj.hostname) || _str(obj.Hostname) || _str(obj.HostName) || _str(obj.hostName)
      || _str(obj.host_name) || _str(obj.host)
      || _str(obj.computer) || _str(obj.Computer) || _str(obj.ComputerName) || _str(obj.computerName) || _str(obj.computer_name)
      || _str(obj.MachineName) || _str(obj.machineName) || _str(obj.machine_name),
    // The detection fields an ECS-shaped record states, read from the paths ECS
    // specifies. parseElasticECS declines a record with no `event.category`,
    // `event.action`, `event.kind` or `event.dataset`, and declines any record
    // with no nested ECS object at all — so plenty of ECS-shaped output from
    // shippers and SIEM forwarders lands here, where the only thing looking for
    // a process name was a regex over the raw text that cannot see a key's
    // parent. parseLogLine merges this map OVER that regex's findings, which is
    // the right direction: a path read from the schema beats a pattern guess.
    fields: _ecsDetectionFields(obj),
    rawLine: line,
    parserUsed: "json",
  };
}
