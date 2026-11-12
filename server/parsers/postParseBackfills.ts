/**
 * The post-parse backfills parseLogLine applies after a vendor parser has
 * returned: a hostname read from the syslog header the parser did not, a source
 * port read from the line the parser left in `fields` nowhere, the `cloud.*`
 * tenancy section, a numeric severity, the rule that fired, the file hashes and
 * the `email.*` section. They lived inline in parseLogLine;
 * they are here so that server/logParsers.ts — at its module-size ceiling —
 * stops growing by a comment block each time one more field is filled "in one
 * place". The logic and its reasoning are verbatim; parseLogLine calls them in
 * the same order, at the same point.
 */
import type { NormalizedLog } from "./common";
import { ecsCategoriesForHouseCategory } from "@shared/logCategory";
import { safePort, _SYSLOG_HOST_BSD, _SYSLOG_HOST_5424, _SYSLOG_HOST_ISO, _RAW_SOURCE_PORT,
  _rawCloudFields, _RAW_EVENT_SEVERITY, _rawRuleFields, _rawHashFields, normalizeRuleFields,
  _rawEmailFields, _rawRegistryAdjacentFields } from "./common";

export function backfillHostnameFromHeader(result: NormalizedLog, line: string): void {
  // `hostname` is a GROUPING ENTITY — asset views, "which machine", every
  // correlation that keys on host — and 2791 corpus records reach here without
  // one. For 858 of them, across 783 different parsers, the emitting device is
  // stated in the syslog header the parser simply did not read: mail-relay-01,
  // lb-edge-01, kdc-01, ldap-01, vpn-gw-01, fw-edge-01. Filling it here rather
  // than in 783 parsers is the same choice made for the framing retry and the
  // outcome routing: one place, and only where the parser left the field empty.
  //
  // The pattern is deliberately the conservative one the dispatcher already
  // trusts for syslog3164-bsd — HOST followed by a program TAG THAT ENDS IN A
  // COLON — rather than "the token after the timestamp". Without the colon a
  // tag-only line (`Aug  8 14:22:31 dhcpd DHCPACK on …`) hands back `dhcpd` as
  // a hostname.
  //
  // This used to add that the shared extractHostname() could not be called here
  // because on a WatchGuard line it returned `invoice-payments-secure.example`,
  // a domain out of the message body. That is no longer true — the helper now
  // reads these same three patterns first and falls back to `host=` only when
  // there is no header — and the two share the patterns rather than keeping
  // separate copies. What is still true is narrower: this branch declines a
  // candidate equal to `result.source` (see below), which the helper has no
  // `source` to compare against, so it is not a drop-in substitute here.
  if (result.hostname == null || result.hostname === "") {
    const h = (_SYSLOG_HOST_BSD.exec(line) ?? _SYSLOG_HOST_5424.exec(line) ?? _SYSLOG_HOST_ISO.exec(line))?.[1];
    // A relay that writes `2026-08-01T10:00:00 suricata Classification: …` puts
    // the PROGRAM in the host slot, and the token after it still ends in a colon
    // so the shape alone cannot tell. When the candidate is the product this
    // record is already attributed to, it is that case — invariant 3dt exists to
    // forbid exactly `source == hostname`, so decline rather than manufacture a
    // machine named after the vendor.
    if (h && String(h).toLowerCase() !== String(result.source ?? "").toLowerCase()) result.hostname = h;
  }
}

/**
 * RFC 3164 §4.1.3: the TAG is at most 32 alphanumeric characters, terminated by
 * a non-alphanumeric — conventionally the `[` of the PID or the `:`.
 *
 * What this shape ACTUALLY refuses over the corpus, stated precisely because
 * the first draft of this comment credited it with more: one record, the
 * Windows provider relayed as `Microsoft-Windows-Windows-Defender[1116]`,
 * which is 34 characters and names a provider rather than a process. The other
 * non-programs the tag slot catches — Cisco's mnemonics (`%ASA-6-716002`,
 * `%LINEPROTO-5-UPDOWN`), NetApp's `[fas8300-01:wafl.snap.delete:notice]`, and
 * `krb5kdc[812](info)`, whose severity suffix swallows the bracket — are
 * already excluded by the requirement below that the tag carry a bracketed
 * numeric PID, which none of them parses as. The shape is kept because it is
 * the spec's own bound and the thing that stops a 200-character message
 * fragment entering the column, not because it is load-bearing for those four.
 */
const _SYSLOG_TAG_SHAPE = /^[A-Za-z][\w./-]{0,31}$/;
/** Linux PID_MAX_LIMIT. 0 is the scheduler, which does not write syslog. */
const _PID_MAX = 4194304;

export function backfillProcessFromHeader(result: NormalizedLog, line: string): void {
  // WHICH PROGRAM WROTE THE LINE. `process.pid` was populated on 2 of the 1,277
  // non-synthetic corpus records and `process.name` on 44, while 96 records
  // name both outright in the syslog header the parser did not read:
  // `sshd[48221]`, `postfix/smtpd[48221]`, `haproxy[1847]`, `radiusd[1122]`,
  // `slapd[901]`, `named`, `mysqld`, `filterlog[48221]`. Across 49 distinct
  // programs. Filling it here rather than in 49 parsers is the same choice the
  // hostname backfill above already makes: one place, and only where the parser
  // left the field empty.
  //
  // ONLY THE BRACKETED-PID FORM. The same tag slot matches a bare `tag:` on 131
  // further records, and there the tag is usually NOT a program: `RT_FLOW` is a
  // Juniper event class, and `EPOEvents`, `CyberArk`, `ESET`, `CheckPoint`,
  // `PulseSecure`, `Brocade`, `AOS-CX`, `WatchGuard`, `AWSMacie`,
  // `AWSInspector` and `ProofpointTAP` are the VENDOR — the same thing
  // invariant 3dt forbids for the hostname, a column named after the product
  // this record is already attributed to. A bracketed numeric PID is the signal
  // that the tag is a running program, and every one of the 49 it admits is a
  // daemon. The cost of the line is real and recorded: `kernel` ×15, `sudo` ×2
  // and `charon` ×5 are genuine programs given up for it, as is `krb5kdc[812]`,
  // whose `(info)` suffix puts it outside the tag shape.
  //
  // A TAG CONTAINING `/` IS DECLINED. `postfix/smtpd`, `postfix/smtp` and
  // Barracuda's `inbound/pass` are what those products call those programs, but
  // the normalizer's splitProcessPath — which exists for
  // `C:\\Windows\\System32\\cmd.exe` — reads any `/` as a path separator and
  // keeps the basename, so the tag reached the column as `smtpd` and `pass`.
  // `pass` is not the name of a program. Storing the full tag would mean
  // exempting it from the one rule that makes process.name a basename
  // everywhere else, so the 7 records are given up instead and stay empty,
  // which is the gap an analyst can see.
  //
  // THERE IS NO `tag === result.source` GUARD, and the first version of this
  // function had one, copied from the hostname backfill above. It was wrong and
  // cost 38 of the 96 records: `source == hostname` is forbidden by invariant
  // 3dt because a machine must not be named after the vendor, but a program
  // SHARING the product's name is the ordinary case — haproxy logs are written
  // by haproxy, and so are consul's, redis's, exim's, sendmail's, dnsmasq's and
  // snmpd's. The bracketed PID is the discriminator; the vendor-tag problem it
  // guards against belongs to the bare-tag form, which is excluded above.
  const m = _SYSLOG_HOST_BSD.exec(line) ?? _SYSLOG_HOST_ISO.exec(line) ?? _SYSLOG_HOST_5424.exec(line);
  const tag = m?.groups?.tag;
  const pidRaw = m?.groups?.pid;
  if (!tag || !pidRaw || !/^\d{1,7}$/.test(pidRaw)) return;
  const pid = Number(pidRaw);
  if (!(pid >= 1 && pid <= _PID_MAX)) return;
  if (!_SYSLOG_TAG_SHAPE.test(tag) || tag.includes("/")) return;
  // ONE VENDOR TAG DOES CARRY A PID. Check Point's Log Exporter writes RFC 5424
  // with APP-NAME `CheckPoint` and the exporter's pid in PROCID
  // (`gw-01 CheckPoint 18225 - [action:"Drop"; …]`). The pid is real; the name
  // is the product, on a record already attributed to it — the thing the
  // bare-tag rule above exists to keep out, arriving in the one form that rule
  // does not cover. Declined by name, because the discriminator (a pid) is
  // present and says the wrong thing here.
  if (/^checkpoint$/i.test(tag)) return;
  // THE PAIR IS WRITTEN TOGETHER OR NOT AT ALL. The header names the program
  // that WROTE the line; a parser that already named a process named a
  // different one — the process the event is ABOUT. HarfangLab is the case
  // that showed it: `sec-gw harfanglab[1123]: … rule_name=Suspicious_LSASS …`
  // has the parser setting process.name to `procdump.exe`, the binary the EDR
  // caught, while 1123 is the agent's pid. Filling the pid alone there puts a
  // name and a pid belonging to two different processes in one record, which
  // is worse than the empty column: process.pid is what an analyst pivots on
  // to find the rest of a process's activity.
  if (result.fields?.processName !== undefined || result.fields?.process !== undefined
      || result.fields?.pid !== undefined) return;
  result.fields = result.fields ?? {};
  result.fields.processName = tag;
  result.fields.pid = pid;
}

export function backfillSourcePort(result: NormalizedLog, line: string): void {
  // The SOURCE port, for the 23 parsers that read a line naming one and had
  // nowhere to put it. See _RAW_SOURCE_PORT for why the column was empty on 61
  // of the 3,255 corpus records while the destination port reached storage on
  // 253: the flat result carries one port and it is the destination, so the
  // source port travels in `fields`, where the normalizer's passthrough already
  // routes `sourcePort` to `source.port` — which is how the nine records that
  // DO have the column populated got it.
  //
  // Filling it here rather than in 23 parsers is the same choice the framing
  // retry, the outcome routing and the hostname backfill above already make:
  // one place, and only where the parser left the field empty. `safePort` is
  // the guard the destination column uses, so `spt=0`, `spt=99999` and a
  // non-numeric value are refused rather than stored.
  if (result.fields?.sourcePort === undefined) {
    const sp = safePort(_RAW_SOURCE_PORT.exec(line)?.[1]);
    if (sp !== undefined) {
      result.fields = result.fields ?? {};
      result.fields.sourcePort = sp;
    }
  }
}

export function backfillCloudFields(result: NormalizedLog, line: string): void {
  // WHICH CLOUD TENANT. The whole `cloud.*` section — provider, account,
  // region, service, instance — was empty on all 3,255 corpus records, while 36
  // of them name an account id, 32 a region, 23 a service and 4 an instance,
  // across some twenty parsers. See _rawCloudFields: the ExNorm ingest lists
  // already name the exact keys the records use, so the values were one
  // key-name away from columns that work. Same shape as the source port above,
  // and filled the same way — one place, only where the parser left the field
  // empty, each candidate shape-guarded because every one of these keys is
  // reused for something that is not the thing (`region=Colorado`,
  // `eventSource=Application`).
  //
  // `cloud.account.id` is the tenancy dimension of a cloud log, advertised to
  // every rule author by the field catalogue, and it resolved to "" on all of
  // them.
  const cloud = _rawCloudFields(line);
  if (!cloud) return;
  result.fields = result.fields ?? {};
  for (const [k, v] of Object.entries(cloud)) {
    if (result.fields[k] === undefined) result.fields[k] = v;
  }
}

export function backfillEventSeverity(result: NormalizedLog, line: string): void {
  // `event.severity` is the NUMBER the source assigned, on the source's own
  // scale — ECS is explicit that it is not normalised across vendors, so no
  // scale conversion is implied or attempted. The normalizer already reads and
  // writes it (`eventSection.severity`); no parser ever handed it one, so the
  // column was empty on every record while 38 name a numeric severity:
  // Suricata's 1-3, GuardDuty's 1-8.9, CEF's 0-10, Nessus's 0-4.
  //
  // NUMBERS ONLY. 1,627 corpus records name a severity WORD (`high`,
  // `critical`, `info`) and 1,492 of those are one synthetic fixture's
  // boilerplate. A word belongs to `log.level`, which the house already fills
  // from `level`; putting it in an integer column would mean inventing a scale
  // to put it on, and the three vendors above do not share one.
  if (result.fields?.severity !== undefined) return;
  const m = _RAW_EVENT_SEVERITY.exec(line);
  if (!m) return;
  const n = Number(m[1]);
  // The bound is the widest any of these vendors uses. A three-digit value under
  // a `severity` key is a status code or an id, not a severity.
  if (!Number.isFinite(n) || n < 0 || n > 100) return;
  result.fields = result.fields ?? {};
  result.fields.severity = n;
}

export function backfillRuleFields(result: NormalizedLog, line: string): void {
  // WHICH SIGNATURE FIRED. `rule.name` was populated on 12 of 3,255 corpus
  // records and `rule.id` on none, while 32 name a rule textually and 28 name
  // an id, across 22 and 25 parsers. The rule a detection matched is the pivot
  // for every question asked of an alert stream — group by signature, suppress
  // the noisy one, count distinct rules, correlate one signature across sensors.
  // See _rawRuleFields for the three departures from the ingest lists, each of
  // which the corpus settles: `signature_id` is an id and not a name, `gid` is
  // Suricata's GENERATOR id and would give five distinct signatures the same
  // rule id, and bare `rule`/`policy_name` are a different concept the spec
  // keeps separate.
  const rule = _rawRuleFields(line);
  if (rule) {
    result.fields = result.fields ?? {};
    for (const [k, v] of Object.entries(rule)) {
      if (result.fields[k] === undefined) result.fields[k] = v;
    }
  }
  // …then fold the two spellings of each key together and route a name that is
  // really the rule's ID into the column that means
  // it, whoever wrote it. Every one of the twelve `rule.name` values the corpus
  // carried before this round was a bare firewall rule number set by a PARSER,
  // so a routing step that only looked at the harvest would have left them.
  result.fields = normalizeRuleFields(result.fields);
}

export function backfillHashFields(result: NormalizedLog, line: string): void {
  // WHICH FILE. All three `file.hash.*` columns and all three
  // `process.hash.*` columns were empty on the whole corpus, while 23 records
  // name a valid SHA-256, 4 a SHA-1 and 5 an MD5. The hashes were not lost —
  // the IOC sweep puts them in `iocs` — but that is a prefixed TEXT ARRAY
  // (`sha256:ab12…`), not the typed column the field catalogue advertises and
  // ExQL routes, so a rule written on `file.hash.sha256` matched nothing and an
  // intel join had no column to join on.
  //
  // The process side is filled only where the record scopes the hash TO the
  // process, because "the hash of this file" and "the hash of the process
  // image" are two claims. That used to be decided here, from whether the
  // parsed record happened to name a process anywhere — which says nothing
  // about the hash, and promoted a dropped file's hash onto the process that
  // dropped it (EXSIEM-106-004). The decision is _rawHashFields' now, from the
  // record's own words; see the evidence it reads.
  const hashes = _rawHashFields(line);
  if (!hashes) return;
  result.fields = result.fields ?? {};
  for (const [k, v] of Object.entries(hashes)) {
    if (result.fields[k] === undefined) result.fields[k] = v;
  }
}

/**
 * Every post-parse backfill, in the order they must run.
 *
 * The six passes used to be listed one per line at the single call site in
 * server/logParsers.ts, which is a 12,000-line file the module-size ratchet is trying to
 * shrink — so each new pass cost that file another line, and the fifth and sixth of them
 * pushed it over its cap. The sequence belongs next to the passes it sequences, not in
 * the dispatcher: a seventh pass is now one line HERE and none there.
 *
 * Each pass fills only what the parser left empty, so the order matters where two could
 * claim the same field and is otherwise free.
 */
export function applyPostParseBackfills(result: NormalizedLog, line: string): void {
  backfillHostnameFromHeader(result, line);
  backfillProcessFromHeader(result, line);
  backfillSourcePort(result, line);
  backfillCloudFields(result, line);
  backfillEventSeverity(result, line);
  backfillRuleFields(result, line);
  backfillHashFields(result, line);
  backfillEmailFields(result, line);
  backfillNamedButEmptyColumns(result, line);
}

export function backfillEmailFields(result: NormalizedLog, line: string): void {
  // WHO SENT IT, TO WHOM, ABOUT WHAT. The `email.*` section was populated on 3,
  // 6, 5 and 2 of the 3,255 corpus records (from, to, subject, message id)
  // while 105 records are email records and 40 name a sender in their own line.
  // Phishing triage, BEC detection and mail exfiltration all pivot on exactly
  // these four, and every one resolved to "" on all but a handful.
  //
  // See _rawEmailFields for why this one needs a WITNESS where the cloud and
  // rule harvests did not: `from`, `to`, `sender`, `subject` and `message_id`
  // are generic keys that PingFederate uses for a SAML subject, Suricata for a
  // TLS certificate subject, Windows for the audit Subject block, NATS for a
  // message topic, WatchGuard for its own log id and Docker for an image. The
  // witness admits 87 records and refuses 15, and the 15 are those.
  //
  // The house category is half the witness, which is why `email_threat` had to
  // reach shared/logCategory's table: five Barracuda records are email records
  // and nothing here could tell.
  const isEmailRecord = (ecsCategoriesForHouseCategory(result.category) ?? []).includes("email");
  const email = _rawEmailFields(line, isEmailRecord);
  if (!email) return;
  result.fields = result.fields ?? {};
  for (const [k, v] of Object.entries(email)) {
    if (result.fields[k] === undefined) result.fields[k] = v;
  }
}

export function backfillNamedButEmptyColumns(result: NormalizedLog, line: string): void {
  // SIX COLUMNS THAT WERE EMPTY ON EVERY RECORD. Of the 91 ExNorm fields with
  // an ingest list, 41 were populated on none of the 3,255 corpus records; most
  // of those are simply not in the corpus, but these six are named by it — the
  // DNS question name, type and response code, the Windows user SID, the CVSS
  // base score and the GCP project — and the values never reached `flat`, the
  // same shape as the cloud, rule, hash and email sections before them.
  //
  // See _rawRegistryAdjacentFields for what each of these keys is ALSO used
  // for, which is the whole difficulty: a user name under `queryName`, HTTP
  // status codes under `response_code`, a vault entry kind under `record_type`,
  // CVSS vector strings under `CVSS`, and the Windows NULL SID, which names no
  // account and would group every failed logon on the estate together.
  const extra = _rawRegistryAdjacentFields(line);
  if (!extra) return;
  result.fields = result.fields ?? {};
  for (const [k, v] of Object.entries(extra)) {
    if (result.fields[k] === undefined) result.fields[k] = v;
  }
}
