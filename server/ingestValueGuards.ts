/**
 * THE RULE A VALUE MUST SATISFY TO ENTER ITS COLUMN — IN ONE PLACE, FOR BOTH
 * READ SITES.
 *
 * Six columns were empty on every corpus record until 2.1382.0, and the fix
 * harvested them out of the raw line with a shape or vocabulary guard on each,
 * because every one of their keys is also used for something else:
 * `queryName=jdoe` is a user, `SubjectUserSid=S-1-0-0` is Windows saying there
 * was no subject, `CVSS=3.1/AV:N/…` is a vector string and not a score,
 * `project_id={` is a JSON opener. Those guards are right and they are the
 * reason the columns are trustworthy.
 *
 * THEY WERE APPLIED TO THE HARVEST ONLY. `doNormalize` reads the same keys off
 * the raw record for the JSON ingress routes — which is the path most real
 * traffic takes — with a bare `str(pick(…))`, so every trap the harvest
 * refuses walked straight into the column. Measured at that read site before
 * this module:
 *
 *   { query_name: "jdoe" }                      → dns.question.name "jdoe"
 *   { query_name: "Suspicious-Domain.Example.com." }
 *                                               → kept verbatim: the root dot
 *                                                 and the case, so ONE name is
 *                                                 three grouping keys across
 *                                                 the two paths
 *   { SubjectUserSid: "S-1-0-0" }               → user.id "S-1-0-0", the NULL
 *                                                 SID: one user that groups
 *                                                 every failed logon on the
 *                                                 estate
 *   { user_sid: "jdoe@corp.example" }           → user.id, not a SID at all
 *   { base_score: "50126" }                     → vulnerability.score.base
 *                                                 50126, on a 0–10 scale
 *   { project_id: "{" }                         → cloud.project.id "{"
 *
 * So the rule lives here and both sites call it. A guard that exists twice is a
 * guard that will be applied once — this is the third commit in a row on that
 * same shape (the RR-type registry, the rcode registry, and now these).
 */

/** The well-known SIDs that name no particular account. */
const NULL_SIDS = new Set(["S-1-0-0", "S-1-0", "S-1-5-7"]);
/** Keys whose NAME says the value is a Windows SID, so a non-SID is a mis-map. */
const SID_KEYS = new Set(["subjectusersid", "targetusersid", "user_sid", "usersid", "sidstring"]);

/** A well-formed SID that names an account, or undefined. */
export function usableSid(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim().replace(/-+$/, "");
  if (!/^S-1-\d+(?:-\d+)*$/.test(s)) return undefined;
  return NULL_SIDS.has(s.toUpperCase()) ? undefined : s;
}

/**
 * The first candidate that may be a `user.id`.
 *
 * KEY-AWARE, because this column's ingest list is three SID spellings plus the
 * canonical ECS name, and the two are not the same rule. A value under a key
 * that NAMES a SID must be one — `user_sid=jdoe@corp.example` is a mis-mapped
 * field, which is what the harvest already refuses. Under the canonical
 * `user.id` a non-SID is perfectly ordinary: ECS `user.id` is a generic
 * identifier and a cloud IAM id or a POSIX uid lands there legitimately, so
 * refusing it would lose real data. A value that LOOKS like a SID is held to
 * the SID rule under every key, so the NULL SID cannot arrive by the back door.
 */
export function firstUserId(pairs: readonly (readonly [string, unknown])[]): string | undefined {
  for (const [key, v] of pairs) {
    if (typeof v !== "string" && typeof v !== "number") continue;
    const s = String(v).trim();
    if (!s) continue;
    if (/^S-1-/i.test(s)) {
      const sid = usableSid(s);
      if (sid) return sid;
      continue;
    }
    if (SID_KEYS.has(key.toLowerCase())) continue;
    return s;
  }
  return undefined;
}

/**
 * A DNS question name: lower-cased, with the root dot removed, and dotted.
 *
 * The trailing root dot Route 53 Resolver writes is the zone separator rather
 * than part of the name, and leaving it on made one name two grouping keys. The
 * case is folded for the same reason — DNS names are case-insensitive, so
 * `Example.com` and `example.com` are one question and must be one key. The dot
 * requirement is what keeps `queryName=jdoe` out; a single-label question
 * (`wpad`, `localhost`) is refused with it, which is the harvest's existing
 * call on its own corpus evidence and not a new one.
 */
export function dnsQuestionName(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const raw = v.trim();
  if (!raw.includes(".")) return undefined;
  const n = raw.replace(/\.+$/, "").toLowerCase();
  return n.includes(".") ? n : undefined;
}

/** A CVSS base score is a number on the 0.0–10.0 scale and nothing else. */
export function cvssBaseScore(v: unknown): number | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const n = Number(String(v).trim());
  return Number.isFinite(n) && n >= 0 && n <= 10 ? n : undefined;
}

/**
 * A cloud project identifier's shape — at least three characters, starting
 * alphanumeric. This is the rule `_RAW_CLOUD_PROJECT`'s own capture encodes;
 * it excludes the corpus's `project_id=42` and a bare JSON opener.
 */
export function cloudProjectId(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const s = String(v).trim();
  return /^[A-Za-z0-9][A-Za-z0-9._-]{2,62}$/.test(s) ? s : undefined;
}

/**
 * THE TRANSPORT-LAYER PROTOCOLS.
 *
 * `network.transport` was assigned `transport: protocol` — the SAME value as
 * `network.protocol`, unconditionally — so it carried no information of its own
 * and held whatever layer the source happened to name. Over the corpus both
 * fields hold the identical 24-value distribution, application protocols
 * included: `http` ×36, `https` ×15, `kerberos` ×7, `dns` ×6, `ssl/tls` ×5,
 * and `modbus`, `s7`, `ethernet/ip`.
 *
 * Its own description is "The transport-layer protocol: tcp, udp", and
 * server/dataFieldCatalog.ts offers `tcp`, `udp`, `icmp` as its sample values.
 * So `network.transport = "tcp"` — the obvious way to ask for TCP flows —
 * missed every record whose source named the layer-7 protocol instead, and
 * `count by network.transport` answered with application protocols.
 *
 * `network.protocol` keeps the value as it is: its own description says "as the
 * source named it: tcp, udp, icmp, http, dns", so it promises both layers and
 * is not in breach. Only the transport's promise was.
 *
 * NOT INFERRED. A record naming only `http` leaves the transport EMPTY rather
 * than filling in `tcp`: DNS runs over both, HTTP/3 is UDP, and a guess in a
 * column an analyst filters on is worse than a gap they can see.
 */
export const NETWORK_TRANSPORTS: ReadonlySet<string> = new Set([
  "ah", "dccp", "esp", "gre", "icmp", "icmp6", "igmp", "ipip", "ipv6-icmp",
  "sctp", "tcp", "udp", "udplite",
]);

/** The named protocol, but only when it names a transport. */
export function networkTransport(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim().toLowerCase();
  if (NETWORK_TRANSPORTS.has(s)) return s;
  // The two spellings of ICMPv6 that ECS and iana differ on are one transport.
  if (s === "ipv6_icmp" || s === "icmpv6") return "ipv6-icmp";
  return undefined;
}

/**
 * ONE DIRECTION, ONE KEY.
 *
 * `network.direction` was stored verbatim from `direction`, `dir` or
 * `network.direction`, which gave two defects at once:
 *
 *   · `dir` IS USUALLY A DIRECTORY. `{ dir: "/var/log/nginx" }` stored
 *     `/var/log/nginx` as the direction a connection went, and
 *     `C:\\Windows\\Temp` likewise.
 *   · ONE DIRECTION ARRIVED UNDER SEVERAL NAMES. The corpus holds `inbound` ×4
 *     and `Incoming` ×2 — the same direction, counted as two — and vendors also
 *     write `in`/`out` and `rx`/`tx`.
 *
 * The values are ECS's own vocabulary; the spellings below it are the vendor
 * forms attested in logs. A bare `0`/`1` is NOT mapped: some vendors number
 * inbound first and others outbound, and nothing on the record says which.
 */
const DIRECTION_SPELLINGS: Record<string, string> = {
  inbound: "inbound", incoming: "inbound", in: "inbound", rx: "inbound", received: "inbound",
  outbound: "outbound", outgoing: "outbound", out: "outbound", tx: "outbound", sent: "outbound",
  ingress: "ingress", egress: "egress",
  internal: "internal", external: "external", unknown: "unknown",
};

/** The direction in ECS's vocabulary, or undefined when it is not one. */
export function networkDirection(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  return DIRECTION_SPELLINGS[v.trim().toLowerCase()];
}

/**
 * ECS'S THREE OUTCOMES, AND ONE KEY PER OUTCOME.
 *
 * `event.outcome` is the field an analyst reaches for first — `where
 * event.outcome = "failure"` — and it was stored exactly as the record spelled
 * it whenever the Windows event-id table did not infer one:
 *
 *     { outcome: "Success" } → "Success"
 *     { outcome: "success" } → "success"
 *     { outcome: "SUCCESS" } → "SUCCESS"
 *
 * Three grouping keys for one outcome, and the inference writes the lower-case
 * form while plenty of vendors write the capitalised one, so a single estate
 * held both. `count by event.outcome` reported them apart and
 * `event.outcome = "failure"` missed every record that said `Failure`.
 *
 * ECS defines exactly three values, so anything else is not an outcome:
 * `{ outcome: "200" }` and `{ outcome: "allowed" }` were stored as well.
 * NOTHING IS LOST BY REFUSING THEM — `outcome` also feeds `event.action` and
 * the typed `action` column, and it always has, so `allowed` and `blocked`
 * remain exactly where ECS says that kind of value belongs. Measured: with the
 * outcome refused, `event.action` and `action` still hold `allowed`.
 *
 * The spellings folded below are the vendor forms; a verdict word is not among
 * them, because an action is not an outcome.
 */
const OUTCOME_SPELLINGS: Record<string, string> = {
  success: "success", succeeded: "success", successful: "success",
  failure: "failure", failed: "failure", fail: "failure",
  unknown: "unknown",
};

/** The outcome in ECS's vocabulary, or undefined when it is not one. */
export function eventOutcome(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  return OUTCOME_SPELLINGS[v.trim().toLowerCase()];
}

/**
 * THE HTTP METHOD REGISTRY.
 *
 * `http.request.method` read the bare key `method`, which is one of the most
 * overloaded keys in logging, and stored whatever it found. Two defects:
 *
 *   · THE CASE WAS THE RECORD'S. `GET`, `get` and `Get` were three grouping
 *     keys for one method. The corpus stores `GET` ×39 and `POST` ×29, so a
 *     vendor writing the lower-case form added a second key to an estate that
 *     already had the upper.
 *   · A JSON-RPC OR GCP METHOD NAME IS NOT AN HTTP METHOD. From the corpus,
 *     under the bare `method` key the ingest list reads: `tools/call`,
 *     `tools/list`, `resources/read`, `sampling/createMessage` (MCP over
 *     JSON-RPC), and under `methodName`, `SetIamPolicy` and
 *     `google.cloud.bigquery.v2.JobService.InsertJob`. 51 corpus records name a
 *     method-ish key and store nothing today because no parser lifts it into
 *     `fields` — but the JSON ingress routes read the raw record, and
 *     `{ method: "tools/call" }` became an HTTP request method there.
 *
 * The list is the IANA HTTP Method Registry, which is a published registry
 * rather than a selection from one, plus `PURGE` and `BAN` — the two
 * unregistered cache-invalidation methods that Varnish and its kin write into
 * real web logs, named here so the exception is visible rather than implied.
 */
export const HTTP_METHODS: ReadonlySet<string> = new Set([
  "ACL", "BAN", "BASELINE-CONTROL", "BIND", "CHECKIN", "CHECKOUT", "CONNECT",
  "COPY", "DELETE", "GET", "HEAD", "LABEL", "LINK", "LOCK", "MERGE",
  "MKACTIVITY", "MKCALENDAR", "MKCOL", "MKREDIRECTREF", "MKWORKSPACE", "MOVE",
  "OPTIONS", "ORDERPATCH", "PATCH", "POST", "PRI", "PROPFIND", "PROPPATCH",
  "PURGE", "PUT", "REBIND", "REPORT", "SEARCH", "TRACE", "UNBIND",
  "UNCHECKOUT", "UNLINK", "UNLOCK", "UPDATE", "UPDATEREDIRECTREF",
  "VERSION-CONTROL",
]);

/** The request method, upper-cased, when it is one. */
export function httpRequestMethod(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim().toUpperCase();
  return HTTP_METHODS.has(s) ? s : undefined;
}

/**
 * THE SYSLOG FACILITY KEYWORDS.
 *
 * Latent rather than reproduced: `log.syslog.facility.name` is populated on no
 * corpus record, so the column is empty rather than wrong. It reads the bare
 * key `facility`, and `{ facility: "my-facility" }` was stored — the facilities
 * are RFC 5424's closed list of 24 keywords, so the day a source sends its own
 * word under that key, this says so instead of storing it. Pinned for the same
 * reason the three latent ingest-list traps in the owner gate's section 8 are.
 */
const SYSLOG_FACILITIES: ReadonlySet<string> = new Set([
  "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp",
  "cron", "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
  "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
]);

/** The facility keyword, lower-cased, when it is one. */
export function syslogFacilityName(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim().toLowerCase();
  return SYSLOG_FACILITIES.has(s) ? s : undefined;
}

/**
 * THE CANONICALISER FOR A FIELD, BY CANONICAL NAME.
 *
 * `_labelValueAlreadyStored` drops a residual label when the column that owns
 * the key already holds THAT value, compared case-insensitively. Once a column
 * canonicalises what it stores, a plain string comparison stops matching: the
 * column holds `inbound` and the label still holds the vendor's `Incoming`, so
 * the label was kept — a second spelling of a fact the column already states,
 * which is the duplication these guards exist to remove. The de-duplicable
 * label ceiling in tests/an-event-says-what-kind-it-is-and-says-it-once.test.ts
 * caught it: it rose by exactly the two corpus records that say `Incoming`.
 *
 * Nothing is lost by dropping those labels. `resolveEntryField` consults the
 * label bag LAST, and a rule naming `direction` resolves through
 * `resolveExNormField` to `network.direction` and reads the column, which holds
 * the canonical value — so the label was never the only way to it.
 *
 * A value the canonicaliser REFUSES is not affected: it is not in the column,
 * so the comparison still fails and the label stays as the only copy.
 */
export const CANONICAL_BY_FIELD: Readonly<Record<string, (v: unknown) => string | number | undefined>> = {
  "dns.question.name": dnsQuestionName,
  "event.outcome": eventOutcome,
  "http.request.method": httpRequestMethod,
  "log.syslog.facility.name": syslogFacilityName,
  "network.direction": networkDirection,
  "network.transport": networkTransport,
  "vulnerability.score.base": cvssBaseScore,
};

/**
 * THE ECS TYPE OF AN EVENT THE RECORD ALREADY STATED.
 *
 * `event.type` is declared in the model as "The ECS type list INFERRED for the
 * event: start, end, creation, denied, …" and server/dataFieldCatalog.ts
 * advertises `start`, `end`, `creation`, `denied` as its sample values. Nothing
 * inferred it. The one writer was the Windows/Sysmon event-id table, so the
 * column was filled on 65 of 1,277 non-synthetic corpus records — the same
 * shape `event.category` was in before 2.1384.0 (66 records, from the same
 * table) — and `denied`, which the catalog offers an analyst in the field
 * picker, was stored on exactly ONE record of the corpus.
 *
 * This reads the verdict the record ALREADY CARRIES. `event.action` has been
 * folded to a closed vocabulary by normalizeAction before it gets here, so
 * `block`, `blocked`, `deny`, `denied`, `drop`, `reject`, `reset`, `discard`,
 * `terminated`, `Alert_Deny`, `block-url` and `BlockAccess` are all the single
 * token `block` at this point — and ECS's own word for that verdict is
 * `denied`. `allow` (which the same vocabulary folds `permit`, `accept`,
 * `granted`, `authorized`, `established` into) is ECS's `allowed`. Nothing is
 * parsed out of vendor English here; the fold already happened.
 *
 * `connection` comes from the record's shape, not a word: an event the house
 * category files under `network` that names BOTH endpoints is a connection,
 * which is ECS's own firewall example — `event.category: ["network"]` with
 * `event.type: ["connection", "denied"]`. That pairing is why this returns a
 * list rather than one value.
 *
 * WHAT IS REFUSED, and why each would be inventing an answer:
 *
 *   · `detect` (41 records) — an observation is not a verdict. This is the
 *     same line _deriveOutcome already draws for event.outcome: a product
 *     reporting that it SAW something has not allowed or denied it.
 *   · `quarantine` (24) — ECS has no quarantine type, and the two candidates
 *     both overclaim: the file was contained after the fact, not denied at the
 *     gate.
 *   · bare `fail` (26) — the repo's own argument, from _deriveOutcome: "a
 *     `quarantine_failed` is a failed quarantine". A failure says the action
 *     did not complete, not that anything was denied. `login_failed` IS mapped,
 *     because that value names a denied authentication specifically.
 *   · a lifecycle verb in the raw action (`create`, `delete`, `modify`, 9+8+3
 *     records) — those are vendor nouns that normalizeAction passes through
 *     UNFOLDED, so matching them here would be regexing vendor English in the
 *     one place this module exists to avoid. ECS `creation`/`deletion`/`change`
 *     stay empty until a fold exists for them.
 *
 * Fills an empty column only. Where the event-id table recognised the event it
 * knows more than a verdict does — Sysmon 1 is a process `start` — and keeps
 * the column, exactly as event.category's house table is outranked by it.
 */
export const ECS_EVENT_TYPES: readonly string[] = [
  "access", "admin", "allowed", "change", "connection", "creation", "deletion",
  "denied", "end", "error", "group", "indicator", "info", "installation",
  "protocol", "start", "user",
];

/** The canonical verdict an ECS event type, for the verdicts that name one. */
export const ECS_TYPE_BY_VERDICT: Readonly<Record<string, string>> = {
  allow: "allowed",
  block: "denied",
  login_failed: "denied",
  // A teardown is how a session normally ENDS — the reason normalizeAction
  // keeps it out of `block` is the reason it is `end` here.
  teardown: "end",
};

/**
 * The ECS `event.type` list a record's own canonical verdict and shape state,
 * or undefined when they state none.
 *
 * `action` must already have passed through normalizeAction; `categories` is
 * the resolved ECS `event.category` list.
 */
export function ecsEventTypes(
  action: unknown,
  categories: readonly string[] | undefined,
  hasBothEndpoints: boolean,
): string[] | undefined {
  const types: string[] = [];
  if (categories?.includes("network") && hasBothEndpoints) types.push("connection");
  const verdict = typeof action === "string" ? ECS_TYPE_BY_VERDICT[action.trim()] : undefined;
  if (verdict) types.push(verdict);
  return types.length > 0 ? types : undefined;
}
