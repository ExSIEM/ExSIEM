# ExNorm — the ExSIEM normalized data model

ExNorm is what Splunk's Common Information Model (CIM) and Elastic's ECS are to
those products: the one place that says which spellings mean the same field.
`ip_src`, `src_ip`, `srcip`, `SourceAddress`, `c_ip`, `client_ip`, `remote_addr`
and `sourceIp` are one thing — the connection's source address, `source.ip`,
stored in the `source_ip` column — and ExNorm is the declaration that makes the
search engine, the correlation engine and the ingest normalizer agree on it.

It is built on the ECS names the [field catalog](../README.md#data-field-catalog)
already uses. It invents no second vocabulary: every canonical name in the model
is a catalog field (or one of the typed columns of `security_logs`), with the
catalog's own data type, and a CI gate holds it there.

The model ships **15 data models**, **126 fields**, **794 spellings** and **591 ingest keys**.
Those four numbers are recomputed from `shared/exnorm.ts`
by `tests/exnorm-model.test.ts`, which also proves every spelling and every
ingest key against the running engines — see [The gate](#the-gate).

- [What a field carries](#what-a-field-carries)
- [How a spelling is resolved](#how-a-spelling-is-resolved)
- [Where it applies](#where-it-applies)
- [What it deliberately does not do](#what-it-deliberately-does-not-do)
- [One field per raw key](#one-field-per-raw-key)
- [External validation, 2.1355.0](#external-validation-213550)
- [Retest, 2.1355.0: nested ECS and the direct-ingest route](#retest-213550-nested-ecs-and-the-direct-ingest-route)
- [Follow-on, 2.1355.0: the other JSON routes and the canonical-input contract](#follow-on-213550-the-other-json-routes-and-the-canonical-input-contract)
- [The API](#the-api)
- [The Data Fields page](#the-data-fields-page)
- [Adding a field or a spelling](#adding-a-field-or-a-spelling)
- [The gate](#the-gate)
- [Model reference](#model-reference)

## What a field carries

Every entry in `EXNORM_FIELDS` (`shared/exnorm.ts`) declares:

| Property | Meaning |
|---|---|
| `name` | The canonical ECS dotted name — `source.ip`, `process.command_line`. Always a catalog field or a typed column. |
| `short` | The CIM-style flat name an analyst types — `src_ip`, `cmdline`, `dest_port`. Unique across the model. |
| `column` | The typed `security_logs` column the value lives in, when it has one (`sourceIp`, `port`, `user`, …). The short name and every alias route to it; it is indexed and pushed down to the historical tier. |
| `aliases` | Every other spelling that means this field. Matched after folding case and separators, so one listed spelling covers every convention of it. |
| `ingest` | The exact raw-record keys `server/logNormalizer.ts` reads the field from, in priority order. The normalizer reads its key lists **from the model**; this is how a spelling added in one place is read at ingest too. |
| `models` | The data models the field belongs to; the first is its home. A field can sit in several (`source.ip` is in Network Traffic, Authentication, Web and DNS). |
| `cim` | The Splunk CIM field name, where CIM names one — for readers coming from Splunk. |
| `type` | The catalog's data type: `string`, `integer`, `float`, `boolean`, `ip`, `datetime`, `duration`, `array`, `object`. |

## How a spelling is resolved

`resolveExNormField(spelling)` is the whole rule set:

1. **A flat spelling** (no dot) is **folded** — lowercased, every non-alphanumeric
   character dropped — and looked up. `ip_src`, `IpSrc`, `ip-src`, `IP_SRC` and
   `ipsrc` are one key. The gate refuses a model where two fields fold onto the
   same key. A flat spelling of a **canonical dotted name** folds onto the field
   too (`host_name`, `winlog_event_id`, `user_target_name`, `file_hash_sha256`):
   a declared alias always wins over that derived one (XN7-13, 2026-10-14).
2. **A dotted spelling** is matched **only against a canonical name**, exactly
   (case-insensitively). Dotted names are ECS paths and precise by construction;
   folding one would let a catalogued path the model does not define
   (`source.address`, `client.ip`) collapse onto an alias of a different field
   (`SourceAddress`, `clientip`). A dotted name the model does not define is
   answered "not known", and the engines route it to the normalized document by
   its family exactly as before.
3. The field's **target** is its typed column when it has one, else its path in
   the normalized document (`np.<name>`).

In ExQL the engine's long-standing alias map runs first, so no spelling it already
gave a meaning changes meaning; then, for a field that **has a typed column**, ExNorm
resolves **every** spelling of it — short name, alias and the canonical dotted name
alike — to that column; the dotless catalogued non-scalars (`tags`, `labels`) and the
dotted-family routing to the normalized document come after. Two consequences worth
knowing:

- For a column-backed field, **every spelling reads the column**: `src_ip`,
  `SourceAddress` and `source.ip` all compile to `source_ip`; `user`, `account_name`
  and `user.name` to `user`; `level` and `log.level` to `level`; `@timestamp` to
  `timestamp`. Before the 2026-10-14 audit the canonical name read the normalized document
  instead (`source.ip` → `normalized_payload → source → ip`), which gave `user`
  and `user.name` different answers on one Windows logon row, read a path nothing
  writes for the column-only fields (`log.level`, `@timestamp`), and routed the
  one spelling the long-range tiers cannot evaluate. The rule engine follows the
  same rule for conditions, `groupBy` and `uniqueField`
  (`tests/exql-reads-a-field-the-same-way-everywhere.test.ts`).
- `hostname`, `host`, `fqdn`, `port`, `severity`, `ip`, `status` and the rest of
  the legacy map keep their meanings. Where a model spelling would have collided
  with one, the model leaves that spelling out rather than change it (`src_host`
  is the log source column and is therefore not an alias of `source.domain`).
  `proc` is no longer in that map: it is ExNorm's `process.name` at ingest, in
  rules and in ExQL.

At **ingest**, a field's declared `ingest` keys are read first, in priority order,
and then **every other spelling the field declares** — its short name and its
aliases — lowest priority, unless the spelling is listed in
`EXNORM_SEARCH_ONLY_INGEST` with the reason its raw-key meaning is ambiguous
(`file_hash`, `dir`, `message_id`). Search was fold-matched and ingest
exact-matched, and the two had drifted: 140 declared aliases resolved in a
`where` clause and never landed from a record — Sysmon 3's `SourceIp` and
`DestinationPort`, Windows `Computer` and `AccountName`, CIM `dest` and
`clientip`, PAN `srcuser` (XN7-11, 2026-10-14). Ingest stays exact-match: an
alias lands under its declared spelling, not every case and separator variant of it.

## Where it applies

**Search (ExQL).** Every `where` clause, every pipe that names a field
(`count by`, `stats … by`, `table`, `dedup`, `sort`, `top`, `rex … from`) and
the base segment's `key=value` form:

```
logs ip_src=203.0.113.9 last 1h
logs last 24h | where SourceAddress = "203.0.113.9" and dest_port = 3389
logs last 7d  | where cmdline contains "-enc" | top 10 process_name
logs last 1h  | where EventID = 4625 | count by account_name
auth last 24h | where outcome = failure | stats distinct(src_ip) by user
```

Validation (`validateExQL`, the editor's "unknown field" warning) accepts every
model spelling, and the "did you mean" suggestion for a genuine typo draws on
the model's short names too.

**Correlation rules.** A condition `field`, a `groupBy` and a `uniqueField` may
be any model spelling. A column-backed spelling groups on its column (so the
SQL narrowing and the in-memory count agree, as they do for `sourceIp`); a
document-backed spelling is resolved by the ExNorm tier of the engine's field
resolver, which sits with the curated payload paths — above the raw-payload and
vendor-label tiers, so a vendor cannot spoof it — and is therefore trusted for
negated operators as well. The rule editor's field picker offers every short
name. One limit: a **list-typed** field (`event.category`, `tags`) matches by
member only under its canonical name.

**Ingest.** `server/logNormalizer.ts` reads its key lists from `EXNORM_INGEST`.
Each list begins with exactly the spellings, in exactly the order, the
normalizer read before the model existed — so behaviour is unchanged by
construction for any record that carries one of them — and the spellings after
those are additions, appended so they never outrank an existing key. Every list
includes the field's own canonical ECS name, which is how a nested ECS object
(`"source": { "ip": … }`) is reached; a key is read by dotted-literal first and
nested path second, and an object is never taken as a value. The
normalizer also now writes a handful of paths it used to drop:
`event.outcome` (an explicit outcome), `source.domain` / `destination.domain`
(beside the `hostname` spellings it always wrote), `process.working_directory`,
`process.parent.command_line`, `file.size`, `http.request.referrer`,
`dns.question.type`, `dns.response_code`, `host.id`, `host.ip`,
`cloud.instance.id`, `cloud.service.name`, `cloud.project.id`,
`threat.technique.id`, `threat.tactic.id`, and `database.query` /
`database.system` beside `statement` / `type`.

**The catalog.** Four catalog entries were corrected to what the normalizer
actually stores, and three added: `event.category`, `event.type`,
`email.from.address` and `host.ip` are lists, `winlog.event_id` and
`winlog.record_id` are numbers, and `winlog.logon_type`,
`winlog.logon_type_name` and `network.interface.name` — the paths the
`logontype:` shortcut and the normalizer have always used — are catalogued.

## What it deliberately does not do

- **It never guesses.** A spelling is listed only where it is unambiguous.
  `hash` is not a SHA-256 alias, because it may be an MD5 and a filter that
  silently matches nothing is worse than an unknown field. `query` is not a DNS
  alias, because database logs use it for the statement. `s_ip` is refused:
  IIS's `s-ip` is the *server* address while everyone else's `s_ip` is a source.
  `user_id` is not an alias of `user.name` — an id is not a principal. These
  refusals are pinned by the gate so that "make the sweep pass" can never become
  the reason to accept one.
- **It never changes a meaning ExQL already had.** The one exception is
  documented and pinned: `src_port` and `srcport` used to route to the `port`
  column, which holds the *destination* port (the column is `dst ?? src`), so a
  source-port filter read the wrong end of the connection. They now read
  `source.port`.
- **It does not replace the catalog.** The catalog is the full ECS-aligned
  dictionary (1,068 fields); ExNorm is the curated set analysts pivot on, with
  their spellings. Any catalog field is still queryable by its dotted name, and
  anything at all by `np.<path>` / `rp.<path>`.
- **It is not a storage change.** Nothing moves; the model describes where each
  value already lives.

## One field per raw key

A raw key is read by **one** canonical field. A value that lands in two sections
is evidence of two event families at once — a SQL statement presented as a DNS
question, a referring page presented as the requested one — and that is a
plausible, false record, which is worse than an empty field.

The exceptions are declared in `EXNORM_SHARED_INGEST` in `shared/exnorm.ts`,
each with its reason, and the gate holds the model to exactly that list: a key
read by two fields and not declared fails, and a declared key that is no longer
shared fails too, so the list cannot rot. What is declared:

| Raw key | Fields | Why it is safe |
|---|---|---|
| `outcome` | `event.action`, `event.outcome` | An explicit outcome is the event's result under its ECS name and, as it always was, the verdict the action column carries for sources that state nothing else. |
| `TargetUserName` | `user.name`, `user.target.name` | On a Windows record the target account is the account the event is about — the logon, the account created — so it is `user.name` (and the typed `user` column) unless the record states a user under an explicit key; the subject account, when it is not the user, is `user.effective.name`. Before the 2026-10-14 audit the document preferred the subject and the column the target, so `user` and `user.name` named different people on one 4624 row (XN7-03). |
| `EventCode`, `event_code`, `event.code` | `event.code`, `winlog.event_id` | Splunk's EventCode is the Windows event id; one number, two true names. |

One key is handled by context rather than by a list. A bare `query` is the DNS
question in Zeek, dnsmasq and Suricata records and the statement in pgAudit,
MySQL and MongoDB records, so ExNorm declares it for neither field and
`server/logNormalizer.ts` reads it only when the record says which it is: a DNS
sibling key (`qtype`, `rcode`, `rrname`, `answers`, …) or a hostname-shaped value
makes it `dns.question.name`; a database sibling key (`database`, `db_name`,
`sql`, `statement`, …) or a SQL-shaped value makes it `database.query`; a record
that says both, or neither, keeps it in the raw payload unlifted.

## External validation, 2.1355.0

An external focused validation of ExNorm on release 2.1355.0 confirmed the
model, the API, the resolver, ExQL and rule-engine access, the page and the
gates, and filed four findings about raw-key ownership. All four reproduced
against the normalizer exactly as filed, and all four are fixed and pinned in
section 7 of `tests/exnorm-model.test.ts`:

| ID | Finding | Disposition |
|---|---|---|
| XN-001 (High) | A record carrying only ECS `host.ip` was stored as `source.ip` — the asset filed as the peer of its own events. `host.ip` had been in the source-address list for years; the model made the mistake visible. | Reproduced. `host.ip` reads only into `host.ip`, scalar or list (two addresses in, two stored), and never into `source.ip`. |
| XN-002 (Medium) | A bare `query` landed in both `dns.question.name` and `database.query`. | Reproduced. Resolved by context as described above; declared for neither field. |
| XN-003 (Medium) | `http.request.referrer` was also a fallback for `url.original`, so a referring page was stored as the requested URL with a parsed domain and path. | Reproduced. The referrer reads only as the referrer. |
| XN-004 (Low) | An explicit `process.hash.sha256` was copied into `file.hash.sha256`, and an explicit `file.hash.sha256` into `process.hash.sha256`. | Reproduced. Explicit keys stay in their own section. The second half of the disposition — "bare spellings land in both, declared as such" — was itself wrong and is corrected by EXSIEM-106-004 below. |
| EXSIEM-106-004 (High) | A bare `sha256`/`md5`/`sha1`, and Sysmon's `Hashes=`, filled `process.hash.*` as well as `file.hash.*` on the reasoning that a bare hash "names the image that was executed, which is both the process and a file on disk". True of a process-execution record, false of every other record that names a process: a file-create row carries the acting process AND the created file's hash, so `{ sha256, TargetFilename, Image }` stated that Image's process has the dropped file's hash. | Reproduced. A bare hash is UNSCOPED evidence and reads into `file.hash.*` only; `process.hash.*` ingests keys that name the process. Sysmon's `Hashes=` reaches the process column only on a row that states what ran (a command line) and names no other file as the subject. |

The validation also recorded three dual projections as deliberate rather than
defects — `outcome`, `TargetUserName` and `EventCode` — and they are the first
three rows of the declared list above. Its structural recommendation, that every
shared raw key require a written rationale and a test, is the policy in this
section.

## Retest, 2.1355.0: nested ECS and the direct-ingest route

A retest of the fixes above confirmed them through the live
`/api/siem/log-sources/:id/ingest` route and filed three more findings, all
about records sent as **nested** ECS JSON to that route. All three reproduced
and are fixed, pinned in section 8 of `tests/exnorm-model.test.ts`:

| ID | Finding | Disposition |
|---|---|---|
| XNR-001 (High) | The push route fell back to `obj.host?.ip` when filling the typed `source_ip` column, putting an asset's own address back where XN-001 had just removed it; `obj.host?.name` was read without a type check, so a nested host became the source `"[object Object]"`. | Reproduced. The row both push routes store is now one pure function, `server/lib/pushIngestRow.ts`: typed columns come from the normalizer, the only fallbacks are the legacy flat spellings as scalars, nothing is derived from `host.*`, and no text column ever takes an object. The gate executes it over the retest's own payloads, and reads the route's source to make sure no fallback grows back. |
| XNR-002 (High) | A nested canonical `{ "source": { "ip" } }` / `{ "destination": { "ip" } }` was discarded: the ingest lists carried every vendor spelling but not the ECS name itself. | Reproduced. Every ingest list now reads the field's own canonical name (a rule the gate enforces), and every ingest field is proven to land when sent as a nested object. |
| XNR-003 (Medium) | `{ "process": { "name" } }`, `{ "file": { "path" } }` and `{ "url": { "full" } }` were stored as `"[object Object]"`: a prefix key with an object value was taken as the value and stringified. | Reproduced. The normalizer never takes an object as a value — a prefix key whose value is an object is skipped so the canonical path further down the list is read — and lists (`host.ip`, email addresses, registry data) are read as lists. |

What this means for a producer: a record may be flat (`"source.ip"`), dotted,
nested (`"source": { "ip" }`) or spelled the vendor's way, and lands in the same
place; an object where a scalar belongs is ignored rather than invented. The
retest's recommendation of an HTTP-level contract test against the built server
is not covered here — the gate runs the exact row function the routes call and
checks their source, but it does not boot a server or write a database row.

## Follow-on, 2.1355.0: the other JSON routes and the canonical-input contract

A follow-on assessment sent the same nested ECS event to the three JSON
ingestion routes and found that each did something different. Its four
findings, all live-reproduced on the audited snapshot, and their disposition:

| ID | Finding | Disposition |
|---|---|---|
| XNF-001 (High) | The generic `/api/logs/ingest` route built its row from the raw item without the normalizer, filled `source_ip` from `host.ip` and then from the requester's own address, dropped the destination, and stored no normalized payload. | Reproduced. The route's JSON branch now builds its row with the same `server/lib/pushIngestRow.ts` the push and webhook routes use: the normalizer reads the record, typed columns come from it, nothing is derived from `host.*` or from the requester's address. One precedence change rides along: a string `source` now names the product ahead of `host.name`, as on the other two routes. (The normalized payload's own precedence — ExNorm vs. the gate's later text re-parse — was corrected afterwards; see XN103-001 below. The claim that the gate's parse "still takes precedence" was itself wrong.) |
| XNF-002 (High) | The webhook envelope declared `source` as a string, so every nested ECS record — where `source` is an object — was refused with "No valid log entries provided". | Reproduced. The envelope validates transport shape only: `source` may be a string (the product) or an object (the ECS family), `timestamp` and `level` may be numbers, and a refused payload answers with the field and reason. |
| XNF-003 (High) | Flat canonical `"source.ip"` / `"destination.ip"` keys were accepted by the webhook and dropped. | Reproduced on the audited snapshot; already fixed by the retest change that put every field's canonical name in its ingest list, and now pinned through the exact row the webhook stores. |
| XNF-004 (Medium) | Only 64 of the 124 fields read their own canonical name at ingest; the rest were output-only without saying so. | Reproduced. The contract is now complete and uniform: **every field accepts its own canonical ECS name as raw input, flat or nested.** Fields with ingest lists are read by every spelling they declare; the rest are read by a canonical passthrough (`EXNORM_PASSTHROUGH_FIELDS`, typed by the model, never over a value another reader set); the column-only fields (`message`, `source`, `category`, `@timestamp`, `log.level`) are read under those names by the row helper. The gate proves all 124, flat and nested. |

The assessment's structural recommendation — one normalization boundary for
every transport — is met for the three JSON routes it tested, which now share
one row function. HEC, OTLP, Beats, the agent and syslog have transport-specific
parsers ahead of the normalizer and were mapped but not exercised by the
assessment; they are not covered by this gate either.

## Live Retest, 2.1358.0: the generic route's gate-stage merge

XNF-001 above fixed how the generic route's row is *built* — by `pushedLogRow`,
like the other two JSON routes. But a second, later stage of the same route —
the security-event gate that classifies and scores the message text — builds
the row that is actually *persisted*, and it replaced `normalizedPayload`
wholesale with its own re-parse of the message rather than filling gaps in the
ExNorm tree `pushedLogRow` had already built. XNF-001's own disposition claimed
the opposite ("the parser's reading of the message still takes precedence
afterwards, as it always did") — that claim was wrong on exactly this route.

| ID | Finding | Disposition |
|---|---|---|
| XN103-001 (High) | The generic route's gate stage overwrote `normalizedPayload` with the gate's own re-parse of the message, discarding every ExNorm leaf (`host`, `process`, `url`, …) a structured JSON sender had provided. A live event kept its typed `source_ip` column (a healthy-looking 200) but stored empty `host`/`process`/`url` fields and was invisible to `logs \| where host.name = "…"`, while the identical payload sent through the per-source and webhook routes — which never run this second gate stage — stayed fully searchable. | Reproduced. `mergeNormalizedPayload()` (`server/lib/pushIngestRow.ts`) recursively merges the two trees instead of one replacing the other: every ExNorm leaf is retained, and the gate's parse fills in only what the structured payload left empty. Pinned end-to-end (real route, real Postgres, real ExQL search) by `tests/xn103-001-generic-ingest-exnorm-survives-gate.test.ts`. |
| XN103-002 (Low) | The existing model gate (`tests/exnorm-model.test.ts`, DB-free) only checked that the JSON branch *calls* `pushedLogRow` — never that the result survives the later gate-stage merge — so a 103-assertion green gate missed XN103-001 entirely. | Fixed by XN103-001's own gate: a live HTTP/Postgres/ExQL regression, since the gate-stage merge is a live-pipeline behaviour the DB-free model gate cannot exercise. |

The per-source and webhook routes (`server/routes/productionSiem.ts`) never ran
this second gate stage at all, so they were never affected — only the generic
route's own separate pipeline had it.

## Differential Retest, 2.1359.0: the typed columns had the same precedence bug

The 2.1358.0 fix above corrected the normalized-payload TREE, but the generic
route separately assigned the typed, INDEXED `source_ip`/`destination_ip`
columns with the identical wrong-way precedence: the gate's text re-parse of
the message first, the structured value only as a fallback for `sourceIp`
and not at all for `destinationIp`/`user`/`action`/`port`/`protocol`. ExQL's
`sourceIp`/`destinationIp` filters read those typed columns, not the JSON
tree, so this was analyst-visible in exactly the way XNF-001's own (wrong)
disposition had claimed could not happen:

| ID | Finding | Disposition |
|---|---|---|
| EXSIEM-104-001 (High) | A conflicting IP incidentally present in a structured event's free-text message silently won the typed `source_ip` column over a valid, authoritative structured `source.ip` — an analyst searching `sourceIp = "<structured IP>"` got zero rows while `sourceIp = "<incidental text IP>"` returned the event. `destination_ip`/`user`/`action`/`port`/`protocol` had no fallback to the structured value at all, so a structured-only `destination.ip` (nothing in the text to parse) was simply dropped from the column. | Reproduced. `preferStructuredIp()` (`server/lib/pushIngestRow.ts`) keeps the structured value whenever it is present and a well-formed IP (`net.isIP`), falling back to the parser only when structured is absent or malformed — never the reverse. The same structured-wins precedence now applies to `user`/`action`/`port`/`protocol` (no IP-format validation needed for free-text scalars). Pinned end-to-end (real route, real Postgres, real ExQL via `executeExQL`) by `tests/exsiem-104-001-structured-ip-wins-over-parsed-text.test.ts`. |
| EXSIEM-104-002 (Low, supply chain) | Production dependencies included `braces@3.0.3` (CVE-2026-93687, stack-exhaustion DoS, no patch at audit time) via `tailwindcss-animate → tailwindcss → chokidar → braces`. `tailwindcss-animate` is a build-time Tailwind config plugin (`tailwind.config.ts`'s `plugins: […]`), never imported at runtime, exactly like its already-correctly-classified sibling `@tailwindcss/typography` — it had simply been left under `dependencies` instead of `devDependencies`. | Fixed. Moved to `devDependencies`; both lockfiles regenerated. `pnpm audit --prod` now reports zero advisories. Pinned by `tests/exsiem-104-002-tailwindcss-animate-not-runtime.test.ts`. |

## Vocabulary Guard, 2.1383.0: the RR-type registry was a hand-picked subset

`dns.question.type` is vocabulary-guarded, and rightly so: its ingest list
carries `record_type`, which on a Keeper Security record is a vault entry kind,
and `qtype`, which on one firewall record in the corpus is a verdict. The guard
refuses both. It was written as a 33-entry hand-picked selection, twice —
`server/logNormalizer.ts` and `server/parsers/common.ts` each held a verbatim
copy — and a hand-picked selection omits whatever the picker did not think of.

| ID | Finding | Disposition |
|---|---|---|
| XNV-001 | The selection omitted `AXFR` and `IXFR` — zone transfer, the one DNS query type this product's own detection content hunts for by name (`server/rules/pack06-supply-chain-third-party-risk.ts`, `server/rules/pack13-kubernetes-container-advanced.ts`, `server/mitreAttackLibrary.ts`, and the ISC BIND parser's own detector keywords). Both rules match on the `message` text, which is what is left when the structured field cannot hold the value: `where dns.question.type = AXFR` answered nothing on every record. | Fixed. The registry moved to `server/dnsRrTypes.ts`, is the published RR TYPE / QTYPE registry rather than a selection from it, and both read sites import the one copy. Nine registry names are deliberately left out and that module says which and why. |
| XNV-002 | Zeek's `dns.log` carries the query type twice — `qtype` as the numeric code point, `qtype_name` as the presentation name — and the ingest list read only the number, which the registry refuses. Every Zeek DNS record therefore had an empty query type, while two shipped parsers built their message text out of `qtype_name` itself. One corpus record is a DNS-tunnelling query (`qtype_name: "TXT"`, a random label under `invoice-payments-secure.example`, NXDOMAIN): of 21 corpus records naming a query-type key, 4 populated the field and this was the only one wrongly empty — the other 4 misses are the vault kind, the firewall verdict and two synthetic non-types, all correctly refused. | Fixed. `qtype_name` and `query_type_name` join the ingest list, and both read sites take the first spelling the registry RECOGNISES rather than the first spelling present — otherwise `qtype: 28` still shadows `qtype_name: "AAAA"` on the same record, whatever the list order. |
| XNV-003 | Numeric RR codes (`RecordType=15`) stay refused, for the reason recorded in `_rawRegistryAdjacentFields`: nothing on such a record says which product's registry the number indexes, and a wrong mapping would file `KEY` on a record that asked for `MX`. | Not a defect; left as is. The refusal needs no mapping now, because the vendor that writes the number writes the name beside it and the name is what is read. |

| XNV-004 | The response code is the same closed registry, and the guard was applied at ONE of the two read sites. The raw harvest checked its own copy and refused everything that is not an rcode name; `doNormalize` read the same key with a bare `str(pick(...))` and stored whatever arrived — `{rcode: "AccessDenied"}`, `{rcode: 50126}` (an AADSTS error), `{rcode: "0x534"}` (a Windows error), `{rcode: 0}` and `{rcode: 3, rcode_name: "NXDOMAIN"}` all became DNS response codes, on a field whose description is "NOERROR, NXDOMAIN, SERVFAIL". Nine corpus records are the Azure AD `rCode` shape. `count by dns.response_code` answered with `NXDOMAIN` and `3` as two grouping keys for one answer. `rcode_name` was unread at both sites, for the same key-prefix reason as `qtype_name`. | Fixed. `DNS_RCODES` joins the shared module, both read sites use it with the first-known-value semantics, and `rcode_name` joins the ingest list. A value outside the registry is now refused at ingest as it always was in the harvest — including a bare number, which is a behaviour change stated rather than slipped in: it was being stored, and storing it is what made one answer two keys. |

| XNV-005 | The guard-at-one-read-site problem is not the registries': EVERY shape guard the 2.1382.0 harvest added was applied to the harvest alone, and `doNormalize` — the read site the JSON ingress routes use, which is the path most real traffic takes — read the same keys with a bare `str(pick(…))`. So `{queryName: "jdoe"}` became a DNS question, `{SubjectUserSid: "S-1-0-0"}` a user (the NULL SID: one account that groups every failed logon on the estate), `{user_sid: "jdoe@corp.example"}` a user id that is not a SID, `{base_score: "50126"}` a CVSS score on a 0–10 scale, `{project_id: "{"}` a cloud project, and `{query_name: "Suspicious-Domain.Example.com."}` a third grouping key for a name the harvest canonicalises to `suspicious-domain.example.com`. | Fixed. The rules are `server/ingestValueGuards.ts` and both read sites call them — including the harvest, which now shares rather than owns them. `user.id` is key-aware: a value under a key that NAMES a SID must be one, while a non-SID under the canonical `user.id` still lands, because ECS `user.id` is a generic identifier and refusing a cloud IAM id would lose real data. A value that looks like a SID is held to the SID rule under every key. |

| XNV-006 | Two more fields were stored exactly as the record spelled them. `network.transport` was assigned `transport: protocol` — the same value as `network.protocol`, unconditionally — so it carried no information of its own and held the identical 24-value corpus distribution, application protocols included: `http` ×36, `https` ×15, `kerberos` ×7, `dns` ×6, `ssl/tls` ×5, and `modbus`, `s7`, `ethernet/ip`. Its description is "The transport-layer protocol: tcp, udp" and `server/dataFieldCatalog.ts` offers tcp/udp/icmp as its samples, so `network.transport = "tcp"` missed every record whose source named the layer-7 protocol. `network.direction` held `inbound` ×4 beside `Incoming` ×2 — one direction counted as two — and its ingest list reads `dir`, which in most logs is a DIRECTORY: `{dir: "/var/log/nginx"}` stored that path as the direction a connection went. | Fixed. Both vocabularies are in `server/ingestValueGuards.ts`: the transport-layer protocol names, and ECS's own direction values with the vendor spellings attested in logs folded onto them (`Incoming`→`inbound`, `rx`→`inbound`, `tx`→`outbound`). After: transport holds 3 values (tcp ×151, udp ×21, icmp ×3), direction holds 2 (inbound ×6, outbound ×1). `network.protocol` is unchanged — its own description says "as the source named it: tcp, udp, icmp, http, dns", so it promises both layers and was not in breach. NOT INFERRED: a record naming only `http` leaves the transport empty rather than filling in `tcp`, because DNS runs over both and HTTP/3 is UDP. A bare `0`/`1` direction is not mapped either — vendors disagree on which it numbers. |

| XNV-007 | Three more fields whose vocabulary is PUBLISHED and was enforced nowhere. `event.outcome` — the field an analyst reaches for first — stored what the record spelled whenever the Windows event-id table inferred nothing, so `Success`, `success` and `SUCCESS` were three grouping keys for one outcome, while the inference writes the lower-case form; `{outcome: "200"}` and `{outcome: "allowed"}` were stored too, though ECS defines exactly three values. `http.request.method` kept the record's case (`GET`/`get`/`Get`, three keys beside a corpus that stores `GET` ×39) and read the bare `method` key, which the corpus shows carrying `tools/call`, `tools/list`, `resources/read` and `sampling/createMessage` on MCP records. `log.syslog.facility.name` stored `{facility: "my-facility"}` against RFC 5424's 24 keywords — latent, since no corpus record populates it. | Fixed. ECS's three outcomes with the vendor spellings folded on (`succeeded`, `failed`), the IANA HTTP Method Registry plus the two unregistered cache methods real proxies write (`PURGE`, `BAN`), and the syslog facility keywords. Refusing a verdict word as an outcome loses nothing: `outcome` also feeds `event.action` and the typed `action` column and always has, which is where ECS puts a verdict — measured, `allowed` still reaches both. |
| XNV-008 | CANONICALISING A COLUMN LEFT THE OLD SPELLING IN THE LABEL BAG. `_labelValueAlreadyStored` drops a residual label when the owning column holds that value, compared as strings — so once the column stored `inbound` and the label still held the vendor's `Incoming`, the label was KEPT: a second spelling of a fact the column already states, which is the duplication these guards exist to remove. Caught by the de-duplicable label ceiling in `tests/an-event-says-what-kind-it-is-and-says-it-once.test.ts`, which rose by exactly the two corpus records that say `Incoming` — on `main`, not locally, because that gate was not in the set run before the push. | Fixed. The comparison consults `CANONICAL_BY_FIELD`, so a label whose value canonicalises to the stored one is a duplicate and goes; a value the canonicaliser REFUSES is unaffected, since it is not in the column and the label is then the only copy. The total returned to 4227 exactly. That gate's section 9 — a suppressed label's name must still resolve — now accepts the canonical form, reading it from the same table rather than restating it, because resolving `direction` to `inbound` instead of `Incoming` is the same fact rather than the loss it guards against; it still red-proofs at 146 lost resolutions against the naive key-name rule. |

Pinned by `tests/exnorm-model.test.ts` (section 5 — the closed-vocabulary probes
and every refusal; a field whose guard was missing passed the OPAQUE probe, so
the probe convention is what makes a missing guard visible) and
`tests/seven-columns-that-were-empty-on-every-record.test.ts` (section 3 — each
registry is read from its module rather than copied; section 9 — the two read
sites are given the same twelve values and must agree on every one, stored value
included, so a site that canonicalises differently is a disagreement too) and
`tests/one-direction-is-one-grouping-key.test.ts` (the vocabularies read from
their module and the stored values read from the corpus, so neither half can
pass against a stale copy of the other).

## Audit, 2026-10-14: four read-only audits of one tree

Four audits ran against 2.1383.0 at once — the model itself, the ingest paths, the
query and rule side, and the storage tiers — each reproducing its findings against
the running code. The table is the ledger: what each found, and what the fixes that
followed did about it. Gates: `tests/exql-reads-a-field-the-same-way-everywhere.test.ts`
(query side) and `tests/a-record-normalizes-the-same-whatever-shipped-it.test.ts`
(ingest side), both shown red with the fixes reverted.

| Finding | What was wrong | Disposition |
|---|---|---|
| Query D1 (High) | The base segment read a field with `\w+`: `destination.ip=X` filtered the **source** column and left `destination.` as a keyword; every canonical name failed this way. | **Fixed.** `[\w.]+` in every base-segment scan; a catalogued dotted path is a field there as in `where`; an OR behind a routing word no longer loses its first branch. |
| Query D2 (High) | Twelve hyphenated spellings (`fw-action`, `c-ip`, `sc-status`, …) parsed to null in `where` and the leaf was dropped: the query ran unfiltered. | **Fixed.** A `-` parses inside a spelling ExNorm defines; any unreadable leaf refuses the query with the leaf named; the two parenthesised IIS spellings are ingest keys only. |
| Query D3 (High) | On a document path `not_regex`, `in`, `not_in`, `ilike`, `between` and `startswith` fell to a default that matched as equality — a negation became a positive match. | **Fixed.** Every operator implemented on the document path with the column path's NULL-inclusive negation; an unimplemented operator matches nothing. |
| Query D4 / Storage F5 / XN7-03 (High) | `user` held the target account and `np.user.name` the subject; `user.name` and `user` disagreed on one 4624 row; a 4625's `-` became a user. | **Fixed.** One rule on both paths: an explicitly stated user, else the Windows target, else the subject; the subject, when not the user, is `user.effective.name`; `-` is no value; `DOMAIN\user` is split. |
| Query D5 / Storage F4 (Medium) | The canonical name of a column-backed field read the document (`log.level` → a path nothing writes; `@timestamp exists` false in rules). | **Fixed.** Every spelling of a column-backed field reads the column, on both engines (see [How a spelling is resolved](#how-a-spelling-is-resolved)). |
| Query D7, D8, G4 (Medium) | `destination=X` threw; `\| regex <canonical>`, `multisort`, `join on`, `sequence` split dotted names; `proc` was the log source in ExQL and process.name at ingest. | **Fixed.** |
| XN7-01/02/04/05/07/08 (High) | `status`→action, `uid`→user, `gid`→rule id, `from`/`to`→mail, `EventType`→registry value, `path`→URL, `domain`→user domain, `category`→rule category, `message_id`→mail id, `transport`→protocol, `s-port`/`ipport`→the wrong end. | **Fixed.** Each key removed from the list that misread it; `transport` reads `network.transport`; `IpPort` is the source port. |
| XN7-06 (High) | Sysmon `Image` and 4688 `NewProcessName` (paths) were filed as `process.name`, so `process_name = powershell.exe` missed every Sysmon record. | **Fixed.** A path is `process.executable` and its basename the name, under whichever key it arrives; `process.parent.executable` added. |
| Ingest: Windows keys (High) | `IpAddress`, the most common Windows source-address key, was not an ingest spelling; Winlogbeat's nested `winlog.event_data` was not read at all. | **Fixed.** `IpAddress`/`IpPort`/`WorkstationName`, Sysmon 3's `SourceIp`/`DestinationPort`/`DestinationHostname`, Zeek's `id.orig_h`/`id.resp_h`/ports/bytes read; nested `event_data` keys are read as fallbacks behind the record's own. |
| XN7-11, XN7-13 (Medium) | 140 declared aliases resolved at search and never landed at ingest; 45 flat spellings of canonical names resolved nowhere. | **Fixed.** Every declared spelling is read at ingest (lowest priority, `EXNORM_SEARCH_ONLY_INGEST` excepted); a flat canonical spelling folds onto its field. |
| Ingest vocabulary (Medium) | `deny`/`DENY`/`denied`/`drop`/`reject`/`blocked` were six stored verdicts on a JSON record; protocol `6` stayed `6`; port 70000 stayed in the document. | **Fixed.** The parsers' verdict vocabulary applies to JSON records; IANA protocol numbers and case fold; a port outside 0..65535 is no port on either path. |
| Sigma importer (High) | `CommandLine`, `Image`, `ParentImage`, `DestinationPort`, `dst_port`, `EventID`, `LogonType` folded into `message`; `DestinationPort: 4444` matched any 4444 in the text. | **Fixed.** Mapped through ExNorm; a plain value on a precise field is exact (a number `equals`, a string an anchored case-insensitive regex); unknown spellings still fall to `message`; the exporter writes the Sigma spelling back. |
| Ingest D1 (High) | The cluster forward receiver kept seven columns and discarded the destination, port, protocol, action, user, IOCs and the normalized document. | **Fixed.** Everything the forwarder sends is kept. |
| Ingest D5, D6; CloudTrail (Medium) | OTLP read `server.address` as the source; the generic text route let the poster's address override the parsed one; a failed `ConsoleLogin` was `event.outcome: success`. | **Fixed.** |
| XN7-10 (Docs) | The model reference was said to still list bare `sha256`/`md5`/`sha1` as process-hash aliases. | **Did not reproduce**: the rows already read "not a bare `sha256`". |
| XN7-09 (Low) | `process` is an alias of `process.name` while CIM's `process` is the command line; `signature_id` is `event.code` while `rule.id` declares that CIM name. | **Deliberate, documented here**: a raw `process` key is a program name far more often than a command line, and CIM's `signature_id` is primarily the Windows event code. |
| Storage F1–F3 / Query D6 (High) | The normalized document never reached ClickHouse, the cold reader could not read it back (its column list spelt the column `normalized`, a name no file has), and `filterTierRows` dropped every `np.*` predicate on long-range rows — a 95-day `where process.name = …` returned unfiltered historical rows while the plan said the filters were re-applied. | **Fixed.** ClickHouse stores the document as JSON text (`normalized_payload`, reconciled onto existing tables), both tiers hand it back when the query reads a document field, and the residual pass evaluates every `np.*` predicate against it with the hot tier's array and negation semantics; a row with no document is refused and the plan says how many and against which fields (`tests/a-document-predicate-holds-on-every-tier.test.ts`). Column-backed fields were unaffected after D5: every spelling of them is pushed down. |
| Storage, found while proving the above (Medium) | The display pipes (`\| table`, `\| fields`) and the other in-memory pipes ran on the hot rows before the tier merge and were not re-applied to the ClickHouse and cold rows, so a long-range `\| table id, process.name` returned the historical rows unprojected (every column), and the merge sorted hot rows whose timestamp the projection had already dropped. | **Fixed.** On a raw-row query the display pipes are split off and run once over the merged, sliced rows; the row-shaping pipes (`where`, `eval`, `rename`, …) run on the hot rows and on every historical batch after its residual pass and id-dedup (`tests/a-display-pipe-projects-every-tier.test.ts`, end to end against PostgreSQL and a Parquet object). |
| Ingest D2 (High) | `/api/siem/logs/ingest/batch` never ran `normalizeLog`: three spellings of the source address read by hand, `port` only as `port`, `user` only as a string, an ECS `source` object stored in the source column, a level table of its own (`high` → error), a malformed timestamp reaching the insert as an Invalid Date. | **Fixed.** The batch route builds its row with `pushedLogRow` (the normalizer reads the record) and merges the gate's parse with `gatedPushedRow`, the one merge the generic route now uses too: the record's value wins the typed columns, the parser fills what it left empty, the two documents merge leaf by leaf. The push routes' level table delegates to the parsers' vocabulary. `tests/a-batch-record-lands-what-the-generic-route-lands.test.ts`. |
| Ingest D4 (High) | HEC, OTLP, Beats, the agent, the OCSF importer and the pollers landed their rows through `processIngestedLogs`, whose merge was the gate's own: the parser's address won the record's (`gate.parsedFields.x ?? log.x`) and the documents were spread, not merged. Beats, HEC and OTLP put the sender's own address into `sourceIp` as a fallback; the OCSF route computed action, port, protocol, IOCs and an ECS document and copied three fields; the Kafka punt consumer could hand the pipeline no timestamp. | **Fixed.** `receivedRowColumns`, on the merge the generic and batch routes share: the record's value wins, the parser fills what it left empty, the documents merge leaf by leaf with the record's typed fields present in the document too, the sender's address (`IngestableLog.posterIp`, set by Beats, HEC, OTLP and the agent relay) comes last, and an agent-relayed syslog line keeps its canonical header parse. The OCSF route passes its whole row. `tests/a-shipped-record-keeps-its-own-fields-on-every-receiver.test.ts`. HEC and Azure still serialize a structured record into `message` for the parser to re-read; file_watch carries no structured fields. |
| Ingest G1 (Medium) | The pollers write no normalized document, and neither does the Go ingest lane (`go-processor/`, custom fields only) — so on the historical tiers a long-range document predicate now refuses their rows and the plan says so. | **Open.** |
| Level tables (Medium) | Six tables graded a vendor's severity word into the stored `level` and four of them disagreed with the parsers' and with each other: `notice` was warn over Beats and info over OTLP, `crit` was info over HEC, `err` was info over OTLP, `panic` was info on all three receivers, and the auto-normalizer spelt `warning` as itself where every stored row says `warn`. | **Fixed.** The Beats, HEC, OTLP-text and auto-normalizer tables delegate to the parsers' `normalizeLevel` (the Go lane was already held to it); `tests/every-ingest-path-grades-a-level-the-same.test.ts` runs the vocabulary through every table. OTLP's numeric scale and Check Point's own scale stay their own. The push routes' `normalizePushedLevel` and the batch route's own table (`high` → error there, info on the push routes) were a seventh and an eighth; both now delegate. |
| Parser gaps (Medium) | Zeek conn fields, Sysmon `SourcePort`, 4624 `IpPort` from the *text* parsers, PAN source port/bytes/rule were not emitted as fields, so the JSON shape of an event landed them and the text shape did not. | **Fixed.** The Zeek TSV parser emits the source port, both byte counters and the duration of a conn record; the Sysmon XML/text parser emits event 3's source port and peer hostname; the Palo Alto CSV parser emits the rule, the source port and (TRAFFIC only) the byte counters and elapsed time — all under ExNorm ingest spellings; the Windows logon parsers say their IpPort is the *source* port (`tests/a-text-line-lands-what-its-json-twin-lands.test.ts`). |
| Storage F6 / Query G2 (Medium) | The `port` column is `dst ?? src`, and a parser's `port` was filed as the destination in the document whichever end it was — a 4624's IpPort, the client's port, became `destination.port`. | **Half fixed.** A parser that knows which end its port is says so (`NormalizedLog.portIs`), and the normalizer files it on that side; the Windows logon parsers say "source". The typed column keeps its dst-or-src meaning, documented at the column; a parser that does not say still defaults to destination. |
| Storage F7, F8 (Medium) | Field discovery was not ExNorm-aware — a residual `labels.<key>` whose key the model folds (`labels.action`, `labels.src`, `labels.duration`), or a flat key it folds, was registered as a new custom field — and labels crowded its cap: every path ranked by hits alone, so one device's residue could take all 500 slots. | **Fixed.** `planDiscoveries` reports a path that is only another spelling of a model field, with the field it means, and never registers it; structured paths come before residual labels, and labels take at most half the cap (`DISCOVERED_LABELS_CAP`). The discover endpoint says what it skipped. `tests/a-discovered-field-is-not-a-spelling-the-model-already-has.test.ts`. |
| Query G1, G3; nits | Staging and queue moves are positional; `user` case, IP `contains`, timestamp and duration units, the natural-language translator's routing words. | **Open.** |

## Release assessment, 2.1399.0: the document kept the address the column refused

`preferStructuredIp` (EXSIEM-104-001) keeps a malformed structured address out of
the typed column, but the stored document was still built from the record as
received, and its leaf won the merge over the parser's:

| ID | Finding | Disposition |
|---|---|---|
| EXSIEM-109-007 (High) | A Beats `source.ip` of `999.999.999.999`, a HEC `src_ip` of the same, an OTLP `client.address`/`server.address` that is not an address (a host name, which the semantic conventions allow), or a pushed record's garbage `src_ip`: the `source_ip`/`destination_ip` columns held the parser's valid address while `normalizedPayload.source.ip`/`destination.ip` held the sender's string, so a column predicate and a document predicate disagreed about one event. Reached through `receivedRowColumns` (Beats, HEC, OTLP, the agent, OCSF, the pollers) and through `gatedPushedRow` (the generic and batch routes). | Reproduced on 2.1400.0 through `processIngestedLogs` and the batch route. **Fixed.** `withSelectedAddresses` (`server/lib/pushIngestRow.ts`) makes the document's two address leaves the addresses the columns selected — set when there is one, a non-address leaf dropped when there is none; the raw value stays in `rawPayload`. The sender's fallback address is still a column-only value (D6). `tests/a-stored-document-holds-the-address-its-column-holds.test.ts`. |

## The API

| Method | Path | Returns |
|---|---|---|
| `GET` | `/api/exnorm` | The whole model: `{ name, version, counts, models: [{ id, name, description, cim, fields: [...] }], fields: [...] }`. Each field carries its `target` (`{ kind: "column", column }` or `{ kind: "np", path }`). Static; cached for an hour like `/api/exql/syntax`. |
| `GET` | `/api/exnorm/resolve?field=<spelling>` | `{ input, resolved, knownToExQL, field, exql, example }`. `field` is the ExNorm field the spelling means (or `null`); `exql` is the column or JSONB path the ExQL engine will execute the spelling against — the engine's own answer, so it also covers legacy aliases and catalogued dotted paths the model does not define; `knownToExQL: false` means a positive filter on it matches nothing. |

Both require a session or API key; neither reads tenant rows.

## The Data Fields page

The **Data Fields** page (admin) has two tabs. *Field Catalog* is the installed
dictionary it always showed. *ExNorm Model* lists every data model, its fields
and every spelling, filterable by any spelling, label or model, and has a
resolver box: type a spelling and it shows the field it means, the exact column
or path ExQL runs it against, and a ready-to-run example query. The tab reads
the model from the same module the engines do, so it cannot list a spelling the
engine does not know; the resolver asks the server, so what it shows is what a
query will do.

## Adding a field or a spelling

1. **A new spelling of an existing field:** add it to that field's `aliases` in
   `shared/exnorm.ts`. If raw records carry it under that key, add it to
   `ingest` too — at the **end**, so it never outranks a key the normalizer
   already read. That is the whole change: search, validation, the rule engine,
   the field picker, the API and the page all read the model.
2. **A new field:** add an `f(...)` entry under its model. `name` must be a
   catalog field (add one to `server/dataFieldCatalog.ts` if the normalizer
   stores a path the catalog lacks — that is a catalog fix, not a model
   convention). Give it a `column` only if `security_logs` has one. If the
   normalizer should read it, add `ingest` and make `doNormalize` pick from
   `I["<name>"]` and write the path.
3. Run the gate. It will tell you if the spelling folds onto another field's,
   if ExQL's legacy map already means something else by it, if the rule engine
   cannot resolve it, or if an ingest key does not land.
4. Update the counts in this document and in README's ExNorm paragraph; the gate
   recomputes both.

## The gate

`tests/exnorm-model.test.ts` (DB-free, in `ci.yml`) asks the real engines, not
the model, nine things:

1. The model is well-formed — unique names and short names, no folded-spelling
   collisions, no dotted alias, every model non-empty.
2. Every canonical name is a catalog field or typed column, with the catalog's
   own type.
3. ExQL: every short name and alias, in every case and separator convention,
   validates and executes against the field's column or path; every canonical
   dotted name still reads the document; the base segment treats a model
   spelling as a field; junk and the refused ambiguous spellings stay unknown;
   the `src_port` correction and the untouched legacy meanings are pinned.
4. The rule engine: every spelling matches as an `equals` condition through
   both the compiled and the interpreted matcher, resolves as a group key and a
   distinct-count key, and a control event without the value matches nothing.
5. Ingest: every one of the declared ingest keys, executed through
   `normalizeLog`, lands at the canonical path and in the typed column; a record
   with none of them fabricates no section.
6. The surfaces — README, this document, the rules guide, the API reference,
   the Data Fields page, the rule builder, the route registration and CI —
   state the model's counts and name its gate.

It was shown to fail before it shipped: an alias added to a second field, the
ExNorm tier removed from the ExQL resolver, and an ingest list emptied in the
normalizer each turned it red.

## Model reference

Generated from `shared/exnorm.ts`. *Stored in* is what the short name and every
alias resolve to; the canonical name in the first column always reads the
normalized document. Aliases are matched regardless of case and separators.

### Event (`event`)

What every event carries: when it happened, what produced it, the action and its outcome, the message and the log level. Splunk CIM: *Base fields*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `@timestamp` | `timestamp` | column `timestamp` | `_time`, `time`, `ts`, `datetime`, `event_time`, `EventTime` |
| `message` | `message` | column `message` | `msg`, `log_message` |
| `log.level` | `level` | column `level` | `log_level`, `loglevel`, `severityText`, `severity_label`, `severity_name` |
| `source` | `source` | column `source` | `log_source`, `app_name`, `appname`, `product`, `vendor` |
| `category` | `category` | column `category` | `cat`, `log_category` |
| `event.action` | `action` | column `action` | `act`, `event_action`, `eventAction`, `fw-action`, `fw_action`, `deviceAction` |
| `event.outcome` | `outcome` | `np.event.outcome` | `event_outcome`, `eventOutcome` |
| `event.category` | `event_category` | `np.event.category` | `eventCategory` |
| `event.type` | `event_type` | `np.event.type` | `eventType` |
| `event.code` | `event_code` | `np.event.code` | `EventCode`, `signature_id` |
| `event.severity` | `event_severity` | `np.event.severity` | `severity_id` |
| `event.dataset` | `dataset` | `np.event.dataset` | `event_dataset`, `eventDataset` |
| `event.module` | `module` | `np.event.module` | `event_module`, `eventModule` |
| `event.provider` | `provider` | `np.event.provider` | `event_provider`, `eventProvider` |
| `event.duration` | `duration` | `np.event.duration` | `event_duration`, `elapsed` |
| `log.syslog.facility.name` | `facility` | `np.log.syslog.facility.name` | `syslog_facility`, `facility_name` |
| `log.syslog.severity.name` | `syslog_severity` | `np.log.syslog.severity.name` | `syslog_severity_name` |
| `log.syslog.priority` | `syslog_priority` | `np.log.syslog.priority` | `pri`, `syslog_pri` |
| `tags` | `tags` | `np.tags` | — |
| `labels` | `labels` | `np.labels` | — |
| `user.name` | `user` | column `user` | `username`, `user_name`, `userName`, `uname`, `account`, `account_name`, `accountName`, `AccountName`, `SubjectUserName`, `subject_user_name`, `suser`, `sourceUserName`, `src_user`, `usr`, `principal`, `upn`, `user_principal_name`, `userPrincipalName` |

### Network Traffic (`network_traffic`)

Connections between a source and a destination: addresses, ports, MACs, byte and packet counts, protocol and direction. Splunk CIM: *Network_Traffic*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `event.action` | `action` | column `action` | `act`, `event_action`, `eventAction`, `fw-action`, `fw_action`, `deviceAction` |
| `source.ip` | `src_ip` | column `sourceIp` | `src`, `srcip`, `source_ip`, `sourceIp`, `ip_src`, `SourceAddress`, `source_address`, `sourceAddress`, `SourceIP`, `sourceIPAddress`, `c-ip`, `c_ip`, `client_ip`, `clientip`, `clientIp`, `ClientIP`, `remote_ip`, `remoteIp`, `remote_addr`, `remote_address`, `remoteAddress`, `caller_ip`, `callerIp`, `ip` |
| `source.port` | `src_port` | `np.source.port` | `srcport`, `source_port`, `sourcePort`, `sport`, `spt`, `s_port`, `client_port`, `c-port`, `c_port`, `port_src` |
| `source.mac` | `src_mac` | `np.source.mac` | `source_mac`, `sourceMac`, `smac`, `mac` |
| `source.domain` | `src_hostname` | `np.source.domain` | `source_hostname`, `sourceHostName`, `shost`, `src_domain`, `source_domain`, `sourceDomain` |
| `source.bytes` | `bytes_out` | `np.source.bytes` | `src_bytes`, `sent_bytes`, `sentbyte`, `bytes_sent`, `out-bytes`, `out_bytes`, `sourceBytes` |
| `source.geo.country_iso_code` | `src_country` | `np.source.geo.country_iso_code` | `source_country`, `srccountry`, `src_country_code`, `sourceCountry` |
| `destination.ip` | `dest_ip` | column `destinationIp` | `dst`, `dest`, `dst_ip`, `dstip`, `destip`, `destination_ip`, `destinationIp`, `destIp`, `dstIp`, `ip_dst`, `d_ip`, `DestinationAddress`, `destination_address`, `destinationAddress`, `DestinationIP`, `server_ip`, `serverIp`, `target_ip`, `targetIp` |
| `destination.port` | `dest_port` | column `port` | `port`, `dst_port`, `dstport`, `dport`, `dpt`, `destination_port`, `destinationPort`, `DestinationPort`, `destport`, `d_port`, `server_port`, `port_dst`, `ipport` |
| `destination.mac` | `dest_mac` | `np.destination.mac` | `dst_mac`, `destination_mac`, `destinationMac`, `dmac` |
| `destination.domain` | `dest_host` | `np.destination.domain` | `dst_host`, `dst_hostname`, `dest_hostname`, `destination_hostname`, `destinationHostName`, `dhost`, `dst_domain`, `destination_domain`, `destinationDomain` |
| `destination.bytes` | `bytes_in` | `np.destination.bytes` | `dst_bytes`, `dest_bytes`, `rcvd_bytes`, `rcvdbyte`, `bytes_received`, `in-bytes`, `in_bytes`, `destinationBytes` |
| `destination.geo.country_iso_code` | `dest_country` | `np.destination.geo.country_iso_code` | `destination_country`, `dstcountry`, `dst_country`, `destinationCountry` |
| `network.protocol` | `protocol` | column `protocol` | `proto`, `ip_proto`, `ipproto`, `network_protocol` |
| `network.transport` | `transport` | `np.network.transport` | `l4_proto`, `network_transport` |
| `network.direction` | `direction` | `np.network.direction` | `network_direction`, `flow_direction`, `dir` |
| `network.bytes` | `bytes` | `np.network.bytes` | `total_bytes`, `network_bytes` |
| `network.packets` | `packets` | `np.network.packets` | `total_packets`, `network_packets`, `pkts` |
| `network.community_id` | `community_id` | `np.network.community_id` | `communityId` |
| `network.vlan.id` | `vlan_id` | `np.network.vlan.id` | `vlan`, `vlanId` |
| `network.interface.name` | `interface` | `np.network.interface.name` | `iface`, `ifname`, `interface_name` |

### Authentication & Identity (`authentication`)

Who acted and on whose behalf: the account, its domain and id, the target account, the logon type. Splunk CIM: *Authentication*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `event.action` | `action` | column `action` | `act`, `event_action`, `eventAction`, `fw-action`, `fw_action`, `deviceAction` |
| `event.outcome` | `outcome` | `np.event.outcome` | `event_outcome`, `eventOutcome` |
| `source.ip` | `src_ip` | column `sourceIp` | `src`, `srcip`, `source_ip`, `sourceIp`, `ip_src`, `SourceAddress`, `source_address`, `sourceAddress`, `SourceIP`, `sourceIPAddress`, `c-ip`, `c_ip`, `client_ip`, `clientip`, `clientIp`, `ClientIP`, `remote_ip`, `remoteIp`, `remote_addr`, `remote_address`, `remoteAddress`, `caller_ip`, `callerIp`, `ip` |
| `user.name` | `user` | column `user` | `username`, `user_name`, `userName`, `uname`, `account`, `account_name`, `accountName`, `AccountName`, `SubjectUserName`, `subject_user_name`, `suser`, `sourceUserName`, `src_user`, `usr`, `principal`, `upn`, `user_principal_name`, `userPrincipalName` |
| `user.domain` | `user_domain` | `np.user.domain` | `UserDomain`, `userDomain`, `account_domain`, `logon_domain` |
| `user.id` | `user_sid` | `np.user.id` | `SubjectUserSid`, `userSid` |
| `user.email` | `user_email` | `np.user.email` | `userEmail`, `UserEmail`, `actor_email` |
| `user.target.name` | `target_user` | `np.user.target.name` | `TargetUserName`, `targetUser`, `target_user_name`, `dest_user`, `duser`, `destinationUserName`, `target_account` |
| `user.target.domain` | `target_domain` | `np.user.target.domain` | `TargetDomainName`, `target_user_domain` |
| `user.effective.name` | `effective_user` | `np.user.effective.name` | `subject_user`, `effective_user_name`, `effectiveUser` |
| `winlog.logon_type` | `logon_type` | `np.winlog.logon_type` | `LogonType`, `logonType`, `logontype`, `logon_type_id` |
| `winlog.logon_type_name` | `logon_type_name` | `np.winlog.logon_type_name` | `LogonTypeName`, `logonTypeName` |
| `winlog.event_id` | `event_id` | `np.winlog.event_id` | `EventID`, `eventId`, `eventid`, `EventId`, `win_event_id`, `windows_event_id` |

### Endpoint Process (`endpoint`)

Process execution: name, path, pid, command line, the parent process and image hashes. Splunk CIM: *Endpoint.Processes*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `user.name` | `user` | column `user` | `username`, `user_name`, `userName`, `uname`, `account`, `account_name`, `accountName`, `AccountName`, `SubjectUserName`, `subject_user_name`, `suser`, `sourceUserName`, `src_user`, `usr`, `principal`, `upn`, `user_principal_name`, `userPrincipalName` |
| `process.name` | `process_name` | `np.process.name` | `proc_name`, `processName`, `ProcessName`, `process`, `proc` — the basename; a path arriving under any of these is filed as the executable and its basename becomes the name |
| `process.executable` | `process_path` | `np.process.executable` | `exe`, `executable`, `process_exe`, `image_path`, `ImagePath`, `process_executable`, `Image`, `NewProcessName` (Sysmon's Image and 4688's NewProcessName are paths — XN7-06) |
| `process.pid` | `pid` | `np.process.pid` | `process_id`, `ProcessId`, `processId`, `NewProcessId`, `process_pid` |
| `process.command_line` | `cmdline` | `np.process.command_line` | `command_line`, `CommandLine`, `commandLine`, `ProcessCommandLine`, `cmd_line`, `process_command_line` |
| `process.working_directory` | `cwd` | `np.process.working_directory` | `working_directory`, `CurrentDirectory`, `current_directory`, `workingDirectory` |
| `process.parent.name` | `parent_process` | `np.process.parent.name` | `ParentProcessName`, `parentProcess`, `parent_process_name`, `parent_name` — the basename, as for `process.name` |
| `process.parent.executable` | `parent_process_path` | `np.process.parent.executable` | `ParentImage`, `parentImage`, `parent_image`, `parent_exe`, `parent_executable`, `parent_process_exe` |
| `process.parent.pid` | `ppid` | `np.process.parent.pid` | `parent_pid`, `ParentProcessId`, `parentProcessId`, `parent_process_id` |
| `process.parent.command_line` | `parent_cmdline` | `np.process.parent.command_line` | `ParentCommandLine`, `parent_command_line`, `parentCommandLine` |
| `process.hash.sha256` | `process_sha256` | `np.process.hash.sha256` | `process_hash_sha256`, `image_sha256`, `processHashSha256` — **not** a bare `sha256`, which is unscoped (EXSIEM-106-004) |
| `process.hash.md5` | `process_md5` | `np.process.hash.md5` | `process_hash_md5`, `image_md5` — **not** a bare `md5` |
| `process.hash.sha1` | `process_sha1` | `np.process.hash.sha1` | `process_hash_sha1`, `image_sha1` — **not** a bare `sha1` |
| `file.hash.sha256` | `sha256` | `np.file.hash.sha256` | `sha256_hash`, `hash_sha256`, `file_hash`, `file_sha256`, `SHA256`, `sha256sum` |
| `file.hash.md5` | `md5` | `np.file.hash.md5` | `md5_hash`, `hash_md5`, `file_md5`, `MD5` |
| `file.hash.sha1` | `sha1` | `np.file.hash.sha1` | `sha1_hash`, `hash_sha1`, `file_sha1`, `SHA1` |
| `host.name` | `computer_name` | `np.host.name` | `ComputerName`, `computerName`, `computer`, `machine_name`, `MachineName`, `machineName`, `dvchost`, `devname`, `device_name`, `deviceName`, `dvc`, `endpoint_name` |

### File (`file`)

Files and cloud objects: path, name, directory, extension, size and hashes. Splunk CIM: *Endpoint.Filesystem*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `user.name` | `user` | column `user` | `username`, `user_name`, `userName`, `uname`, `account`, `account_name`, `accountName`, `AccountName`, `SubjectUserName`, `subject_user_name`, `suser`, `sourceUserName`, `src_user`, `usr`, `principal`, `upn`, `user_principal_name`, `userPrincipalName` |
| `file.path` | `file_path` | `np.file.path` | `filePath`, `FilePath`, `TargetFilename`, `target_filename`, `full_path`, `object_key`, `objectKey`, `object_name`, `objectName`, `blob_name`, `blobName`, `resource_name` |
| `file.name` | `file_name` | `np.file.name` | `filename`, `fileName`, `FileName`, `basename` |
| `file.directory` | `file_dir` | `np.file.directory` | `directory`, `file_directory`, `dirname` |
| `file.extension` | `file_ext` | `np.file.extension` | `extension`, `file_extension`, `ext` |
| `file.size` | `file_size` | `np.file.size` | `filesize`, `fileSize`, `size` |
| `file.hash.sha256` | `sha256` | `np.file.hash.sha256` | `sha256_hash`, `hash_sha256`, `file_hash`, `file_sha256`, `SHA256`, `sha256sum` |
| `file.hash.md5` | `md5` | `np.file.hash.md5` | `md5_hash`, `hash_md5`, `file_md5`, `MD5` |
| `file.hash.sha1` | `sha1` | `np.file.hash.sha1` | `sha1_hash`, `hash_sha1`, `file_sha1`, `SHA1` |
| `file.owner` | `file_owner` | `np.file.owner` | `FileOwner`, `fileOwner` |

### Windows Registry (`registry`)

Registry keys, value names and the data written to them. Splunk CIM: *Endpoint.Registry*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `registry.key` | `registry_key` | `np.registry.key` | `reg_key`, `regkey`, `TargetObject`, `registryKey`, `RegistryKey`, `key_path` |
| `registry.path` | `registry_path` | `np.registry.path` | `reg_path`, `registryPath` |
| `registry.hive` | `registry_hive` | `np.registry.hive` | `hive`, `reg_hive` |
| `registry.value` | `registry_value` | `np.registry.value` | `reg_value_name`, `value_name`, `registryValueName`, `RegistryValueName` |
| `registry.data.strings` | `registry_data` | `np.registry.data.strings` | `reg_data`, `Details`, `registry_value_data`, `registryData` |

### Web & HTTP (`web`)

HTTP requests and responses: method, status, referrer, the URL and its parts, the user agent. Splunk CIM: *Web*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `source.ip` | `src_ip` | column `sourceIp` | `src`, `srcip`, `source_ip`, `sourceIp`, `ip_src`, `SourceAddress`, `source_address`, `sourceAddress`, `SourceIP`, `sourceIPAddress`, `c-ip`, `c_ip`, `client_ip`, `clientip`, `clientIp`, `ClientIP`, `remote_ip`, `remoteIp`, `remote_addr`, `remote_address`, `remoteAddress`, `caller_ip`, `callerIp`, `ip` |
| `destination.ip` | `dest_ip` | column `destinationIp` | `dst`, `dest`, `dst_ip`, `dstip`, `destip`, `destination_ip`, `destinationIp`, `destIp`, `dstIp`, `ip_dst`, `d_ip`, `DestinationAddress`, `destination_address`, `destinationAddress`, `DestinationIP`, `server_ip`, `serverIp`, `target_ip`, `targetIp` |
| `destination.port` | `dest_port` | column `port` | `port`, `dst_port`, `dstport`, `dport`, `dpt`, `destination_port`, `destinationPort`, `DestinationPort`, `destport`, `d_port`, `server_port`, `port_dst`, `ipport` |
| `destination.domain` | `dest_host` | `np.destination.domain` | `dst_host`, `dst_hostname`, `dest_hostname`, `destination_hostname`, `destinationHostName`, `dhost`, `dst_domain`, `destination_domain`, `destinationDomain` |
| `network.protocol` | `protocol` | column `protocol` | `proto`, `ip_proto`, `ipproto`, `network_protocol` |
| `http.request.method` | `http_method` | `np.http.request.method` | `method`, `request_method`, `requestMethod`, `httpMethod`, `cs-method`, `cs_method` |
| `http.response.status_code` | `status_code` | `np.http.response.status_code` | `http_status`, `httpStatus`, `http_status_code`, `statusCode`, `response_code`, `response_status`, `sc-status`, `sc_status` |
| `http.request.referrer` | `referrer` | `np.http.request.referrer` | `referer`, `http_referer`, `http_referrer`, `request_referrer`, `cs(Referer)`, `cs_referer` |
| `url.original` | `url` | `np.url.original` | `uri`, `request_uri`, `request_url`, `requestUrl`, `url_original`, `cs-uri-stem`, `cs_uri_stem` |
| `url.full` | `url_full` | `np.url.full` | `full_url`, `absolute_url` |
| `url.domain` | `url_domain` | `np.url.domain` | `url_host`, `http_host`, `request_host`, `urlDomain` |
| `url.path` | `url_path` | `np.url.path` | `uri_path`, `request_path`, `urlPath` |
| `url.query` | `url_query` | `np.url.query` | `query_string`, `queryString`, `uri_query`, `cs-uri-query`, `cs_uri_query` |
| `url.scheme` | `url_scheme` | `np.url.scheme` | `scheme` |
| `url.port` | `url_port` | `np.url.port` | — |
| `user_agent.original` | `user_agent` | `np.user_agent.original` | `useragent`, `userAgent`, `UserAgent`, `User-Agent`, `http_user_agent`, `cs(User-Agent)`, `cs_user_agent`, `ua` |

### DNS (`dns`)

DNS questions and answers: the name and type queried, the response code and the answers returned. Splunk CIM: *Network_Resolution*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `source.ip` | `src_ip` | column `sourceIp` | `src`, `srcip`, `source_ip`, `sourceIp`, `ip_src`, `SourceAddress`, `source_address`, `sourceAddress`, `SourceIP`, `sourceIPAddress`, `c-ip`, `c_ip`, `client_ip`, `clientip`, `clientIp`, `ClientIP`, `remote_ip`, `remoteIp`, `remote_addr`, `remote_address`, `remoteAddress`, `caller_ip`, `callerIp`, `ip` |
| `destination.ip` | `dest_ip` | column `destinationIp` | `dst`, `dest`, `dst_ip`, `dstip`, `destip`, `destination_ip`, `destinationIp`, `destIp`, `dstIp`, `ip_dst`, `d_ip`, `DestinationAddress`, `destination_address`, `destinationAddress`, `DestinationIP`, `server_ip`, `serverIp`, `target_ip`, `targetIp` |
| `network.protocol` | `protocol` | column `protocol` | `proto`, `ip_proto`, `ipproto`, `network_protocol` |
| `dns.question.name` | `dns_query` | `np.dns.question.name` | `qname`, `query_name`, `queryName`, `dns_question_name`, `dns_name`, `rrname`, `dnsQuery` |
| `dns.question.type` | `dns_query_type` | `np.dns.question.type` | `qtype`, `query_type`, `queryType`, `record_type`, `rrtype` |
| `dns.response_code` | `dns_rcode` | `np.dns.response_code` | `rcode`, `dns_response_code`, `reply_code` |

### Email (`email`)

Mail flow: sender, recipients, subject, message id and attachments. Splunk CIM: *Email*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `email.from.address` | `email_from` | `np.email.from.address` | `from`, `sender`, `mail_from`, `from_address`, `sender_address`, `emailFrom` |
| `email.to.address` | `email_to` | `np.email.to.address` | `to`, `recipient`, `recipients`, `rcpt`, `mail_to`, `to_address`, `emailTo` |
| `email.subject` | `subject` | `np.email.subject` | `email_subject`, `mail_subject` |
| `email.message_id` | `message_id` | `np.email.message_id` | `messageId`, `email_message_id` |
| `email.attachments.file.name` | `attachment_name` | `np.email.attachments.file.name` | `attachment`, `attachments`, `attachment_file_name` |

### Host (`host`)

The machine an event is about: its name, id, operating system and addresses. Splunk CIM: *Endpoint / Inventory*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `host.name` | `computer_name` | `np.host.name` | `ComputerName`, `computerName`, `computer`, `machine_name`, `MachineName`, `machineName`, `dvchost`, `devname`, `device_name`, `deviceName`, `dvc`, `endpoint_name` |
| `host.id` | `host_id` | `np.host.id` | `hostId`, `machine_id`, `machineId` |
| `host.ip` | `host_ip` | `np.host.ip` | `hostIp`, `host_ip_address`, `asset_ip` |
| `host.os.name` | `os_name` | `np.host.os.name` | `osName`, `OSName`, `operating_system`, `host_os` |

### Windows Event Log (`windows`)

The Windows event log envelope: event id, channel, provider, record id, activity id and the event data block. Splunk CIM: *Change / Authentication*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `event.code` | `event_code` | `np.event.code` | `EventCode`, `signature_id` |
| `event.provider` | `provider` | `np.event.provider` | `event_provider`, `eventProvider` |
| `winlog.logon_type` | `logon_type` | `np.winlog.logon_type` | `LogonType`, `logonType`, `logontype`, `logon_type_id` |
| `service.name` | `service_name` | `np.service.name` | `ServiceName`, `svc_name` — a Windows service installed (7045) or started; a cloud API's `serviceName` is `cloud.service.name` |
| `winlog.logon_type_name` | `logon_type_name` | `np.winlog.logon_type_name` | `LogonTypeName`, `logonTypeName` |
| `host.name` | `computer_name` | `np.host.name` | `ComputerName`, `computerName`, `computer`, `machine_name`, `MachineName`, `machineName`, `dvchost`, `devname`, `device_name`, `deviceName`, `dvc`, `endpoint_name` |
| `winlog.event_id` | `event_id` | `np.winlog.event_id` | `EventID`, `eventId`, `eventid`, `EventId`, `win_event_id`, `windows_event_id` |
| `winlog.channel` | `channel` | `np.winlog.channel` | `log_channel`, `Channel`, `winlog_channel`, `LogName`, `log_name` |
| `winlog.provider_name` | `provider_name` | `np.winlog.provider_name` | `ProviderName`, `SourceName`, `winlog_provider` |
| `winlog.record_id` | `record_id` | `np.winlog.record_id` | `RecordId`, `RecordNumber`, `record_number` |
| `winlog.activity_id` | `activity_id` | `np.winlog.activity_id` | `ActivityId`, `ActivityID` |
| `winlog.event_data` | `event_data` | `np.winlog.event_data` | `EventData`, `winlog_event_data` |

### Cloud (`cloud`)

Cloud provider context: provider, region, account, instance, service and project. Splunk CIM: *Cloud*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `cloud.provider` | `cloud_provider` | `np.cloud.provider` | `cloudProvider`, `csp` |
| `cloud.region` | `region` | `np.cloud.region` | `awsRegion`, `aws_region`, `cloud_region`, `cloudRegion` |
| `cloud.account.id` | `account_id` | `np.cloud.account.id` | `accountId`, `AccountId`, `aws_account_id`, `awsAccountId`, `recipientAccountId`, `subscription_id`, `subscriptionId`, `cloud_account_id` |
| `cloud.instance.id` | `instance_id` | `np.cloud.instance.id` | `instanceId`, `InstanceId`, `vm_id`, `vmId` |
| `cloud.service.name` | `cloud_service` | `np.cloud.service.name` | `eventSource`, `event_source`, `serviceName`, `cloudService` |
| `cloud.project.id` | `project_id` | `np.cloud.project.id` | `projectId`, `gcp_project` |

### Container (`container`)

Container identity: id, name, image and runtime. Splunk CIM: *Endpoint*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `container.id` | `container_id` | `np.container.id` | `containerId`, `ContainerId`, `docker_id` |
| `container.name` | `container_name` | `np.container.name` | `containerName` |
| `container.image.name` | `image_name` | `np.container.image.name` | `container_image`, `imageName`, `containerImage` |
| `container.runtime` | `container_runtime` | `np.container.runtime` | `runtime` |

### Threat & Detection (`threat`)

The detection that fired and the technique it maps to: rule id, name and category, MITRE ATT&CK technique and tactic, vulnerability id and score. Splunk CIM: *Intrusion_Detection / Vulnerabilities*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `rule.id` | `rule_id` | `np.rule.id` | `ruleId`, `RuleId`, `sig_id`, `alert_signature_id` |
| `rule.name` | `rule_name` | `np.rule.name` | `ruleName`, `signature`, `signature_name`, `sig_name`, `sig_msg`, `alert_signature` |
| `rule.category` | `rule_category` | `np.rule.category` | `alert_category`, `signature_category`, `ruleCategory` |
| `threat.technique.id` | `mitre_technique` | `np.threat.technique.id` | `technique_id`, `techniqueId`, `mitre_technique_id`, `mitreTechniqueId`, `attack_technique`, `mitre_id` |
| `threat.tactic.id` | `mitre_tactic` | `np.threat.tactic.id` | `tactic_id`, `tacticId`, `mitre_tactic_id`, `attack_tactic` |
| `vulnerability.id` | `cve` | `np.vulnerability.id` | `cve_id`, `cveId`, `CVE`, `vuln_id`, `vulnerability_id`, `vulnerabilityId` |
| `vulnerability.severity` | `vuln_severity` | `np.vulnerability.severity` | `vulnerability_severity`, `cvss_severity` |
| `vulnerability.score.base` | `cvss_score` | `np.vulnerability.score.base` | `cvss`, `cvss_base`, `cvss_base_score`, `cvssScore`, `base_score` |

### Database (`database`)

Database activity: the database, the statement and the engine. Splunk CIM: *Database*.

| Field | Short name | Stored in | Other spellings |
|---|---|---|---|
| `database.name` | `db_name` | `np.database.name` | `dbName`, `database_name`, `db` |
| `database.query` | `db_query` | `np.database.query` | `sql`, `statement`, `db_statement`, `sql_statement`, `query_text`, `dbQuery` |
| `database.system` | `db_type` | `np.database.system` | `db_system`, `database_type`, `dbType`, `db_engine` |
