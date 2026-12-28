# ExQL Reference

ExQL is ExSIEM's query language — the same idea as Splunk's SPL, QRadar's AQL,
Sentinel's KQL, or Elastic's EQL: a base search piped through a chain of
transformations, compiled to SQL under the hood. Every query is
`<source + filters> [| <pipe>] [| <pipe>] ...`.

```
firewall action=block last 1h | count by sourceIp | head 20
auth last 24h | where user starts_with svc_ | count by sourceIp
dns last 1h | where message contains txt | streamstats count by sourceIp
```

This document is generated from `server/exqlEngine.ts` (the parser and
executor, ~10,500 lines) and cross-checked against `tests/exql-search.test.ts`
and the other `tests/exql-*.test.ts` gates that pin real, proven-working
queries. Where the file's own comments disagree with what the code actually
does, this document follows the code. File:line references are given
throughout so any claim here can be re-checked against the source directly.

The same syntax table this document is built from ships live at
`GET /api/exql/syntax` (`EXQL_SYNTAX_HELP`, `server/exqlEngine.ts:9814`) and
powers the in-app help panel in the ExQL Explorer — if this document and the
running server ever disagree, the endpoint is the one actually executing
queries.

> Two version strings exist and disagree slightly: the file's header comment
> (line 2) says "v3.0"; `EXQL_SYNTAX_HELP.version` (what the API actually
> serves) says `"3.2"`. Treat the API's value as authoritative.

---

## Contents

1. [Query anatomy](#1-query-anatomy)
2. [Sources](#2-sources)
3. [Base search syntax](#3-base-search-syntax)
4. [Shortcuts](#4-shortcuts)
5. [Time ranges](#5-time-ranges)
6. [Pipes](#6-pipes)
7. [Where operators](#7-where-operators)
8. [Stats functions](#8-stats-functions)
9. [Field names and normalization](#9-field-names-and-normalization)
10. [ioclookup, lookup, join, and reference sets](#10-ioclookup-lookup-join-and-reference-sets)
11. [Row limits and pagination](#11-row-limits-and-pagination)
12. [The HTTP API](#12-the-http-api)
13. [Security note: why attack strings reach the engine verbatim](#13-security-note-why-attack-strings-reach-the-engine-verbatim)
14. [Client surfaces: Log Search vs. the ExQL Explorer](#14-client-surfaces-log-search-vs-the-exql-explorer)
15. [Gotchas](#15-gotchas)
16. [Example queries by use case](#16-example-queries-by-use-case)

---

## 1. Query anatomy

A query is a **base segment** (which source, which filters, which time range)
followed by zero or more **pipe segments** separated by `|`. Pipes and quoted
strings are parsed quote-aware, so a `|` inside `"..."` or `'...'` doesn't
split the pipeline (`server/exqlEngine.ts:1027-1036`).

```
<source> [field=value ...] [last Nh | today | from ... to ...] | <pipe1> | <pipe2> | ...
```

Two conveniences the parser applies before anything else runs:

- **Implicit base query.** If a query starts directly with a pipe-style
  command — `count by`, `stats`, `where`, `top N`, `sort`, `table`, `dedup`,
  `head N`, `tail N`, `regex`, `ioclookup`, `risk`, `streamstats`,
  `eventstats`, `delta`, `accum`, `transaction`, `extract`, `multistats` —
  `"last 24h | "` is silently prepended so the query still has a source and a
  window. A bare `makeresults` gets `"last 1h | "` instead
  (`server/exqlEngine.ts:1014-1018`).
- **SQL-style rewrite.** `SELECT <cols> FROM <source> [WHERE …] [GROUP BY f]
  [ORDER BY f [asc|desc]] [LIMIT n]` is accepted and rewritten into the pipe
  form above before parsing continues (`GROUP BY`→`count by`, `COUNT(*)`→
  `stats count`, the column list→`table`, `ORDER BY`→`sort`, `LIMIT`→`head`).
  `OFFSET` in SQL text is **not** honored — pagination is the `offset` field
  in the HTTP request body, not query text (`server/exqlEngine.ts:980-1013`).

A query is capped at **8,000 characters** by the parser
(`_MAX_QUERY_LENGTH`, line 895) and **4,000** by the HTTP route
(`server/exqlEngine.ts:3469`) — the route's limit is the one that actually
applies to anything sent over `/api/exql/execute`.

---

## 2. Sources

Twelve first-class sources, each backed by its own table:

| Source | What it queries |
|---|---|
| `logs` | Security log events — the default when no source is named |
| `alerts` | SIEM alert records |
| `offenses` | Offense/case records |
| `blade:anomalies` | UEBA behavioral anomalies |
| `blade:profiles` | UEBA user risk profiles |
| `iocs` | IOC / threat-intelligence entries |
| `assets` (or `network`) | Network asset inventory |
| `rules` (or `correlations`) | Correlation detection rules |
| `users` | User accounts (sensitive fields hidden) |
| `playbooks` | SOAR automation playbooks |
| `agents` | Log-collection agents |
| `tenants` | Tenant records — analysts see their own; superadmins can search all |

### Virtual sources

Everything else — `auth`, `firewall`, `web`/`proxy`, `dns`, `endpoint`/`edr`,
`cloud`, `email`/`email_logs`, `vpn`, `database`/`db`, `malware`,
`intrusion`/`ids`/`ips`, `phishing`, `waf`, `dlp`, `vuln`/`scanner`,
`container`/`k8s`/`docker`, `winlog`/`windows`, `sysmon`, `linux`/`syslog`,
`netflow`/`network_flow`, `application`/`app_logs`, `iam`, `audit`, `cdn`,
`api`, `osquery`, `ssh`, `rdp`, `smb`, `ftp`, `telnet`, `ldap`, `kerberos`,
`saml`, `oauth`, `aws`, `azure`, `gcp`, `o365`, `gsuite`, `powershell`,
`registry`, `wmi`, `scheduled_tasks`, `dhcp`, `ntp`, `tor`, `honeypot`,
`threats`, `anomalies`, `blocked`, `failed`, `privileged`, `admin`,
`scanning`, `bruteforce`, `lateral`, `exfil`, `c2`, `ransomware`, `exploit`,
`zeroday`, `spam`, `cryptominer`, `backdoor`, `pentest`, `insider`,
`supply_chain`, `storage`, `serverless`, `secrets`, `compliance`, `mobile`,
`ot`, `helpdesk`, `devops`, `chat`, `backup` — is **not a separate table**.
Each one queries `logs` with a category/keyword filter pushed in for you
(`server/exqlEngine.ts:1050-1362`, ~150 regex branches). `firewall action=block`
and `logs source contains firewall action=block` reach the same rows.

On top of the category list, roughly 100 **vendor names** route to the same
virtual filters — `crowdstrike`/`sentinelone`/`carbonblack`→`endpoint`,
`okta`/`duo`/`cyberark`→`iam`/`privileged`, `palo_alto`/`fortinet`/
`cisco_asa`/`checkpoint`/`sophos_fw`→`firewall`, `zscaler`/`cloudflare`/
`akamai`→`web`/`cdn`, `tenable`/`qualys`/`rapid7`→`vuln`, `misp`/
`virustotal`/`shodan`→`threats`, `aws_guardduty`/`cloudtrail`/`azure_ad`/
`gcp_audit`→their respective cloud/IAM filters, and more
(`server/exqlEngine.ts:1248-1362`). `splunk`/`qradar`/`elastic` pass through
with no filter added.

An OR-chain of pure virtual-source keywords — `auth OR firewall` — ORs all
matching virtual filters together instead of only matching the first one
(`server/exqlEngine.ts:1055-1124`). `blade:X` prefixes route to UEBA/asset/
rule/etc. sources; an unrecognized `blade:vendor` falls back to
`source contains vendor` (lines 1132-1160).

---

## 3. Base search syntax

### `field=value` filters

A fixed allowlist of fields (`KV_ALLOWED_FIELDS`, `server/exqlEngine.ts:1865-1880`)
can be filtered directly in the base segment with no `where`:

```
source level category sourceip destinationip user action protocol
hostname severity status entity port type criticality risklevel
assignedto ruletype threatscore / threat_score riskscore confidence
message issecurityrelevant storagetier
```

Supported operators: `=`, `!=`, `>=`, `<=`, `>`, `<`, and the text operators
`contains`, `not_contains`, `starts_with`/`startswith`, `ends_with`/`endswith`,
`regex`, `not_regex`, `in`, `not_in`, `in_referenceset`, `not_in_referenceset`
(`server/exqlEngine.ts:1940`). Values may be quoted (`"..."`/`'...'`) or bare.

`source=logs` is a special no-op — dropped as a leftover UI placeholder
(`server/exqlEngine.ts:1913-1920`).

Any **ExNorm spelling** (`shared/exnorm.ts`) is a field here too — `ip_src=…`,
`dest_port=3389`, `EventID=4625` — and so is any **canonical dotted name**, the
model's own (`destination.ip=10.0.0.5`, `user.name=jdoe`) or a catalogued ECS
path (`cloud.provider=aws`), which routes to the typed column when the field has
one and to the normalized document otherwise. The base segment reads a dotted
name whole: before the 2026-10-14 audit it captured only the last segment, so
`destination.ip=X` filtered the *source* column (the `ip` alias) and left
`destination.` behind as a message keyword. An OR of two filters on one field
collapses to one `in` whether or not the query opens with a routing word
(`logs level=error OR level=warn` used to keep only `warn`).

A `field=value` where the field is **not** known to any of those doesn't error —
it becomes a literal `message contains "field=value"` search
(`server/exqlEngine.ts:1949-1962`). This is how CEF/syslog-style pairs like
`Foo=bar` end up working as full-text search even though `Foo` isn't a field.

### Keyword search

A word with no field in front of it — `fin-db-07`, `jsmith`,
`evil-login.example`, `ZX-4411` — or a `"quoted phrase"` is a **keyword**, and on
logs it matches an event when it occurs, case-insensitively, **anywhere in it**:

- the message, `source` (the sending host or product), `user`, `sourceIp`,
  `destinationIp`, `category` or `action`; or
- any string **value** of the normalized document (`host.name`, `url.full`,
  `process.command_line`, `labels.*` …) or of the raw record the sender posted
  — including keys the normalizer does not map (`{"customer_ref":"ZX-4411"}`
  is found by `ZX-4411`).

What never matches: a field **name** (`host`, `url`, `gateReason`,
`customer_ref` match nothing by themselves — every raw record carries
`gateReason`, and "host" would otherwise match every event with a host), and
the two keys ExSIEM writes into every raw record for itself, `parserUsed` and
`gateReason`, whose values are skipped too. Numbers inside the documents are
not matched as text (the event's own text and the string fields usually carry
them: `4625` finds `event.code: "4625"`).

How several keywords combine:

| Query | Means |
|---|---|
| `jsmith failed` | both words, anywhere, in any order |
| `"connection refused"` | that exact phrase |
| `failed OR refused` | either |
| `fin-db-07 NOT jsmith` | the first, and not the second anywhere |
| `Firewall` | the firewall family's logs **or** events mentioning "firewall" |
| `Firewall blocked` | (firewall family or the word) **and** (blocked family or the word) |
| `message:fin-db-07` | the message text only — the explicit shortcut keeps its column |

A word that also names a log family (the virtual sources in [§2](#2-sources):
`firewall`, `auth`, `blocked`, `failed`, `dns`, `windows`, `fortigate` …) still
selects that family and now also matches the events that say the word —
`Firewall` finds a pfSense block (category `firewall`) and "The Windows Firewall
has blocked an inbound connection" (category `network`). Every family word in
the query applies; before 2026-10-22 only the first did (`Firewall blocked`
searched firewall logs and dropped `blocked`), `failed OR refused` was read as
AND, and a bare keyword looked at the `message` column alone.

Next to a shortcut or a `field=value`, each leftover word is its own keyword
(`host:fin-db-07 jsmith 4625` = the host and both words). They used to be one
phrase, so the words had to be adjacent and in that order. A quoted phrase in
such a query keeps every word in it: `user:jsmith "powershell encoded"` used to
search for `encoded`, because the routing words were stripped from inside the
quotes.

Not keywords: a bare IPv4 address or CIDR (it stays the exact `ip:` pivot, source
or destination), anything with an operator (`message in 4625`,
`sourceIp in_referenceset "Bad IPs"`, `user=jdoe`), and the routing word `logs`.

A bare address is the same condition as `ip:` with that address wherever it
stands in the base segment: `203.0.113.6 last 7d | stats count` counts the events
that address is the source or destination of, `NOT 203.0.113.6` excludes it, and
two addresses are two conditions. Until 2026-12-23 only the Log Search bar
rewrote a bare address, and only when the query had no pipe; anywhere else the
address was removed from the keyword text and nothing took its place, so the
query answered with every log of the window. An address inside quotes, the
operand of a comparison (`message contains 10.0.0.5`) or one side of an `OR` is
not a pivot.

The same rule holds on every tier: the hot store evaluates it in SQL
(`server/exqlKeywordSearch.ts`), ClickHouse narrows by a superset over the row's
text and both documents and the engine applies the exact rule to what comes
back, and the cold archive's readers (in-process and worker) apply it per row
(`server/lib/keywordText.ts`, `server/parquetWorker.cjs`). A log family is
evaluated on a historical row too: the family table in `server/exqlVirtualSources.ts`
is data, built into SQL for the hot store and read against each ClickHouse and
cold row with PostgreSQL's `ILIKE`/`=` semantics, and composed the way the SQL
composes it (EXSIEM-109-008). Until then a family's condition existed only as
SQL and every historical row passed it, so a 95-day `Firewall` returned the older
window's DNS and SSH events too. A keyword `stats
count` is not pushed to ClickHouse: its pre-filter is a superset, which in a count
is an over-count, so the answer keeps the hot/warm partial and its coverage
warning.

Cost: the message has a trigram and a full-text index; the documents do not (an
index over every payload would be paid on every insert). A keyword reads the
rows of the tenant and time window and stops at the page for a row search — fine
for interactive windows, slower than `message:x` over months of a busy tenant.
When you know the text is in the message, `message:x` is the fast path.
Measured on one PostgreSQL 16 tenant of 200,000 events in 24 hours (payloads of
the usual size; median of three): a word found only in one raw record, 1.9 s
(the whole window is read); the same text as `message:x`, 6 ms (index, and it
finds nothing — the text is not in the message); a host name in 4,400 events,
0.5 s (`host:` 0.25 s); a word in every event, 80 ms (the first page fills)
against 330 ms for `message:x`.

### Suggestions as you type

The Log Search bar drops down the names the tenant has actually seen: after
`host:` or `hostname:` the hosts, after `user:` the users, and under a bare word
of two characters or more the hosts it could be the start of (picking one writes
`host:<name>`). Field-name completions are listed below them. ↑/↓ move, Tab or
Enter takes the highlighted entry, Esc closes; Ctrl/⌘+Enter still runs the
search. The **Host** and **User** quick filters drop down the same lists, and an
empty box lists the most recently seen.

The lists come from `GET /api/logs/suggest` (`docs/API.md`), backed by the
`observed_values` table (`server/observedValues.ts`): each stored log adds its
source, `host.name` and `host.hostname` as hosts and its user and `user.name` as
users — collected in memory by the batch writer and written every 15 seconds,
never inside a flush. The first time a tenant asks, its newest 50,000 logs seed
the list, so names stored before the list existed are there. Hosts also include
the tenant's registered agents and network assets. Not recorded: the sources
ExSIEM writes itself when a sender named none (`http-ingest`, `unknown` …), empty
values and values over 255 characters. IP addresses are not suggested — there
are too many of them to keep — and a name not seen for 180 days is dropped.

### Boolean OR / AND / NOT

The base query and `| where …` share **one** Boolean grammar
(`server/exqlBoolean.ts`): `NOT` binds tightest, then `AND`, then `OR`;
adjacent conditions are ANDed; parentheses nest to any depth; connectives are
case-insensitive and are text inside quotes; `field between A and B` is one
condition. Each condition is read by the same function in both places, so
`message:"x"` or `sourceIp:"198.51.100.44"` means the same thing before and
after the pipe, and every operator is kept (`port>100 OR port<22` is a range
OR, never an `IN` list).

```
message:"M" AND message:"alpha"                         both must appear
message:"M" AND (sourceIp:"198.51.100.44" OR sourceIp:"198.51.100.45")
action=deny OR port=22                                  either
logs | where NOT (port between 1 and 10) AND user != "svc"
```

- `NOT` is pushed to the conditions by De Morgan's law and each operator is
  flipped to its exact complement; a condition with no exact complement (a log
  family word such as `firewall`) is **refused**, never run positive.
- The expression becomes "conditions every alternative shares" AND "an OR of
  AND-groups" — evaluated identically on PostgreSQL, ClickHouse and the cold
  archive. More than 64 alternatives after expansion is refused.
- A bare keyword, a log-family word or a multi-column shortcut (`host:`,
  `domain:`) may AND with an OR but cannot itself be one alternative of an OR:
  `message:fail foo OR bar` is refused (AND binds tighter, so it means
  `(message:fail foo) OR bar`); write `message:fail (foo OR bar)`. An OR made
  only of bare keywords stays the keyword search (`needle OR other`, with or
  without a leading `logs`).
- An unreadable condition, an unclosed parenthesis or a dangling connective
  refuses the whole query with the reason; nothing is silently dropped.
- An OR with a leg on a computed field (`eval`, `rex`, …) is decided after the
  pipes on every tier, never narrowed in SQL first.

### Comparison and text operators

`=`, `!=`, `>`, `<`, `>=`, `<=` plus the text operators listed in
[§7](#7-where-operators) are compiled in `buildCondition()`
(`server/exqlEngine.ts:8390`). A few behaviors worth knowing:

- `contains` on `message`: a single alphanumeric token uses Postgres
  full-text search (`tsvector`/`to_tsquery`, GIN-indexed); anything else
  falls back to `ILIKE '%term%'` (lines 8562-8575).
- `severity`/`level` comparisons (`>=`, `<=`, etc.) expand to a rank-based
  token set rather than comparing strings lexicographically (lines
  8503-8512).
- Every **negative** operator (`!=`, `not_contains`, `not_regex`, `not_in`,
  …) is NULL-inclusive by design: a missing field satisfies the exclusion.
  This is a deliberate anti-evasion choice, not an oversight — an attacker
  can't dodge `user != "admin"` by omitting the `user` field.
- `regex`/`not_regex` run as Postgres `~*` and are ReDoS-gated
  (`safeRegex`/`isSafeRegex`); a rejected pattern **fails closed** — it
  matches nothing rather than erroring (lines 8628-8639).
- `np.*` (parsed/normalized ECS payload) and `rp.*` (raw payload) address
  JSONB paths directly and get array-aware matching for ECS fields stored as
  JSON arrays (lines 8408-8494).

### Wildcards

General `field=value` and `contains` **do not** interpret `*`/`?` as
wildcards — this is more limited than Splunk users may expect. The only
places wildcards work:

- The `user:` shortcut — `*`→`%`, `?`→`_`, compiled to `ilike`/`not_ilike`
  (`user:*` matches any non-null user; `user:adm*` matches a prefix).
- The raw `ilike`/`like` `where` operators, where you supply the full SQL
  `%`/`_` pattern yourself.

### Quoting

`"..."` and `'...'` are both accepted. Pipe-splitting and OR/AND-splitting
are quote-aware, so a literal `|`, `AND`, or `OR` inside a quoted value is
not mis-tokenized.

**Inside a quoted value, `\\` is one backslash** (and `\"`/`\'` an embedded
quote). A value may contain — and end with — a backslash, which Windows paths
do constantly: `where message contains 'HKLM\\SOFTWARE\\'` is a search for
`HKLM\SOFTWARE\`, and the pipes after it run normally.

That unescaping happens **before** a `regex` operand reaches the pattern
engine, so a regex that must match a literal backslash needs **four**:

```
windows last 24h | where message regex 'run(once)?\\\\key'   ← matches RunOnce\Key
windows last 24h | where message contains 'CurrentVersion\\'   ← two is one backslash
```

Two in a regex arrive as one, which is an invalid escape, and the query is
refused rather than silently answering zero. A pattern the engine cannot
compile — or whose shape its ReDoS guard rejects — is reported the same way:
the predicate matches nothing and the result says so, because "0 results" and
"your pattern was refused" are opposite instructions.

---

## 4. Shortcuts

Shortcuts are `keyword:value` filters resolved by a dedicated registry
(distinct from the `field=value` KV parser). This is the full set
`EXQL_SYNTAX_HELP.shortcuts` advertises (`server/exqlEngine.ts:10309-10389`):

| Shortcut | What it does |
|---|---|
| `ip:X.X.X.X` | Filter sourceIp OR destinationIp (any direction) |
| `net:10.0.0.0/24` | CIDR filter — source or destination in subnet |
| `hour:9-17` | Time of day: 09:00 up to (not including) 17:00. `hour:22-6` wraps midnight; `hour:9:30-17:45` takes minutes; `hour:14` is the hour from 14:00; `hour:0-6,18-24` is either span. `hour:business` is the tenant's business hours on its business days and `hour:off` every other moment (both from the tenant's SLA settings; 09:00–17:00 Monday to Friday when there are none). `NOT hour:…` is the complement. Logs only |
| `day:mon-fri` | Day of the week: names, lists and spans (`day:sat,sun`, `day:fri-mon`), `day:weekend`, `day:weekday`, `day:business`. `NOT day:…` is the complement. Logs only |
| `tz:America/New_York` | The clock `hour:` and `day:` are read on. Without it: the tenant's SLA time zone, else UTC — and the result says which was used |
| `user:name` | Filter by user/username (`user:*` = any user; `user:adm*` = prefix wildcard) |
| `hostname:name` / `host:server01` | Filter by hostname (partial match) — the event's source, its message, or its normalized `host.name` / `host.hostname` (an agent's events carry the product in `source` and the machine in `host.name`) |
| `port:N` | Filter by destination port; `port:80-443` = range |
| `proto:tcp` | Filter by protocol |
| `hash:MD5orSHA256` (also `sha256:`, `sha1:`, `md5:`) | Search for a file hash |
| `cve:CVE-2024-XXXX` | Search for a CVE identifier |
| `severity:critical` | Filter by severity |
| `category:malware` | Filter by event category |
| `action:block` | Filter by action — any value (`action:login_success`, `action:file_write`), a comma list, or `NOT action:x`; the verb forms normalise (`blocked` → `block`, `allowed` → `allow`, `denied` → `deny`) |
| `app:nginx` | Filter by application/service name |
| `domain:evil.com` | Hostname or message contains the domain |
| `email:user@corp.com` | User or message contains the email address |
| `process:cmd.exe` | Message contains the process name |
| `asn:AS15169` | Message contains the ASN |
| `tag:value` | Filter by category/tag |
| `rule:rule-name` | Message or source contains the rule name |
| `country:US` | Message contains the country name/code |
| `org:finance` / `dept:hr` | Organization/department in user or category |
| `os:windows` | Message contains the OS type |
| `actor:APT28` | Message contains the threat-actor name |
| `mitre:TXXXX` (aliases `ttp:`, `technique:`) | MITRE ATT&CK technique ID |
| `tactic:TA0001` | MITRE tactic ID |
| `sig:sigma-rule-id` | Message contains a Sigma rule ID |
| `score:>80` | Threat/risk score with an operator (`>=`, `>`, `=`) |
| `blade:anomalies` / `blade:profiles` | Route to the UEBA anomaly/profile source |
| `src:1.2.3.4` | Source IP (alias for `ip:`) |
| `dst:1.2.3.4` | Destination IP |
| `file:cmd.exe` | Filename mentioned in the event |
| `cmd:powershell` | Command-line string in the event |
| `url:/admin` | URL or path in the event |
| `status:404` | HTTP response status code |
| `method:POST` | HTTP request method |
| `family:mirai` | Malware family name |
| `verdict:malicious` | Verdict/classification |
| `agent:agent-name` | Filter by agent/collector name |
| `sensor:sensor-name` | Filter by sensor/log source |
| `high:` / `med:` / `low:` | Standalone severity filter |
| `warn:` / `error:` / `info:` | Standalone level filter |
| `allowed:` / `blocked:` / `denied:` / `failed:` / `success:` | Standalone action filter |
| `alert:alert-name` | Alert name in the event |
| `offense:123` | Offense ID reference |
| `bytes:>1000000` | Bytes-transferred threshold |
| `since:2024-01-01` / `before:2024-12-31` | Date boundary (shortcut form of the time-range keywords) |
| `tenant:Acme Corp` | Switch tenant (analysts: own tenant only; superadmins: any) |
| `NOT <shortcut>:value` | Exclude instead of select — works on every shortcut above. Mixing polarities is fine (`app:nginx NOT app:apache`). `NOT tenant:` is refused, since that shortcut picks a data source rather than comparing a value |
| `A OR B` / `A AND B` | Boolean keyword search on log messages |

---

## 5. Time ranges

Parsed by `parseTimeRange()` (`server/exqlEngine.ts:757`), checked in this
order, each stripping its matched text out of the query:

1. **Named ranges**: `today`, `yesterday`, `this week`, `this month`,
   `this year`, `last week`, `last month`, `last quarter`, `last year`.
   Calendar-aware — built from `Date` constructors, not fixed millisecond
   offsets, specifically so a DST transition doesn't drop or duplicate an
   hour (`yesterday`'s comment at line 771 documents this was a real bug).
2. **`last N<unit>`**: `last 24h`, `last 7d`, `last 30m`, `last 2w`.
   Units: `h`/`hr`/`hour`/`hours`, `d`/`day`/`days`, `w`/`week`/`weeks`,
   `m`/`min`/`minute`/`minutes` (**`m` is minutes, not months**). `N` must
   be `1`–`10000` or the query is refused (HTTP 400 on the API): `"Invalid time
   range value: N. Must be between 1 and 10000."` The upper bound is always "now" — future-
   dated rows are excluded.
3. **`from YYYY-MM-DD[THH:MM:SS[.fff][Z|±HH:MM]] to YYYY-MM-DD[...]`**, or `from
   ...` alone (open-ended). Fractional seconds are part of the time in every
   absolute form below — `after 2026-11-24T21:20:02.467Z` is one bound, the
   form JavaScript's `toISOString()` and the Log Search page's Custom Range
   produce.
4. **`since YYYY-MM-DD[...]`**.
5. **`after YYYY-MM-DD[...]`** — sets the start boundary.
6. **`before YYYY-MM-DD[...]`** — sets the end boundary.
7. **`between YYYY-MM-DD[...] and YYYY-MM-DD[...]`** — a bare (date-only) end
   is extended to `23:59:59` so the range is inclusive.

`after`/`before` are checked unconditionally (not gated on whether a range
was already found), so they can layer on top of a named range or `last N`.

There is **no** `earliest=`/`latest=` syntax despite the Splunk-SPL
familiarity, and no relative-to-a-field time math (`-1d@d` doesn't exist) —
only the forms above.

If a request's `timeRange` field (e.g. `"7d"`, `"24 h"`) isn't already
expressed in the query text, the HTTP route injects a `last <n><unit>` token
before the first `|` (`enrichExQLQuery()`, `server/routes/featureRoutes.ts`).
Whether the query already states a window is the parser's own answer
(`queryStatesItsOwnWindow()`), so `last 24h`, `last 24 hours`, `today`, absolute
`after … before …` dates and `since:` all count, and a query that has one is
never given a second: the body's `timeRange` is ignored for it.

---

## 6. Pipes

The canonical `PipeType` union has 33 members
(`server/exqlEngine.ts:741-748`); `limit` and `bucket`/`concat`/`b64decode`/
`length` are parser aliases onto other pipe types, not distinct ones. This
table is `EXQL_SYNTAX_HELP.pipes` (`server/exqlEngine.ts:10222-10269`) plus
execution notes read directly from the implementation:

| Pipe | Syntax | Notes |
|---|---|---|
| `where` | `where <field> <op> <value>` | Boolean AND/OR/NOT/paren support — see [§3](#3-base-search-syntax) |
| `top` | `top N <field>` | `N` clamped 1–1000; field defaults to `source` |
| `rare` | `rare N <field>` | Least-frequent instead of most-frequent |
| `count` | `count by <field>` | `count` alone = total row count; `count as alias`; multi-field `count by f1,f2` delegates to `multistats` |
| `stats` | `stats [fn](<field>) by <groupField>` | Accepts comma- or space-separated multi-function lists (`stats count avg(x) max(x)`); more than one function auto-routes to `multistats`. No `by` = one aggregate row over all matches. `count` counts events; `count(<field>)` counts the events that carry the field. `min(timestamp)` / `max(timestamp)` are first seen and last seen, written as ISO-8601 times (null when nothing matched). A result column is named `<fn>_<field>` with the field as it was written (`avg(bytes)` → `avg_bytes`). A second aggregate may follow — `stats count by port \| stats count` — and is worked out over every group of the first (see [§15](#15-gotchas)) |
| `sort` | `sort <field> [asc\|desc]` | `+field`/plain = asc, `-field` = desc; `NULLS LAST` on both directions. A key that is NOT a database column (an `eval`/`risk` field, a `np.*` payload path) is ordered in memory over a bounded pool of up to 50,000 matching rows — with `head N` that is still the top N of the match set, and when the pool cannot hold the match set the result says so |
| `head` / `tail` | `head N` / `tail N` | Non-numeric `N` defaults to 10; `0` or negative is clamped to **0 rows returned while `totalCount` still reports the full match count** — see [§15](#15-gotchas) |
| `limit` | `limit N` | Aliases directly to a `head` pipe — not a distinct pipe type at runtime |
| `sample` | `sample N` | Random N-row sample; default 100 |
| `timeline` | `timeline` | Forces `ORDER BY timestamp DESC` |
| `timechart` | `timechart span=1h count [by field]`, `timechart span=1h avg(<field>) [by field]` | `span=<N><unit>` (`s/m/h/d/w`), clamped 1 min–52 weeks. Charts a `count`, or the `sum`, `avg`, `min` or `max` of a field: each bucket then carries `count` and `<fn>_<field>`. A bucket in which no event has a number for the field has a null average, minimum and maximum (its sum is 0). Any other function — `dc(user)`, `p95(port)`, a bare `max` — is refused rather than counted |
| `dedup` | `dedup <field>` | Comma-separated multi-field supported; defaults to `message` |
| `table` | `table f1,f2,f3` | Projects to exactly the listed fields |
| `fields` | `fields f1,f2` / `fields - f1 f2` | Include list, or exclude with `-` |
| `eval` | `eval newField=if(cond,val1,val2)` or an expression | Multi-assignment via `eval a=expr1, b=expr2`; supports math, `if()`, `case()`, `cidrmatch()`, string functions; each computed value is capped at 1,000,000 chars |
| `rename` | `rename oldField as newField` | Comma-separated pairs; internally an `eval` with `rename:true` |
| `search` | `search "keyword"` | `search field op value` becomes a `where`; bare `search "text"` = `message contains text` |
| `enrich` | `enrich` | No args — IP/user enrichment via BLADE + IOC DB |
| `fillnull` | `fillnull value=X` | All fields, or `fillnull field1 field2 value=X` for specific ones; bare `fillnull 0` also works |
| `extract` | `extract "regex" from field as newField` | Also accepts `extract field=fieldname "regex"` and bare `extract "regex"` (applies to `message`) |
| `format` | `format json\|csv\|table` | Output-format hint only |
| `streamstats` | `streamstats count(<f>) as <name> [by <field>]` | **Running** per-row statistic; O(1) incremental for most functions, a bounded 256-row window for order-statistic ones (median/pN/values/list) |
| `eventstats` | `eventstats avg(<f>) as <name> [by <field>]` | Aggregate over **all** matching rows, appended to **every** row — a window-function join, not running-per-row |
| `mvexpand` | `mvexpand <field>` | Expands a JSON array field into one row per element; output capped at 100,000 rows |
| `rex` | `rex "(?P<name>pattern)" from field` | Named-capture-group extraction into new columns; `mode=sed` variant; `field=` prefix or `from field` suffix forms |
| `delta` | `delta <field> [as <name>]` | Difference between consecutive row values; default alias `delta_<field>` |
| `accum` | `accum <field> [as <name>]` | Running total; default alias `accum_<field>` |
| `addtotals` | `addtotals [col=name]` | Appends a totals row; `col=` names it (default `_totals`) |
| `transpose` | `transpose [header_field=<f>]` | Pivots rows to columns |
| `bin` (alias `bucket`) | `bin <field> span=N [as name]` | Equal-width numeric bucketing; `span=N<unit>` where `M`=month, `m`=minute (case matters); default alias `<field>_bin`. A row with no value for the field gets no bucket (`null`), not the bucket that holds 0 |
| `replace` | `replace <field> pattern="regex" with="str"` | Also accepts sed-style `s/pattern/replacement/[flags]` and arrow syntax `val1->val2` |
| `coalesce` | `coalesce f1 f2 as result` | First non-null/non-empty value across the fields; default alias `coalesced` |
| `concatv` (alias `concat`) | `concatv f1 f2 as result [sep=" "]` | Space- or comma-separated field lists; default separator is one space; default alias `concat_result` |
| `split` | `split field [delim=","] [as name]` | Splits into an array field; default alias `<field>_parts` |
| `urldecode` | `urldecode field [as name]` | Default alias `<field>_decoded` |
| `base64decode` (alias `b64decode`) | `base64decode field [as name]` | Default alias `<field>_decoded` |
| `len` (alias `length`) | `len field [as name]` | Default alias `<field>_len` |
| `risk` | `risk field1=weight1 field2=weight2 as score` | Weighted composite score; default alias `riskScore` |
| `lookup` | `lookup iocs\|assets on <field> [as prefix]` | Enriches by joining the field value against `iocs`/`assets`; prefix defaults to `<source>_` |
| `transaction` | `transaction by <field> [maxspan=5m] [maxevents=100] [startswith="login"] [endswith="logout"]` | Sessionizes rows — see the note below the table |
| `sequence` | `sequence [field=value] [field2=value2] ...` | Ordered step pattern — see below |
| `makeresults` | `makeresults count=N` | Generates N synthetic rows (`source:"makeresults"`), capped at 1,000; useful for testing pipe/eval logic without real data |
| `multisort` | `multisort field1 desc, field2 asc` | Multi-field sort with per-field direction |
| `multistats` | `multistats count, avg(threatScore) by source, category` | Multiple aggregate functions across multiple group-by keys in one pass |
| `join` | `join source=<src> on <field> [keep f1,f2]` | Real sub-query — see below |
| `regex` (pipe form) | `regex field="pattern"` | Alternate spelling for `where field regex "pattern"`; bare form targets `message` |
| `level:X` / `category:X` (pipe-position) | `\| level:error`, `\| category:malware` | Not a named pipe type — falls through the parser's default case into a `where` filter. `level`/`severity`/`lvl`/`sev:` accept `error/warn/info/debug/critical/high/medium/low` (`high`→error, `medium`→warn, `low`→info) |
| *(unrecognized command)* | — | **Silently ignored**, not an error — only `GET /api/exql/syntax`'s validator flags it, with a "did you mean" suggestion |

Three pipes deserve more than a table cell:

- **`transaction`** sessionizes rows. Execution always re-sorts rows
  **ascending** by timestamp first, regardless of the query's display order
  (the file's own history notes this was once a bug: the default newest-
  first order made every `maxspan` comparison silently pass and
  `_tx_duration_ms` always compute as 0). Rows are grouped by `byField` (or
  one global group if omitted). A `startswith` match on `message` **always**
  starts a new transaction, closing any open one for that key first —
  earlier behavior wrongly merged consecutive sessions into one.
  `endswith`/`maxspan`/`maxevents` each force a flush-and-restart. Output
  rows carry `_tx_duration_ms`.
- **`sequence`** steps are `[field="value" ...]` bracket groups. Execution
  scans rows in order; when a row satisfies every k/v in the **current**
  step (case-insensitive substring match), it's tagged `_seq_match:true`
  and the step index advances, wrapping back to 0 after the last step — so
  it can catch a repeating cycle, not just one occurrence.
- **`join`** is a genuine sub-query, not a static table: `join source=alerts
  on sourceIp keep severity` re-runs `"alerts"` as its own ExQL query and
  joins the results in-memory by equality on `sourceIp`. Matched fields land
  as `join_<field>` columns (never overwriting the join key itself); `keep`
  restricts which right-side fields are copied (default: all). Neither
  `alerts` nor `offenses` has a `sourceIp` column of its own, so joining on
  `sourceIp` against them resolves it from each source's own evidence first —
  `alerts.sourceLogIds` for alerts, the `log_offense_mapping` table for
  offenses — before the join's lookup runs (`server/exqlJoinEvidence.ts`).
  An alert or offense with no linked log has no resolvable `sourceIp` and
  simply won't match.

---

## 7. Where operators

A `where` field token is `@?[\w.]+`, plus a `-` **only inside a spelling ExNorm
defines** (`fw-action`, `c-ip`, `sc-status`, `cs-uri-stem`, `User-Agent`). A leaf
the grammar cannot read is a **parse error and the query is refused** with the
leaf named; before the 2026-10-14 audit such a leaf was dropped and the query ran without it,
so `where fw-action = deny` returned every row of the tenant. Every operator
below means the same thing on a typed column and on a normalized-document path
(`cmdline`, `process.name`, `event_id`, …): the document path used to treat
`not_regex`, `in`, `not_in`, `ilike`, `between` and the underscore-less
`startswith`/`endswith` as an equality match.

`EXQL_SYNTAX_HELP.operators` (`server/exqlEngine.ts:10270-10286`):

| Operator | Meaning |
|---|---|
| `=` | Exact match |
| `!=` | Not equal |
| `>` / `<` / `>=` / `<=` | Numeric or date comparison |
| `contains` | Case-insensitive substring match |
| `not_contains` | Does not contain substring |
| `starts_with` | Value starts with prefix (case-insensitive) |
| `ends_with` | Value ends with suffix (case-insensitive) |
| `is_null` | Field is null or missing |
| `is_not_null` | Field has a non-null value |
| `between N and M` | Value is between N and M (inclusive) |
| `regex` | PostgreSQL case-insensitive regex (`~*`) |
| `not_regex` | Does NOT match the regex |
| `in` | Match any value from a comma-separated list |
| `in_referenceset "Set name"` | Field value is a member of the tenant's named reference set |
| `not_in_referenceset "Set name"` | Field value is NOT in the named reference set (missing/empty counts as not-in) |

`like`/`not_ilike`/`ilike`/`not_like` also exist in the implementation (used
internally by shortcut wildcards) but are not advertised in the help table —
the caller supplies the full SQL `%`/`_` pattern.

---

## 8. Stats functions

`EXQL_SYNTAX_HELP.statsFunctions` (`server/exqlEngine.ts:10287-10308`),
usable anywhere a `fn(field)` is accepted — `stats`, `multistats`,
`count by` (itself really `stats count by`), `streamstats`, `eventstats`:

| Function | Meaning |
|---|---|
| `count` | Count of rows in group |
| `avg` (alias `mean`) | Average of a numeric field |
| `sum` | Sum of a numeric field |
| `min` / `max` | Minimum / maximum value |
| `distinct` (alias `dc`) | Count of distinct values |
| `p50` (alias `median`) / `p90` / `p95` / `p99` | Percentile (any `p1`–`p100` is accepted, not just these four) |
| `stddev` | Population standard deviation |
| `variance` | Population variance |
| `range` | max − min |
| `values` | Comma-separated list of **distinct** values |
| `list` | Comma-separated list of **all** values, duplicates kept |
| `first` / `last` | First/last value by row order |
| `mode` | Most frequently occurring value |
| `sumsq` | Sum of squared values (for variance) |

`values`/`stddev`/`variance`/`avg` round to 4 decimal places. Non-numeric
values are excluded from numeric aggregates but still counted by
`count`/`distinct`/`values`/`list`/`first`/`last`/`mode`.

### A dotted field works in every pipe

`host.name`, `process.command_line`, `http.response.status_code`,
`dns.question.name` — every ECS/ExNorm field name ([§9](#9-field-names-and-normalization))
resolves to a path inside the `normalized_payload` column, and it is usable in
**any** pipe, not only the ones that aggregate in SQL:

```
sysmon last 24h | dedup host.name | table host.name,timestamp
sysmon last 24h | eval who = host.name + "/" + process.name | count by who
web last 6h | stats avg(http.response.status_code) by host.name
web last 6h | urldecode url.original as u | where u contains "select"
endpoint last 24h | len process.command_line as n | sort n desc
logs last 7d | bin http.response.status_code span=100 as b | count by b
```

Two things to know:

- **`.` is also this grammar's string-concatenation operator**
  (`eval x = level . "-" . action`). A dotted name is read as a FIELD when it
  resolves to one, and as concatenation when it does not — so `host.name` is the
  host and `level.action` is `"info" + "allow"`. Put spaces around the operator
  when you mean concatenation of two field values.
- **A numeric statistic over a payload field skips non-numeric values.** The
  payload holds whatever the sender put there, so `avg`, `sum`, the percentiles,
  `stddev`, `variance` and `range` read only values that look like numbers;
  everything else is NULL to them, exactly like a numeric column with NULLs.
  `avg` over a text field is therefore `null`, not a row count.

### Grouping by a field the table has no column for

`count by`, `top N`, `rare N` and `stats … by` all accept a field that no
source column provides — anything a `eval`, `rex`, `bin`, `extract` or `risk`
pipe computed earlier in the same query. That is the normal way to group by
something the schema does not store:

```
logs last 24h | eval hour = strftime(timestamp, "%H") | count by hour
auth last 24h | rex field=message "for (?<who>[a-z_]+) from" | top 10 who
logs last 7d  | bin threatScore span=10 as score_range | count by score_range
```

The grouping is done in memory, after those pipes have run, so it cannot be
pushed down to SQL. The engine reads matching rows into a pool of **50,000**.

**A count adds up, so it is exact.** When more rows match than the pool holds,
`count by`, `top`, `rare`, a `stats` of `count`, `sum`, `min`, `max` or `avg`
(grouped or a single total), and several of `count`/`sum`/`min`/`max` at once,
are answered a pool at a time — the newest 50,000 rows, then the next — and the
groups are merged; the pipes after the aggregate run once, over the merged
groups. Over a week of 436,430 events
`rex "Failed password for (?P<who>[a-z]+) from" from message | top 5 who` takes
about eight seconds and returns the database's counts. This needs every pipe
before the aggregate to work on one row at a time (`where`, `eval`, `rex`,
`extract`, `bin`, `replace`, `coalesce`, `fillnull`, `len`, `urldecode`,
`split`, `mvexpand`, `join`), a time range on the query, and no more than 2,000,000
matching rows or 60 seconds.

**Anything else over more than 50,000 rows is a sample, and says so.** A
`distinct`, a percentile, `stddev`, or a multi-statistic that includes one of
them or an `avg`, over a computed field, or a
query with a `dedup`, `head` or `streamstats` before the aggregate,
reads the newest 50,000 matching rows; the result carries a warning —
*Computed over the 50,000 most recent of N matching rows* — and a `sampled`
field (`read`, `matched`). Add a filter or narrow the window until the query
matches fewer rows; group by a real column when one exists.

### What is counted by the database

Everything that can be, over every matching row of the hot and warm tiers:

- a single statistic, grouped or not (`count by user`, `stats avg(port) by source`);
- **several statistics at once** — `stats count, distinct(user), max(port) by
  category`, `multistats …` — when every field is a column or a document path.
  `list(field)` has no bounded SQL form and stays in memory, as does any
  multi-statistic query with an `eval`/`rex`/`dedup`/`ioclookup` before it;
- **a filter on the result** — `count by source | where count > 5000`,
  `stats count as n by user | where n > 20`, `stats count | where count > 100`,
  and a `where` on a field an `eval` *after* the aggregate derives
  (`| eval pct = count / 10 | where pct > 5`). The pipes after an aggregate run in
  the order they are written, over all of its groups.

Until 2026-12-23 the last two were worked out in memory over a pool of the
newest rows and reported as the answer: over a week of 436,430 events
`stats count, distinct(user) by category` gave `syslog 44,628` (the table held
145,425) and `count by source | where count > 5000` listed 2 sources of 9.

**How many groups come back.** `top N` and `rare N` return N. Any other grouped
aggregate reads up to 10,000 groups, runs the pipes that follow over all of them
(`count by user | sort count asc | head 5` is the five smallest of every user),
and shows the 50 largest unless the query says `| head N`. `totalCount` is the
number of groups, and a result cut to 50 says *Showing 50 of N groups*.

**An unknown statistic is refused** (`stats bogus(port)` → *"bogus" is not a
statistic*). It used to be answered with a row count under that name.

**So is an argument the engine cannot honour.** `timechart span=banana` (it
charted hourly buckets), `span=0s`, `eval x =`, `join source=<not a source>`
(it ran a keyword search for the word) and a `join` on a query that does not
read logs (`alerts | join source=logs …` never joined anything — start from
the logs: `logs | join source=alerts on sourceIp keep severity`). Each is
HTTP 400 with the reason from the search routes.

**A statistic written without brackets, and a timechart function it does not
chart, are refused too** (2026-12-28). `stats blah by category` and
`stats sum by level` were read as `count`; `timechart span=1h avg(bytes)`,
`sum(…)`, `dc(user)` and `p95(port)` all drew the number of events per bucket.
A timechart now computes `sum`, `avg`, `min` and `max` of a field and refuses
the rest; a `timechart` written after another aggregate is refused, because
groups have no time to bucket.

**An aggregate may follow an aggregate.**
`logs last 30d | stats count by sourceIp | where count > 1000 | stats count`
answers *how many sources sent more than a thousand events*. The first
aggregate is worked out as it is alone — every tier, the archive included — and
asked for all of its groups rather than the 50 a screen lists; everything from
the second aggregate on runs over those rows. Until 2026-12-28 every aggregate
after the first was dropped without a word and the first one's rows were
returned. When the first aggregate matches more than 10,000 groups, the second
covers the 10,000 largest and the result says so.

**`count(<field>)` counts the events that carry the field.** It counted every
event, the ones with no value included, so `stats count(user)` and
`stats count` were the same number. Ungrouped or grouped, alone or beside
other statistics, its column is `count_<field>` unless it is given a name with
`as`.

**First seen and last seen are times.** `stats min(timestamp) as first,
max(timestamp) as last by user` gives ISO-8601 times on every tier, and sorts
by them. Two statistics in one `stats` used to answer 0 for both, and over an
archived range a number of milliseconds. `range(timestamp)` is the
milliseconds between the first and the last event.

**One statistic has one form.** A single `stats avg(port)` used to come back as
text to two places (`"498.45"`), and the same average beside another statistic
or over an archived range as a number to four (`498.4493`); an average above
100,000,000 failed outright. A numeric statistic is now a number to four
places however it is worked out.

**A pipe before an aggregate decides which rows it sees** (2026-12-28).
`head 10 | stats count` is 10, `sort bytes desc | head 10 | stats sum(bytes)`
is the sum of the ten largest, and `sample`, `tail`, `fields`, `table`,
`streamstats`, `delta`, `accum` and `fillnull` written before an aggregate are
applied first, in the order they are written. The aggregate used to be worked
out from the search and its `where` filters alone and these pipes were dropped
— `head 10 | stats count` counted every matching event. A `head N` or `tail N`
names how many rows that is. With any of the others and no limit, the engine
reads up to 50,000 rows, newest first, and when more matched the result says
the statistic is over the rows read. `fillnull value=X <fields>` before an
aggregate is exact over every matching row (it is the `eval` of each field).

**A filter after an `eval` or `fillnull` reads the new value.**
`eval user = coalesce(user, "none") | where user = none` used to filter on the
stored column and find nothing; so did a statistic of a column an `eval`
assigned (`eval port = coalesce(port, 0) | stats avg(port)` averaged the
column as stored).

**`dedup a, b` keeps one row per pair.** It kept one row per `a`.

**`top` and `rare` rank one field.** `top 3 user by category` dropped the `by`
and is now refused with the query to write instead.

**A row search ranked by a field ranks the archive too.**
`logs last 90d | sort bytes desc | head 10` returned the ten largest of the
resident tier and called the answer complete. When the range reaches the
archive and every matching row can be read together (up to 50,000), the rows
of every tier are ranked and the receipt says *ranked by bytes over every
matching event, resident and archived*. When more match than that, the answer
is PostgreSQL's exact ranking of the resident tier — as it was — but it is now
marked incomplete and says the archived events were not ranked. A range inside
the warm tier is PostgreSQL's own ranking, exact for any number of rows, as
before. The same holds for `sort … | head N` written before an aggregate.

**A join is applied before an aggregate that follows it.**
`logs | join source=alerts on sourceIp keep severity | count by join_severity`
counts the joined rows. Until 2026-12-25 the count ran first, over rows that had
not been joined, and the join then wrote one right-hand row's value into the
single group; a `where join_severity is_not_null` before the count dropped
every row. A row with no value for the join key matches nothing. A join
written *after* an aggregate (`count by sourceIp | join source=alerts on
sourceIp keep severity`) adds its fields to the groups. The right-hand source
is read up to 10,000 rows, newest first (it was the source's default page of
1,000).

**A filter on a computed field before several statistics keeps its rows.**
`eval x = port * 2 | where x > 100 | stats sum(x) as s, count as c` returned no
row: the filter ran before the statistics, as written, and then a second time on
their result, which has no `x`.

**A filter on a count works on alerts and offenses too**:
`alerts | count by severity | where count > 5`.

### A name that cannot group says so

Not every field name the engine accepts in a `where` filter can be grouped by.
`hostname`, `domain`, `country` and `host` are **text shortcuts** that search
several columns at once ([§4](#4-shortcuts)) — useful in a filter, but a
shortcut has no single value per row, so grouping by one puts every matched row
in a single unlabelled bucket. The same is true of a field belonging to another
source (`title`, `riskScore`, `role`, `loginAttempts`), and of a name that
resolves to nothing at all.

The engine reports each of these rather than returning the bucket silently, and
names the field to use instead:

```
logs last 24h | count by hostname
  ⚠ Cannot group by "hostname" in count by — it is accepted in a `where`
    filter … but no log row carries it as a single column, so every matched row
    falls into a single unlabelled bucket instead of being grouped; group by
    "host.name" instead.
```

| You typed | Group by this instead |
|---|---|
| `host`, `hostname`, `machine`, `device`, `server`, `node` | `host.name` |
| `domain`, `fqdn` | `dns.question.name` |
| `site`, `website` | `url.domain` |
| `country`, `geo`, `location` | `source.geo.country_iso_code` |
| `tenant`, `customer`, `org` | `tenantId` |

The warning covers `count by`, `top`, `rare`, `stats … by`, `timechart … by`,
`eventstats`/`streamstats`, `transaction by` and `dedup`, and the field a
statistic reads as well as the field rows are grouped by — `stats
distinct(hostname) by message` answers `0`, which reads as a measurement, so it
is reported too. `dedup` gets its own wording because its failure is worse than
an empty chart: every row has the same empty key, so the query returns ONE row
and `totalCount` agrees.

A second warning covers the case nothing static can predict — the field
resolves (`np.host.name`, `threatScore`) but no row in the matched set carries
a value, so the one bucket is the whole result:

```
⚠ Grouped by "np.host.name", but no row in the matched set carries a value for
  it — the single bucket holds all 120 matched rows rather than being a
  grouping.
```

Warnings from the engine and from validation are **merged**, never replaced, so
a query with a typo still carries the partial-tier undercount notice
([§11](#11-row-limits-and-pagination)).

---

## 9. Field names and normalization

Every user-typed field name — in `where`, `count by`/`stats … by`, `sort`,
`top`/`rare`, `dedup`, `rename`, `extract`/`rex` targets, `bin`, `coalesce`/
`concatv`, `split`/`urldecode`/`base64decode`/`len`, `risk`, `lookup`,
`join on`, and `sequence` step keys — passes through `normalizeField()`
(`server/exqlEngine.ts:3166-3263`) first. `np.*`/`rp.*` paths pass through
unchanged. The alias table:

| You type | Resolves to |
|---|---|
| `sourceip`, `src`, `src_ip`, `srcip`, `source_ip`, `ip` | `sourceIp` |
| `destinationip`, `dst`, `dst_ip`, `dstip`, `destip`, `dest`, `dest_ip`, `destination_ip` | `destinationIp` |
| `severity`, `sev` | `severity` |
| `level` | `level` |
| `source`, `src_host` | `source` |
| `category`, `cat` | `category` |
| `user`, `username`, `account`, `uname`, `entity` | `user` |
| `action`, `act` | `action` |
| `hostname`, `host`, `fqdn` | `hostname` |
| `destination` | `destinationIp` |
| `message`, `msg`, `log`, `description` | `message` |
| `timestamp`, `time`, `ts`, `datetime` | `timestamp` |
| `status`, `state` | `status` |
| `protocol`, `proto` | `protocol` |
| `port`, `dst_port`, `dstport` | `port` (`src_port`/`srcport`/`ipport` read `np.source.port` — Windows IpPort is the logon's source port) |
| `riskscore` | `riskScore` |
| `threatscore`, `threat_score` | `threatScore` |
| `isactive` | `isActive` |
| `is_security_relevant`, `issecurityrelevant` | `isSecurityRelevant` |
| `storage_tier` | `storageTier` |
| `ai_priority_score` | `aiPriorityScore` |
| `assignedto` | `assignedTo` |
| `ipaddress` | `ipAddress` |
| `ostype`, `os` | `operatingSystem` |
| `appname`, `vendor`, `product` | `source` (`proc` is ExNorm's `process.name`) |
| `confidence`, `type`, `criticality`, `department`, `owner`, `name` | unchanged (already canonical) |

> `entity` used to map to a non-existent `"username"` column and threw a SQL
> error on every use — it's mapped straight to `user` now.

**ECS field paths** (`process.name`, `winlog.event_id`, `file.hash.sha256`,
`registry.key`, `dns.question.name`, `http.request.method`,
`network.protocol`, `event.action`, `event.outcome`, `event.category`, and
more) route to `np.<path>` — the JSONB `normalized_payload` column. Two
fallback rules extend this beyond the hard-coded list: a dotless field in the
built-in catalog (`tags`, `labels`) routes to `np.<field>`; any dotted field
whose leading segment is a known ECS family (`source.geo.city_name`,
`cloud.provider`, `tls.client.ja3`, …) routes to `np.<path>` too. This is
what makes the whole field catalog (`server/dataFieldCatalog.ts`) queryable
without a hand-written alias for every field.

**Case in a payload path is data, and the catalog's spelling wins.** The
normalizer stores a vendor's key verbatim, so Windows EventData lives at
`winlog.event_data.SubjectUserName` — the spelling the catalog advertises.
Type it in any case you like (`…subjectusername` works) and it resolves to the
catalogued path; a dotted path the catalog does *not* carry keeps the case you
typed, because only the sender knows how it spells its own keys. 101 of the
1,068 catalogued fields carry upper case — the whole 4624/4625/4688/4698 set
(`SubjectUserName`, `TargetUserName`, `LogonType`, `NewProcessName`,
`CommandLine`, `ObjectName`, `ServiceName`, `TaskName`, …) — and the result
column is labelled with the path that was read, so `count by
winlog.event_data.LogonType` comes back under
`np.winlog.event_data.LogonType`.

Anything that matches none of the above passes through unchanged — an
unknown field doesn't error in `where`, it just fails closed (matches
nothing) and surfaces as a warning rather than a hard rejection.

A field a pipe earlier in the same query *produces* — an `eval`/`bin`/`risk`
alias, a `urldecode`/`base64decode`/`len`/`split`/`coalesce`/`concatv`/
`replace` `as`, a `rex`/`extract` named capture group, an `eventstats`/
`streamstats`/`delta`/`accum` output, a `join ... keep` field (`join_<f>`),
or a `transaction`'s `_tx_count`/`_tx_duration_s`/etc. — is known too, even
though it isn't in the fixed schema catalog above: `where` on one of these
runs correctly and does not get this warning (`server/exqlComputedFields.ts`,
used by `validateExQL`). Before this, a filter like `urldecode message as
decoded_url | where decoded_url contains "select"` ran and matched the right
rows while still being flagged "unknown field — matches nothing," a false
warning that contradicted its own (correct) result.

---

## 10. ioclookup, lookup, join, and reference sets

- **`ioclookup <field>`** (`server/exqlEngine.ts:8298-8353`) collects up to
  500 distinct values of `field` from the already-fetched rows and does a
  case-insensitive, tenant-scoped, active-only lookup against the tenant's
  IOC entries, adding `ioc_match` (bool), `ioc_threat_level`, `ioc_type`,
  `ioc_confidence`, `ioc_source` columns. IP-variant canonicalization means
  an IOC stored as `EvilDomain.COM` still matches a row differing only in
  case. **On any DB error this fails open** — it returns the rows
  unmodified rather than the query — unlike most of the rest of the filter
  engine, which fails closed.
- **`lookup iocs|assets on <field> [as prefix]`** — a declared pipe (not the
  same code path as `ioclookup`) that enriches rows by joining against
  `iocs` or `assets`, prefixing added columns with `prefix` (default
  `<source>_`).
- **`join source=<src> on <field> [keep f1,f2]`** — see [§6](#6-pipes); the
  right side is a real sub-query.
- **Reference sets** (`in_referenceset`/`not_in_referenceset` — a `where`
  operator, not a pipe): `sourceIp in_referenceset "Known scanners"`.
  Resolved per-execution from the tenant's live `referencesets`/
  `reference_set_entries` tables (no cache); membership is exact and
  case-insensitive. Restricted to the `logs` source and requires a tenant
  context — cross-tenant/superadmin queries can't use it. An unknown set
  name is a typed refusal that lists the tenant's actual set names, not a
  silent 0-row result.

---

## 11. Row limits and pagination

Across the historical tiers (ClickHouse, cold archive) the answer says when it
is not exhaustive — the plan and the page's receipt are marked partial or
"at least N" rather than reading complete:

- **Sorting.** A `sort` on a column ClickHouse stores (`threatScore`, `level`,
  `source`, `sourceIp`) is pushed to ClickHouse, so `sort threatScore desc |
  head 10` is the window's real top 10. A sort ClickHouse cannot take, over a
  read that stopped at its cap, is marked incomplete. The cold archive keeps
  each file's newest (or oldest) rows, not its first rows in storage order,
  and stops opening files only when no unread file's recorded time range can
  hold a row that would rank in the page — files overlap in time, so the first
  files filling the page is not enough.
  Equal sort keys are broken by `id`, descending, on every tier and across
  tiers (a `tail` reads the same order from the other end), so a tie split
  between PostgreSQL and ClickHouse comes back in the order PostgreSQL alone
  would give it.
- **Paging.** Offset pages are assembled across tiers up to 10,000 rows deep;
  a deeper page, or one whose cross-tier assembly failed, is marked incomplete.
- **Counts.** A page filled before the window past ClickHouse's TTL was read
  makes the total a floor. A hot-only aggregate or `timechart` over a range
  past the warm boundary carries a partial receipt, not only a warning.
- **SQL-style `OFFSET`.** `SELECT … LIMIT n OFFSET m` (m > 0) is refused: the
  query text cannot skip rows; page with the request's `offset`.
- **`contains`** is a case-insensitive substring on every tier (`contains
  passw` matches "Failed password").

The default row limit for any query with no `head`/`tail`/`limit` pipe is
**1,000** (`_parseExQLRaw`, `server/exqlEngine.ts:3160`). A `head N`/`tail
N`/`limit N` pipe overrides that default.

How many rows are actually pulled from Postgres before post-processing
(the `fetchLimit` cascade, `server/exqlEngine.ts:4412-4443`) depends on what
else is in the pipeline — a `multistats`/`eventstats`/computed-`where`
pipeline pulls a much larger pool (5,000–50,000 rows) than a plain query
(capped at 10,000), because aggregation, dedup, and sessionization need to
see the real candidate set before they can produce a correct answer.
Whenever that happens, the database-level `offset` is forced to 0 and
pagination happens entirely in memory over the fetched pool instead.

**Offset / pagination over HTTP**: `POST /api/exql/execute` takes `{ query,
offset, timeRange, limit }`. `offset` must be an integer `0`–`100,000`
(`exqlOffset()`, `server/routes/featureRoutes.ts:57-62`) or the route
answers `400`.

**Exact vs. bounded counts** (relevant on the ClickHouse tier for very
large/long-range queries): interactive searches default to a bounded count
that may under-report and mark itself `countIsLowerBound`/
`plan.totalCountIsLowerBound` so the UI can render "at least N". A caller
that needs a load-bearing exact count — an export, a report — passes
`{ exactCounts: true }` to get the unbounded scan instead.

**Document fields on the historical tiers.** A predicate on a document-backed
field (`where process.name = cmd.exe`, `winlog.event_id = 4624`,
`event.outcome != success` — every spelling that resolves to a `normalized_payload`
path) is evaluated on the ClickHouse and cold-Parquet rows against the normalized
document those tiers now store (ClickHouse `normalized_payload`, the Parquet column
of the same name), with the hot tier's semantics: an array node matches when any
member does, a negation when no member does, and a missing path satisfies a
negation only. A path through an array of objects reads each object's member on
every tier, PostgreSQL included: `np.user.name = bob` matches
`user: [{name: "alice"}, {name: "bob"}]`, `np.user.age > 30` holds when any user is
over 30, and a numeric segment indexes the array (`np.dns.answers.1.data`). The document is read only when the query has such a predicate or
a pipe that references a document field (`| table process.name`), in which case the
historical rows carry it as `normalizedPayload` like hot rows do. On such a query
the display pipes (`| table`, `| fields`) run once, over the merged rows, and the
row-shaping pipes (`| where`, `| eval`, `| rename`, …) run on every tier's rows, so
a hot row and a cold row come back the same shape. A historical row that carries
no document — written before 2026-10-14, or by a writer that produces none — cannot
be evaluated and is **refused**, not passed: the plan's `reason` says how many and
against which fields, and `plan.incomplete` is set. Until then every `np.*`
residual was skipped on those tiers and such a query returned the historical window
unfiltered while the plan said the filters were re-applied. Column-backed fields
(`user`, `source.ip`, `event.action`, …) are pushed down and were never affected.

**`where … OR …` on the historical tiers.** An OR is re-applied to every ClickHouse
and cold row as the hot SQL applies it: its legs normalized the same way
(`severity=high` is `level=error`), legs on IOC or computed fields left to the
pipes, AND inside a group, OR across groups (`server/exqlTierResidual.ts`). Until
EXSIEM-109-009 the OR was left out of the residual pass entirely and the older
window came back unfiltered. A leg the historical row cannot answer — a column
those tiers do not store (`aiPriorityScore`, …), a document or labels map the row
was read without — is not guessed: a row the OR hangs on is **refused**, the
plan's `reason` names the count and the fields, and `plan.incomplete` is set. A
document leg is also read from the document on a hot row now; it used to drop the
hot match of `process.name = cmd.exe OR port = 22` in the pipe pass. Every other
residual is normalized the same way too — `severity:high` and `| where
severity=high` were skipped on the historical tiers (every severity came back),
and `| where level=high` / `action=DENY` were pushed to ClickHouse as typed, which
its exact `=` never matched.

**An aggregate over the archive.** `stats`, `count by`, `top` and `rare` run as SQL
over PostgreSQL. When the window reaches past the warm tier on an install without
ClickHouse, the archive's share is read and merged (`server/exqlArchiveAggregate.ts`)
for the statistics that add up — `count`, `sum`, `min`, `max`, `avg`, one or several,
grouped or not — with the pipes after the aggregate run once over the merged groups.
An event still in PostgreSQL and already in an archive object is counted once. The
plan then lists `hot_warm` and `cold_parquet` and is not `incomplete`. The answer
stays the PostgreSQL-only one, labelled incomplete, when the merge would be a guess:
a distinct count, percentile or timechart; an archive object that failed to read;
more than 1,000,000 archived events or 60 seconds of work; a grouping on the raw
record (`rp.*`).

**A filter the archive reader cannot apply.** The cold archive's readers filter on
`level`, `source`, `sourceIp`, `destinationIp`, `category`, `user`, `action`,
`protocol` (exact match) and message text while they read; every other filter — a
subnet, a port, a comparison, a negation, an OR, a document field — runs on the rows
that come back. When any such filter is present the read goes 10,000 rows deep
rather than the page size, so `… | where port = 3389 | head 3` returns the newest
three that match (it returned the matches among the newest three rows of any kind).
`hostname:` / `host:` and `process:` read `host.name` / `process.name` from the
normalized document on archived rows as they do on resident ones.

**Quoted shortcut values.** `user:"bob smith"`, `category:"my category"`,
`hostname:"web 01"`, `action:"login failed"`, `level:"info"` and `app:"…"` filter on
the text inside the quotes, spaces included. In a `where`, `= "null"` is the four
letters (bare `= null` and `is null` are the null test) and `= ""` is the empty text.

**A row search's total across tiers.** When resident events fill the page of a
search whose window reaches into the archive, the total is counted across the
archive as well, provided the archive objects covering the window hold at most
200,000 events; beyond that the total stays a labelled lower bound.

**Filters after an aggregate, over merged tiers.** A `where` written after `stats`
is honoured when the groups were merged across tiers or slices: on a group key or a
statistic it filters the merged groups (`… | stats count by category | where
category = "authentication"`, `… | where count > 100 OR count < 0`); on a log column
the groups do not carry it is applied before grouping, as the database applies it.
A filter that can be evaluated neither way leaves the labelled partial answer.

**Timestamps in `where`.** `where timestamp >= "2019-02-01T00:00:00Z"` compares
instants on every tier: an ISO date or date-time (with `Z`, an offset, or neither —
then UTC), or a bare number read as epoch seconds.

**Numeric statistics need numbers.** `min`, `max`, `sum`, `avg`, `median`, `stddev`,
`variance` and `range` over a text column (`min(user)`) are refused with the query
to write instead (`stats count by user | sort user asc | head 1`); they used to
answer 0.

**A subnet on a single-address field.** `sourceIp:10.0.2.0/24` compares the address
with that text and matches nothing; the result carries a warning naming
`net:10.0.2.0/24` (source or destination in the subnet) as the filter that was meant.

**A tier that fails, or is not read.** A ClickHouse leg that errors is named in
`plan.degraded` and the plan is `incomplete`; since EXSIEM-109-010 a cold-archive
read that throws is too (`tier: "cold_parquet"`), on the gap-fill past
ClickHouse's TTL and on the cold-only path — the gap-fill plan used to read
complete and the cold-only plan claimed the range needed no fan-out. A cold read
that stops at its row limit makes the total a floor (`totalCountIsLowerBound`),
and `incomplete` when the residual pass then dropped rows from it; unreadable or
capped-away cold objects set `incomplete` as well as the WARNING text. A
long-range query whose page Postgres filled reads no historical tier, and its plan
now says so, with the total marked a lower bound. Still true and not changed: a
small `head`/`tail` reads only that many historical rows before the residual pass,
so it can miss matches past them — the plan then says the answer is short.

**The completeness receipt.** `POST /api/logs/ai-search` (Log Search) returns
`completeness: { partial, totalIsLowerBound, degraded, tiers, reason }` built from
the plan (`shared/searchCompleteness.ts`); a sweep returns one per tenant and a
rolled-up one, which is also partial when the sweep's time budget left tenants
not searched (named in `notSearched`; see `SWEEP_TIME_BUDGET_MS` in
[CONFIGURATION.md](CONFIGURATION.md#cross-tenant-sweep-log-search)). Log Search
and the ExQL Explorer render it with the same component:
*Partial result* with the tiers that did not answer, and **at least N** when the
count is a floor. A complete hot-only answer shows nothing extra (EXSIEM-109-011).

---

## 12. The HTTP API

File: `server/routes/featureRoutes.ts`.

### `POST /api/exql/execute` (and its alias `POST /api/logs/exql`)

Both routes are the identical structured-only path — the alias must never
drift from the first.

- **Middleware**: `exqlSearchLimiter` → `isAuthenticated` →
  `exqlInFlightCap` → `enforceTenantIsolation`.
- **Body**: `{ query: string, offset?: number, timeRange?: string, limit?: number }`.
- Missing/non-string `query` → `400 { error: "Query required" }`. No tenant
  context (not superadmin, no tenant) → `400 { error: "Tenant context
  required" }`.
- The query is run through `enrichExQLQuery()` (time/limit injection, see
  [§5](#5-time-ranges)) **before** validation, so an injected pipe is
  covered by preflight too.
- **Response** is the full `ExQLResult` shape: `success, query, rows,
  totalCount, executionMs, columns, aggregation?, timechart?, format?,
  error?, warnings?, countIsLowerBound?, plan?`. On an unexpected failure:
  `500 { error: "Query execution failed" }`.
- When `totalCount === 0` on a non-aggregation query, a consistency probe
  checks whether the tenant's relational store actually has matching rows
  (e.g. still queued for indexing) and appends a warning instead of
  silently presenting "0 results" as conclusive.

### `GET /api/exql/syntax`

`isAuthenticated` only. Returns `EXQL_SYNTAX_HELP` verbatim — the same
object this document is built from — cached `private, max-age=3600,
stale-while-revalidate=86400`.

### Rate limiting and concurrency

- **300 structured queries per minute** per user/IP
  (`exqlSearchLimiter` = `createRateLimiter(60_000, 300, …)`,
  `server/security.ts:267-271`). This is deliberately **not** shared with
  the 10-per-5-minute AI search budget — ExQL never invokes a model, so
  giving it the AI limiter meant dashboards and saved searches exhausted a
  quota meant for LLM calls. On `POST /api/logs/ai-search` the same holds for
  plain English that no model would answer (none configured for the tenant
  and task, or the user's grant excludes it): it runs through the built-in
  translator, so it is charged here, not to the AI budget
  (`server/lib/searchRateBudget.ts`, decided after sign-in, when the tenant is
  known).
- **In-flight concurrency**: `EXQL_MAX_INFLIGHT_PER_USER` (default 4) and
  `EXQL_MAX_INFLIGHT_PER_WORKER` (default 16), both env-overridable
  (`server/exqlInFlight.ts`). The (N+1)th concurrent search from one caller
  gets `429` with `Retry-After` — deliberately not queued, since a queue
  turns "too many searches" into "every search is slow."

See `docs/CONFIGURATION.md` for the full list of `EXQL_*` environment
variables (cross-tier query planner, ClickHouse fan-out, count budgets).

---

## 13. Security note: why attack strings reach the engine verbatim

ExQL is a security tool — analysts search for `UNION SELECT`, `<script>`,
and other attack payloads because those strings **are the evidence**, not
because they're attacking the SIEM itself. A global SQL-injection-pattern
filter (`server/securityHardening.ts`, `detectSQLInjection()`) sits ahead of
every route in the product, ExQL included, but only actually **rejects** a
request when `EXSIEM_BLOCK_SQLI_PATTERNS=true` is set — and it's **off by
default**.

Detection still runs unconditionally: a match is logged
(`log.warn("SQL injection pattern detected", …)`) and recorded on the
request as `sqlPatternMatch` for telemetry, whether or not blocking is
enabled.

The reasoning, quoted from the source comment: rejecting the request
outright meant an analyst searching `UNION SELECT` — the payload they were
investigating — got `HTTP 400` instead of results, and structured
ingest/rule-test endpoints that exist specifically to accept attacker-
controlled strings couldn't do their job. Signature rejection also isn't
what protects the application from SQL injection in the first place: every
database access in `exqlEngine.ts` goes through Drizzle's parameterized
`sql`/`eq`/`ilike`/`inArray` helpers, so user-controlled values are bind
parameters, never string-concatenated into SQL text. `UNION SELECT`,
`<script>`, apostrophes, and `&` are inert as SQL/HTML from the engine's
perspective and only meaningful as **content being searched for**.

An operator running ExSIEM's routes in front of something that is *not*
parameterized can set `EXSIEM_BLOCK_SQLI_PATTERNS=true` to restore
rejection.

---

## 14. Client surfaces: Log Search vs. the ExQL Explorer

Two UI entry points sit on top of the same backend contract — there is no
Explorer-only execution path.

- **Log Search** (`client/src/pages/log-search.tsx`) has two tabs. **Search**
  is one bar that runs exact ExQL verbatim (an empty bar runs whatever the
  quick filters compile to) and never calls a model — prose typed there is
  translated by the built-in translator below, and the result strip says so.
  **Ask AI** sends the question to the tenant's `log_search` model
  (`server/exqlGenerator.ts`): the model is grounded in this grammar, the
  ExNorm field names (`docs/EXNORM.md`) and the tenant's learned searches;
  its answer is validated with `validateExQL`, corrected once, refused when it
  drops an indicator the analyst typed (an IP, hash or CVE), and the executed
  ExQL is always shown. The tab renders only when
  `GET /api/logs/ai-search-available` resolves true. (An earlier page had
  three modes under one name; user testing found nobody could tell which was
  exact, which is why the model now has a tab of its own.)
- **The built-in translator** (`server/nlHeuristicTranslator.ts`) is the
  second reader of a plain-English question. It runs when no model answers,
  when the model's answer is rejected, in Search mode, and for a superadmin's
  tenant sweep. Its rules: an UPPER-CASE `OR` / `AND` is a keyword
  expression, the English words are not; a topic becomes the engine's own
  virtual source for it (`bruteforce`, `ransomware`, `c2`, `lateral`,
  `exfil`, `powershell`, `privileged`, `ssh`, `winlog`, … — the same lead
  words §3 documents), never an exact `category=` guess at a value the data
  may not carry; literals the analyst typed survive (`host:`, `message:`,
  `hash:`, `cve:`, `mitre:`, `eventid:`, `port:`, `user:`, a quoted phrase);
  time passes through in this grammar (`last 15m`, `last 2w`, `yesterday`,
  `this week`, number words counted); a field named in prose resolves through
  the engine's columns and then ExNorm (`top 10 destination ports` →
  `top 10 dest_port`, `count by event id` → `count by event_id`), and an
  unresolvable phrase is emitted as-is so the engine refuses it with its own
  "cannot group by that — did you mean" answer rather than the translator
  guessing a column. Every rule is pinned by `tests/nl-search-heuristic.test.ts`,
  which reads each answer back through `parseExQLQuery`.
- **The field it resolves to is one the engine can GROUP BY.** "hosts",
  "machines", "devices" and "servers" become `host.name`; "domains" and "fqdns"
  become `dns.question.name`; "sites" become `url.domain`; "countries" become
  `source.geo.country_iso_code`; "tenants" and "customers" become `tenantId`.
  They used to become `hostname`, `domain`, `country` and `tenant` — names the
  engine accepts in a `where` filter but cannot group by, so "top 10 hosts with
  the most failed logins" answered one unlabelled bucket. The translator and the
  engine's own "group by X instead" warning read the same table
  ([§8](#8-stats-functions)), and the gate asserts they agree.
- **"by day", "per hour", "by week", "by month", "per minute" are TIME
  BUCKETS**, so they become a `timechart` of that width and nothing else.
  Previously only "by day" and "by hour" were recognised as charts — and the
  by-phrase was *also* resolved as a field, where every word is noise, which
  returned `sourceIp`: "show me events by day" ran
  `count by sourceIp | timechart span=1d count`, grouping by a column the
  analyst never named. A phrase of pure noise now keeps the analyst's own words
  so the engine can refuse them by name.
- **"top N X by Y" keeps its N.** `top` takes one field, so two dimensions
  become `count by X, Y | sort count desc | head N`. The N and the ordering
  used to be dropped, leaving every pair in engine order under the heading the
  analyst asked a "top 5" question for.
- **How the response says who answered.** `queryOrigin` is `ai` (the model's
  query), `learned-cache` (a learned translation of the same words, no model
  call) or `heuristic` (the built-in translator, or the input was ExQL);
  `naturalLanguage` says whether the input was prose; `aiFallbackReason` says
  why prose did not run through a model: `model-unavailable` (none
  configured, over budget, provider error, empty completion),
  `model-rejected` (the model answered and the server refused its query),
  `deterministic-mode` (the Search tab), or `null`. `looksLikeExQL`
  (`server/exqlGenerator.ts`) decides typed-ExQL-versus-prose for the route
  and its rate limiter alike; a sentence that merely opens with a source word
  ("firewall denies in the last 2 weeks") or a ranking phrase ("top 5
  processes by host") is prose and reaches the model.
- **A typed query's zero is exact.** When typed ExQL matches nothing, the
  answer stays `0` with `reliability: "direct"` even if accepted events mention
  its terms in their text; the response carries `broadenAvailable` (how many)
  and the page offers **Broaden to raw evidence**, which re-runs the request
  with `broadenToRawEvidence: true` and shows those rows under the
  evidence-store banner as `reliability: "fallback"`. A question typed as prose
  (translated by the platform) keeps the marked fallback as before.
- In `exql` mode, a link reads **"Open the full ExQL Explorer (syntax help,
  templates) →"** — Log Search's ExQL mode is the lightweight inline
  version; the Explorer is where syntax help and query templates live.
- **ExQL Explorer** (`client/src/pages/exql-explorer.tsx`) calls `GET
  /api/exql/syntax` to populate its help/template panel and `POST
  /api/exql/execute` directly with `{ query, offset }` — the exact same
  contract documented in [§12](#12-the-http-api), with a richer result
  table, JSON row expansion, query history, and CSV/JSON export that pages
  through every matching row up to a 10,000-row ceiling (not just the
  loaded page).

---

## 15. Gotchas

A short list of behaviors that are easy to get bitten by:

- **`head 0` (or a negative count) returns 0 rows while `totalCount` still
  reports the real match count.** The query didn't fail — it's honoring
  exactly what you asked for. `GET /api/exql/syntax`'s validator flags this
  as an argument warning, but the query still runs.
- **`limit N` is not a distinct pipe.** It parses straight into a `head`
  pipe internally — if you're reading the source looking for a `type:
  "limit"` case, it doesn't exist.
- **Wildcards are far more limited than Splunk muscle memory expects.**
  Only `user:*`/`user:adm*` and the raw `ilike`/`like` operators interpret
  `*`/`%` — there's no general-purpose wildcard in `field=value` or
  `contains`.
- **An unrecognized pipe command is silently ignored, not an error.**
  `firewall last 24h | boguscommand123 xyz` runs fine and just drops that
  segment. Only the syntax-help validator surfaces a "did you mean"
  suggestion for it.
- **`m` means minutes in a time range, not months.** `bin`'s `span=` uses
  the opposite convention (`M` = month, `m` = minute, case-sensitive) —
  don't assume the two use the same letter for the same unit.
- **`sort` by a computed field reads a pool, not the whole match set.** Up to
  50,000 matching rows are ordered in memory; past that the result carries a
  warning saying the top and bottom are the extremes of a sample. Sorting by a
  real column has no such bound — it is ordered in SQL.
- **`.` is both a field-path separator and the concatenation operator.** A
  dotted name wins when it resolves to a field; otherwise the dot concatenates
  (see [§8](#8-stats-functions)).
- **A `where` field is not necessarily a groupable field.** `where hostname =
  dc-01` works (it is a multi-column text shortcut); `count by hostname`
  cannot, and the engine now says so and names `host.name`. See
  [§8](#8-stats-functions).
- **Every source but the 12 first-class ones is `logs` in disguise.**
  `firewall`, `auth`, `dns`, and the ~150 other virtual sources are filters
  on `logs`, not separate tables — `source=firewall` and the virtual
  `firewall` keyword land on the same rows.

---

## 16. Example queries by use case

All of the following are drawn from `EXQL_SYNTAX_HELP.examples`
(`server/exqlEngine.ts:9816-10220`, ~200 total) — the same catalog the ExQL
Explorer's template picker uses. A representative slice by category:

**Threat hunting**
```
firewall action=block last 1h | count by sourceIp | head 20
ssh OR sftp last 24h | where level = error | count by sourceIp | head 10
dns last 1h | where message contains txt | count by sourceIp
endpoint last 7d | rex "(?P<proc>[A-Za-z0-9_]+\.exe)" from message | top 20 proc
firewall | where port between 4444 and 9999 last 1h | count by sourceIp
```

**Lateral movement**
```
auth last 4h | where user != SYSTEM | stats distinct(sourceIp) by user | where distinct_sourceIp > 5
port:445 last 2h | where action = allow | count by sourceIp | where count > 20
firewall last 4h | where protocol = smb | ioclookup sourceIp | where ioc_match = true
```

**Credential attacks**
```
auth | where level = error last 15m | stats count by sourceIp | where count > 50 | ioclookup sourceIp
auth last 24h | where message contains ntlm | stats distinct(user) by sourceIp | where distinct_user > 10
```

**Data exfiltration**
```
dns last 24h | where message regex ".{50,}\." | count by sourceIp | head 10
cloud last 1h | where message contains upload OR message contains put | count by user | sort count desc
```

**Session / sequence analysis**
```
auth last 24h | transaction by user maxspan=30m | sort _tx_count desc | head 20
auth last 24h | transaction by user startswith="login" endswith="logout" maxspan=8h | table user,_tx_count,_tx_duration_s
auth last 24h | sequence [action=fail] [action=fail] [action=success]
firewall last 6h | sequence [action=block] [action=allow]
```

**Cross-source join**
```
logs last 1h | join source=alerts on sourceIp keep severity,message | where join_severity = critical | sort timestamp desc | head 20
logs last 24h | join source=offenses on sourceIp keep status | table timestamp,sourceIp,message,join_status | head 50
```

**Compliance / audit**
```
users | where mfaEnabled = false | table email,role,lastLoginAt | head 50
audit last 30d | where user != system | timechart span=1d count
database last 7d | where message contains SELECT | where message regex "(patient|phi|medical|diagnosis)" | count by user | sort count desc | head 20
```

**Multi-field / advanced analytics**
```
logs last 24h | multistats count, avg(threatScore), max(threatScore) by source, category | sort count desc | head 20
firewall last 7d | stats avg(threatScore) as avg_score, stddev(threatScore) as std_score by sourceIp | sort avg_score desc | head 10
logs last 24h | timechart span=15m count | delta count as count_delta | where count_delta > 1000
```

**Field transformation**
```
web last 24h | urldecode message as decoded_url | where decoded_url contains select | count by sourceIp
logs last 1h | replace message pattern="(password|secret|token)" with="[REDACTED]" | table timestamp,sourceIp,message
logs last 24h | bin threatScore span=10 as score_range | count by score_range | sort score_range asc
```

For the full ~200-query catalog organized by category (Threat Hunting,
Persistence, Malware, Incident Response, Phishing, User Behavior, Network
Analysis, Cloud Security, VPN, Database, Detection Engineering, IOC/Threat
Intel, WAF, Container/K8s, Windows/Sysmon, Linux/Syslog, IAM, Vulnerability,
OSQuery, API Security, DLP, NetFlow, CDN, MITRE ATT&CK by technique,
AWS/Azure/GCP/M365 cloud hunts, and PCI/HIPAA/SOC2/GDPR compliance packs),
open the ExQL Explorer in the app or call `GET /api/exql/syntax` directly.

---

## Further reading

- `tests/exql-search.test.ts` — proven working queries with exact-count
  assertions against seeded data; the best source of "this definitely
  parses and executes" examples.
- `tests/exql-*.test.ts` (30+ files) — narrower gates for reference sets,
  IOC lookups, regex operators, shortcut polarity, cross-tier fan-out,
  pagination, streamstats performance, and the parser/validator parity
  check (`exql-validator-parser-parity.test.ts`) that keeps the "known
  commands" list honest against the real parser switch.
- `docs/CONFIGURATION.md` — the `EXQL_*` environment variables (cross-tier
  query planner, in-flight caps, ClickHouse count budgets).
- `docs/CLICKHOUSE.md` — the hot/warm/cold storage-tier fan-out ExQL reads
  across for long time ranges.
