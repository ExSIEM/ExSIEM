# Detection & Correlation Rule Authoring Guide

This guide explains how to write, tune, and deploy detection (correlation)
rules in ExSIEM. Every field, operator, and behavior described here is drawn
directly from the running engine (`server/realtimePipeline.ts`,
`server/routes/productionSiem.ts`, `server/outOfBoxRules.ts`) — there are no
aspirational features. If it's in this doc, the engine does it.

- [How rules run](#how-rules-run)
- [Rule anatomy](#rule-anatomy)
- [Rule types](#rule-types)
- [Conditions and operators](#conditions-and-operators)
- [Fields you can match on](#fields-you-can-match-on)
- [Threshold logic (`ruleLogic`)](#threshold-logic-rulelogic)
- [Regex safety limits](#regex-safety-limits)
- [MITRE ATT&CK mapping](#mitre-attck-mapping)
- [Worked examples](#worked-examples)
- [Creating rules via the API](#creating-rules-via-the-api)
- [Creating rules in the UI](#creating-rules-in-the-ui)
- [Testing and backtesting a rule](#testing-and-backtesting-a-rule)
- [Wiring a rule to an automated response (SOAR)](#wiring-a-rule-to-an-automated-response-soar)
- [Tuning noisy rules](#tuning-noisy-rules)

---

## How rules run

Every normalized log event flows through the real-time correlation pipeline.
For each event the engine:

1. **Scopes by tenant.** A rule only sees logs belonging to its own tenant. A
   tenant-scoped rule never matches a log from another tenant, and a tenantless
   rule matches only tenantless logs. This is enforced with strict equality on
   both sides, so it cannot be bypassed by a missing `tenantId`.
2. **Evaluates every condition.** All conditions in a rule are combined with
   **AND** — the rule matches only when *every* condition is true
   (`rule.conditions.every(...)`). There is no per-condition OR; express
   alternatives inside a single regex (`(?i)(a|b|c)`) or the `in` operator.
3. **Applies the threshold gate.** For `threshold`/`aggregation` rules the
   engine counts matching events in a rolling time window (see
   [Threshold logic](#threshold-logic-rulelogic)) and only raises an alert when
   the count crosses the threshold. `pattern_match` rules with a threshold of 1
   fire on the first matching event (the count gate is skipped when
   `threshold <= 1`).
4. **Raises an alert** with the rule's `outputSeverity`, `outputCategory`,
   `alertTitle`, and MITRE mapping, then hands the alert to the SOAR
   auto-response evaluator (`checkPlaybookTriggers`).

Matching happens on the synchronous ingest hot path, so rule cost matters —
see [Regex safety limits](#regex-safety-limits).

---

## Rule anatomy

A rule is a row in the `correlation_rules` table. These are the fields you set
when authoring one (names shown are the canonical stored columns; the API
accepts convenient aliases — see [the API section](#creating-rules-via-the-api)):

| Field | Type | Purpose |
|-------|------|---------|
| `name` | string (1–255) | Human-readable rule name. |
| `description` | string (≤2000) | What the rule detects and why. |
| `ruleType` | enum | `threshold`, `pattern_match`, `sequence`, `aggregation`, `baseline_deviation`. See [Rule types](#rule-types). |
| `conditions` | array | List of `{ field, operator, value }` match clauses, AND-combined. |
| `ruleLogic` | object | `{ threshold, groupBy, uniqueField }` for volumetric detection. |
| `timeWindow` (stored as `timeWindowMinutes`) | int (1–10080, **minutes**) | Rolling window for threshold counting, and the re-fire cooldown of an ungrouped rule. Defaults to 5. `ruleLogic.timeWindow` is accepted too and means the same; every read mirrors the stored column into both places. |
| `outputSeverity` | enum | `critical`, `high`, `medium`, `low` — severity of the raised alert. |
| `outputCategory` | string | Category label on the alert (e.g. `Brute Force`, `Lateral Movement`). |
| `alertTitle` | string | Title shown on the generated alert. |
| `mitreTactics` | string[] | MITRE tactic IDs, e.g. `["TA0006"]`. |
| `mitreTechniqueIds` | string[] | MITRE technique IDs, e.g. `["T1110.003"]`. |
| `isEnabled` | boolean | Whether the rule is active. Defaults to true. |

---

## Rule types

- **`threshold`** — Count matching events in the window; alert when the count
  reaches `ruleLogic.threshold`. Use for brute force, scanning, floods.
- **`pattern_match`** — Fire on a single matching event (threshold of 1). Use
  for "this specific thing happened once" signatures (log cleared, admin group
  change, known-bad command line).
- **`aggregation`** — Like `threshold`, but pairs naturally with
  `groupBy`/`uniqueField` to count *distinct* values (e.g. distinct accounts
  targeted from one source = password spray).
- **`sequence`** — Ordered multi-stage detection. The condition/threshold model
  applies; author sequences as staged rules feeding an offense/attack-chain.
- **`baseline_deviation`** — Accepted and stored, but nothing consumes the
  type: the engine ignores `ruleType` altogether and runs every rule as the
  same condition/threshold match. Author a behavioural detection as a
  threshold rule with `groupBy`/`uniqueField`.

For most hand-authored content you will use `threshold` (volumetric) or
`pattern_match` (single-shot signature).

---

## Conditions and operators

Each condition is `{ field, operator, value }`. The engine supports exactly
these operators (from the matcher in `realtimePipeline.ts` — this list is
complete):

| Operator | Matches when… | Notes |
|----------|---------------|-------|
| `contains` | field contains `value` | case-insensitive substring |
| `not_contains` | field does **not** contain `value` | case-insensitive |
| `equals` | field **exactly** equals `value` | case-sensitive |
| `not_equals` | field does not exactly equal `value` | case-sensitive |
| `starts_with` | field starts with `value` | case-insensitive |
| `ends_with` | field ends with `value` | case-insensitive |
| `regex` | field matches the regex `value` | always case-insensitive (every pattern is compiled with the `i` flag; a leading `(?i)`/`(?s)`/`(?m)` group is stripped and `s`/`m` are not honoured); input capped at 4 KB |
| `not_regex` | field does **not** match the regex | same cap |
| `gt` / `lt` / `gte` / `lte` | numeric compare (`field <op> value`) | both sides coerced to Number; non-numeric → no match |
| `in` | field equals one of a comma-separated list | case-insensitive; e.g. `value: "4624,4625,4634"` |
| `not_in` | field is not in the comma-separated list | case-insensitive |
| `contains_any` | field contains any term of a comma-separated list | case-insensitive substring |
| `not_contains_any` | field contains none of the terms | case-insensitive |
| `in_referenceset` | field is a member of the **reference set** named by `value` | exact, case-insensitive; see [Reference sets](#reference-sets) |
| `not_in_referenceset` | field is not a member of that set | a missing/empty field counts as not in it |
| `exists` | field is present and non-empty | ignores `value` |
| `not_exists` | field is absent, null, or empty | ignores `value` |

Notes:
- An unknown operator never matches: the engine logs the rule as effectively
  disabled when it compiles it (it used to alias to `contains`).
- A list field (`email_from`, `email_to`, `event_type`, `event_category`,
  `host_ip`, `registry_data`, `attachment_name`, `tags`, and the catalogued
  dotted names behind them) matches by **member** with the positive operators;
  a negation or a grouping on a list is refused at save, because vendor-supplied
  list content must never satisfy a negation and suppress an alert.
- A `regex` / `not_regex` pattern is judged by the engine's own safety gate
  (nested-quantifier shape plus an execution budget, with the input capped at
  4 KB). The multi-anchor `a.*b.*c` shape the shipped rules use is accepted.
- A condition on a field the event does not carry does not match — there is no
  fallback to `message`. Write a `message` condition when you mean the message.

---

## Fields you can match on

`field` is any property of the normalized event. The most useful fields:

- `message` — the full normalized log text (the most common target)
- `source` — the log source / device
- `level` — severity level of the source log
- `category` — normalized event category
- `sourceIp`, `destinationIp` — parsed IPs
- `user` — parsed username/account
- `action`, `protocol`, `port`, `hostname`, `application` — normalized fields
- `threatScore` — numeric risk score (use with `gt`/`gte`)

For `groupBy`/`uniqueField` the engine normalizes common aliases to canonical
names (e.g. `src_ip`, `source_ip`, `srcip`, `src` → `sourceIp`), so you can use
whichever spelling your team is used to.

**Any ExNorm spelling works, in conditions and as a `groupBy`/`uniqueField`.**
ExNorm ([docs/EXNORM.md](EXNORM.md)) is the normalized data model: one
declaration per field naming its canonical ECS path, a short name and every
spelling that means it, matched regardless of case or separators. So a
condition on `EventID`, `cmdline`, `dest_port`, `account_name`, `sha256` or
`dns_query` resolves to the value the normalizer stored (`winlog.event_id`,
`process.command_line`, the `port` column, the `user` column, …), and
`groupBy: "ip_src"` groups on the source-IP column exactly as `sourceIp` does.
The model is also what the rule editor's field picker offers. Two limits:
a *list-typed* field (`event.category`, `tags`) matches by member only under
its canonical name, and a spelling the model deliberately refuses as ambiguous
(`hash`, `query`, `s_ip`) is unknown here just as it is in ExQL.

---

## Reference sets

A reference set is a named list of values — scanner IPs, service accounts,
VIP users, approved admin workstations, known-bad hashes — that a rule tests
membership against instead of carrying the list inline. It is the tuning
primitive: when the list changes, the rule does not.

```json
{ "field": "sourceIp", "operator": "not_in_referenceset", "value": "Approved vulnerability scanners" }
```

- **Where they live.** *Content Development → Reference Sets* (`/reference-sets`)
  lists every set with its type, entry count, last update and how many rules
  test it; create, rename and delete sets there and manage their values by
  single add/remove, paste-many (one per line) or a small CSV upload (first
  column; a leading header cell such as `value`/`ip` is skipped). The API is
  `GET|POST /api/reference-sets`, `PATCH|DELETE /api/reference-sets/:id`,
  `GET /api/reference-sets/:id/usage` and `GET|POST|DELETE
  /api/reference-sets/:id/entries` (see `docs/API.md`). Reads need any role;
  writes need `content_developer`.
- **Naming.** `value` is the set's **name**, matched case-insensitively and
  unique per tenant. The rule builder offers a picker of the tenant's sets for
  these two operators rather than a free-text box, because a name that matches
  no set is not an error to the engine: `in_referenceset` then matches
  nothing and `not_in_referenceset` matches everything.
- **Matching.** Exact and case-insensitive on the whole value. A CIDR entry is
  a literal string, not a prefix — put the individual addresses in the set, or
  use a `regex` condition for a range.
- **Propagation.** Every detection node rebuilds its membership cache from the
  database on an interval (`REFERENCE_SET_LIMITS.cacheRefreshMs`,
  120 s) and nothing refreshes it on write, so an entry change reaches rules
  within that long; the page says so next to the editor. ExQL reads sets live
  on every query and sees a change immediately.
- **Bounds.** One `POST …/entries` call carries at most 10,000 values (the
  page chunks larger pastes), a set holds at most 100,000, and a value is at
  most 1 KiB — every member is held in memory on every engine node.
- **Searching with a set.** ExQL accepts the same operators on the `logs`
  source, in the base query or a `where` pipe:
  `logs sourceIp in_referenceset "Known scanners" last 24h`,
  `auth last 7d | where user not_in_referenceset "Service accounts"`. This is
  the way to see what a set would catch before a rule depends on it.

---

## Threshold logic (`ruleLogic`)

`ruleLogic` drives volumetric detection:

```jsonc
{
  "threshold": 5,          // raise an alert when the count reaches 5
  "groupBy": "sourceIp",   // count separately per distinct sourceIp
  "uniqueField": "user"    // (optional) count DISTINCT values of this field
}
```

- **`threshold`** — how many matches (or distinct `uniqueField` values) are
  needed in the window. Defaults to 1. A threshold `<= 1` skips the count gate
  entirely (single-shot, like `pattern_match`).
- **`groupBy`** — partition the count by this field. `groupBy: "sourceIp"` means
  "5 matches *from the same source IP*", not 5 across the whole tenant.
- **`uniqueField`** — count **distinct** values instead of raw events. This is
  what turns a threshold rule into spray/fan-out detection:
  `groupBy: "sourceIp", uniqueField: "user"` = "one source IP failed logins to
  10 *different* accounts."

The window is `timeWindowMinutes` (defaults to 5). Counting is done
atomically against the database using `windowStart = now - timeWindowMinutes`,
so counts are correct across cluster workers and restarts.

---

## Regex safety limits

Rule regexes run synchronously on the ingest hot path, for every tenant, on
every matching event — a catastrophically-backtracking pattern would stall
ingestion platform-wide. Two protections apply:

1. **Input is capped at 4 KB.** For `regex`/`not_regex` the field value is
   truncated to the first 4096 characters before testing. Detection markers
   appear well within 4 KB, and this bounds even an O(n²) pattern to
   microseconds. Do **not** author rules that expect to match text beyond the
   first 4 KB of a field.
2. **Pattern shape is validated (`isSafeRegexShape`).** On the trusted
   correlation path a rule regex is rejected if it is over 500 characters, or
   contains a known catastrophic construct (nested unbounded quantifiers such
   as `(a+)+`, or other REDOS shapes). User-facing parser and Sigma-import
   paths apply the *stricter* `isSafeRegex` gate on top of that (also rejecting
   patterns with 3+ broad unbounded quantifiers, alternation-aware, or more
   than 10 quantifiers total).

Practical guidance:
- **Anchor and bound.** Prefer `(?i)failed\s+(login|auth)` over `.*failed.*`.
- **Avoid nested quantifiers** like `(.*)+`, `(\d+)*`, `(a|a)*`.
- **Use `(?i)` for case-insensitivity** rather than character classes like
  `[Ff][Aa][Ii][Ll]`.
- The built-in rule pack uses the `A.*B.*C` multi-anchor shape widely; that
  shape is safe under the 4 KB input cap. Just don't stack unbounded
  quantifiers.

If the API rejects your regex with `"unsafe or invalid regex pattern"`, simplify
the pattern per the guidance above.

### A refused pattern matches nothing — in both directions

A refused pattern used to leave the condition with no compiled regex, and the
runtime treated that as "did not match". For `regex` that is the safe answer by
accident; for `not_regex` it was inverted into "matched", so an exclusion whose
pattern had been refused fired on **every event in scope**. Three rules apply
now:

* Both evaluators answer **false** for an unusable regex, whatever the
  operator's polarity. There is no shape in which a refused pattern produces a
  hit.
* **Save and update refuse the rule**, with HTTP 400 naming the condition index
  and its field/operator (`rejectedRegex` in the response body). A rule that
  could never match is not stored looking like coverage.
* An **already-enabled** rule carrying one is **disabled when the engine loads
  rules**, with a `correlation_rule_disabled` audit event naming the rule and
  the offending condition. Fix the pattern and re-enable it.

---

## MITRE ATT&CK mapping

Set `mitreTactics` (tactic IDs like `TA0006` — Credential Access) and
`mitreTechniqueIds` (technique IDs like `T1110.003` — Password Spraying). These
drive the ATT&CK coverage map and enrich generated alerts. Map every rule you
author — coverage reporting depends on it.

---

## Worked examples

All examples below are real, engine-valid rules (they mirror the shipped
out-of-box content in `server/outOfBoxRules.ts`).

### 1. Brute force — threshold per source IP

Five failed logins from one source in five minutes:

```jsonc
{
  "name": "Brute Force - 5 Failed Logins in 5 Minutes",
  "ruleType": "threshold",
  "conditions": [
    { "field": "message", "operator": "regex",
      "value": "(?i)(failed|invalid|incorrect)\\s+(login|logon|auth|password)" }
  ],
  "ruleLogic": { "threshold": 5, "groupBy": "sourceIp" },
  "timeWindowMinutes": 5,
  "outputSeverity": "high",
  "outputCategory": "Brute Force",
  "alertTitle": "Brute Force Attack Detected",
  "mitreTactics": ["TA0006"],
  "mitreTechniqueIds": ["T1110"]
}
```

### 2. Password spray — distinct accounts (`uniqueField`)

One source, failed logins against 10 *different* users in 15 minutes:

```jsonc
{
  "name": "Password Spray - Failed Logins to Multiple Accounts",
  "ruleType": "threshold",
  "conditions": [
    { "field": "message", "operator": "regex",
      "value": "(?i)failed.{0,30}(login|auth|password)" }
  ],
  "ruleLogic": { "threshold": 10, "groupBy": "sourceIp", "uniqueField": "user" },
  "timeWindowMinutes": 15,
  "outputSeverity": "critical",
  "outputCategory": "Credential Attack",
  "alertTitle": "Password Spray Attack Detected",
  "mitreTactics": ["TA0006"],
  "mitreTechniqueIds": ["T1110.003"]
}
```

### 3. Single-shot signature — `pattern_match`

Fire once when a lateral-movement marker appears (threshold 1, count gate
skipped):

```jsonc
{
  "name": "DCOM Lateral Movement",
  "ruleType": "pattern_match",
  "conditions": [
    { "field": "message", "operator": "regex",
      "value": "(?i)(DCOM|MMC20\\.Application|ShellWindows).{0,60}(lateral|remote|exec)" }
  ],
  "ruleLogic": { "threshold": 1 },
  "timeWindowMinutes": 5,
  "outputSeverity": "high",
  "outputCategory": "Lateral Movement",
  "alertTitle": "DCOM Lateral Movement Detected",
  "mitreTactics": ["TA0008"],
  "mitreTechniqueIds": ["T1021.003"]
}
```

### 4. Multi-condition (AND) with a numeric guard

High-volume outbound transfer from a specific protocol — both conditions must
hold:

```jsonc
{
  "name": "Large Outbound Transfer",
  "ruleType": "threshold",
  "conditions": [
    { "field": "action",    "operator": "equals", "value": "allow" },
    { "field": "threatScore","operator": "gte",   "value": "70" }
  ],
  "ruleLogic": { "threshold": 3, "groupBy": "sourceIp" },
  "timeWindowMinutes": 10,
  "outputSeverity": "high",
  "outputCategory": "Exfiltration",
  "alertTitle": "Repeated High-Risk Outbound Activity",
  "mitreTactics": ["TA0010"],
  "mitreTechniqueIds": ["T1048"]
}
```

Remember: multiple conditions are AND-ed. To express OR, put the alternatives
inside one regex or use `in`.

---

## Creating rules via the API

`POST /api/correlation-rules` (rewritten internally to the canonical
`/api/siem/correlation-rules` handler). Requires an authenticated session with
the **content-developer** role, and operates within your tenant.

The API accepts convenient aliases and maps them to stored columns:

| Request field | Stored as |
|---------------|-----------|
| `severity` | `outputSeverity` |
| `category` | `outputCategory` |
| `timeWindow` or `ruleLogic.timeWindow` | `timeWindowMinutes` |
| `mitreAttackIds` (alias) or `mitreTechniqueIds` | `mitreTechniqueIds` |

> Note: `timeWindow` is **minutes** and is stored as `timeWindowMinutes` with
> no conversion (`5` is a five-minute window). Omit it and the rule runs on a
> five-minute window; `ruleLogic.timeWindow` is accepted too and means the same
> thing (the request schema used to default a missing window to 300 minutes).

Example:

```bash
curl -X POST https://<host>/api/correlation-rules \
  -H "Content-Type: application/json" \
  -H "Cookie: <session>" \
  -d '{
    "name": "Brute Force - 5 Failed Logins",
    "ruleType": "threshold",
    "severity": "high",
    "category": "Brute Force",
    "conditions": [
      { "field": "message", "operator": "regex",
        "value": "(?i)(failed|invalid)\\s+(login|auth|password)" }
    ],
    "ruleLogic": { "threshold": 5, "groupBy": "sourceIp" },
    "timeWindow": 5,
    "mitreTechniqueIds": ["T1110"]
  }'
```

Other endpoints:

- `GET /api/correlation-rules` — list your tenant's rules
- `GET /api/correlation-rules/:id` — fetch one
- `PATCH /api/correlation-rules/:id` — update (same field aliases; partial)
- `DELETE /api/correlation-rules/:id` — delete
- `POST /api/correlation-rules/:id/test` — dry-run conditions against a sample
- `POST /api/correlation-rules/:id/backtest` — run against historical logs
- `GET /api/correlation-rules/:id/stats` — trigger stats / false-positive rate
- `POST /api/correlation-rules/ai-generate` — draft a rule from a description
- `POST /api/correlation-rules/:id/suppress` — add a suppression to a noisy rule

There is also a parallel `/api/detection-rules` surface (create/patch/delete/
backtest) for the detection-rule model; correlation rules are the primary,
real-time-evaluated content.

---

## Creating rules in the UI

Open **Correlation Rules** in the app. The rule editor exposes the same model:
name, conditions (field / operator / value rows, AND-combined), threshold,
group-by and distinct field, time window (in minutes), severity, category, and
MITRE mapping (there is no rule-type control: the engine runs every type the
same way). The **AI Generate** button drafts a rule from a plain-language
description that you then review and save. Use **Test** / **Backtest** before
enabling.

---

## Testing and backtesting a rule

- **Test** (`POST /api/correlation-rules/:id/test`) compiles the rule's
  conditions exactly as the pipeline does and evaluates them against a sample
  payload you provide — a fast sanity check that your operators and fields
  match what you expect.
- **Backtest** (`POST /api/correlation-rules/:id/backtest`, body `{ "days": N }`,
  1–90) replays the rule against your historical logs so you can see how often
  it would have fired and gauge noise before enabling it. The replay reads the
  window in pages, up to `RULE_REPLAY_MAX_EVENTS` (default 2,000,000) or 20
  seconds; if it stops before the start of the window the result says why and
  which span it covered.

Always backtest a new threshold rule to calibrate `threshold` and
`timeWindowMinutes` against real volume.

---

## Wiring a rule to an automated response (SOAR)

When a rule raises an alert, the SOAR engine (`checkPlaybookTriggers`)
automatically evaluates your enabled **alert-based** playbooks against that
alert. A playbook runs if its `triggerConditions` match. You do **not** link a
playbook to a rule by ID — you match on alert attributes the rule produces:

- `minSeverity` / `severity` / `alertSeverities` — match on the alert's
  `outputSeverity`
- `alertCategory` / `alertCategories` / `category` — match on `outputCategory`
- `alertTitle` — substring match on the alert's title
- `ruleNames` — substring match against the originating rule's title

So to auto-respond to your brute-force rule, create a playbook with
`triggerType: "alert_based"`, and set (for example)
`triggerConditions: { minSeverity: "high", alertCategory: "Brute Force" }` — or
`{ ruleNames: ["Brute Force"] }` to key off the rule name.

Important behaviors:
- Playbooks with `requiresApproval: true` are **skipped** on the auto-trigger
  path — they must be run manually/approved. This prevents disruptive actions
  from firing unattended.
- A dedup + cooldown guard (advisory lock, per playbook+entity per 5-minute
  bucket, plus the playbook's `cooldownMinutes`) prevents duplicate executions
  across cluster workers and alert bursts.
- Higher-`priority` playbooks are evaluated first.

See `docs/` SOAR/playbook material for authoring the response steps themselves.

---

## Tuning noisy rules

- **Raise the threshold or shrink the window** to cut volumetric noise.
- **Add a `not_contains`/`not_regex` condition** to carve out known-benign
  sources (all conditions AND, so this narrows matches).
- **Use `POST /api/correlation-rules/:id/suppress`** to add targeted
  suppressions, and **`GET /api/correlation-rules/noisy`** to find the rules
  generating the most low-value alerts.
- **Check `GET /api/correlation-rules/:id/stats`** for the false-positive rate
  before and after a change.

---

*This guide reflects the engine as implemented. If you extend the matcher,
operators, or `ruleLogic` handling, update this document alongside the code.*

## Version history and rollback

Every change to a correlation rule's *detection shape* — name, description, enabled
state, type, conditions, `ruleLogic` (threshold, window, grouping, custom
expression), severity, category, alert title and ATT&CK mapping — is recorded as an
immutable version: a full snapshot, a field-level diff against the previous
version, and who made it (a user, an API key, the Sigma importer or a scheduled
content source, or the detection engine itself when the regex safety gate
disables a rule). Match statistics are not versioned; they change on every hit.

Open the clock icon on a rule in **Correlation Rules** to see its history and
restore any version. Restoring records a *new* version (nothing is lost), goes
through the same regex-safety and field-catalogue gates an edit does, and puts a
deleted rule back under its original id so its alerts and offenses still point at
it. Rules that shipped with ExSIEM have no history until their first edit, at
which point the pre-edit state is captured as a baseline so the first diff is real.

API: `GET /api/siem/correlation-rules/:id/versions`,
`GET …/versions/:version`, `POST …/versions/:version/restore` — see
[docs/API.md](API.md). Storage: `correlation_rule_versions`, created by `db:push`
on a fresh install, by `migrations/0025_correlation_rule_versions.sql` on a
managed upgrade, and at boot for a worker that restarts onto new code first.

## Detection as code: Sigma export and import

To make a git repository the **source** of the rules (pull requests, each rule's own
test log lines run before it deploys, a plan of what changes), see
[DETECTION_AS_CODE.md](DETECTION_AS_CODE.md). This section is the format both
directions share.

Every correlation rule exports as Sigma YAML — the download icon on a rule, or
**Export Sigma** at the top of the Correlation Rules page for the whole tenant —
so a rule library can live in a git repository, be reviewed as a diff, and be
handed to another SIEM.

One file, two audiences:

- The **Sigma body** is the portable approximation any Sigma consumer reads:
  `detection.selection` with `|contains`, `|startswith`, `|endswith`, `|re` and
  `|all`, value lists for OR, `filter_N` selections with `and not` for negated
  conditions, `|gt`/`|lt` for numeric comparisons (Sigma v2), `logsource`,
  `level`, `attack.*` tags, and — when the rule counts events — a second Sigma v2
  `correlation` document (`event_count`, `group-by`, `timespan`).
- **`x-exsiem`** is the lossless native form: threshold, window, grouping, custom
  expression, rule type, category, the exact conditions, and a hash of the
  detection block as exported. On import, the exact conditions are used only while
  that hash still matches; if someone edited the Sigma body in git, the body wins,
  because the body is what the reviewer approved. The engine-only settings are
  restored either way.

What Sigma cannot say is never dropped silently: reference-set membership and
custom expressions are listed under `x-exsiem.unexported` and in the export notes
(`?format=json` returns them). Re-importing an untouched export is exact — the CI
gate `tests/sigma-export-roundtrip.test.ts` checks it for every operator.

Two importer improvements ride along: a Sigma `filter` that is a single-field
selection (`selection and not filter`) is now imported as an exact negated
condition (`not_equals`, `not_contains`, `not_regex`, `not_in`) instead of being
dropped — and equality inside a negation stays exact, since a widened filter
suppresses alerts; and a field name the data-field catalogue knows (`action`,
`event.outcome`, `source`) is kept as itself rather than folded into `message`.

**A Sigma field name is mapped through ExNorm** (`shared/exnorm.ts`), so a rule
lands on the field it names: `CommandLine` → `cmdline`, `Image` →
`process_path`, `ParentImage` → `parent_process_path`, `DestinationPort` and
`dst_port` → the `port` column, `EventID` → `event_id`, `LogonType` →
`logon_type`, `ServiceName` → `service_name`, `User` → the `user` column. Before
the 2026-10-14 audit every one of these folded into `message`, so `DestinationPort: 4444`
matched any 4444 in the text (a pid, a byte count) and `Image|endswith` could not
tell the image from its parent. On such a field a plain `Field: value` is what
Sigma says it is — exact, case-insensitive — not a substring: a number is
`equals`, a string an anchored case-insensitive regex. A spelling ExNorm does
not know (`OriginalFileName`, `Hashes`) still falls to `message`, where the
substring match remains the recall-favouring choice. The exporter writes the
Sigma-conventional spelling back (`cmdline` → `CommandLine`, `process_path` →
`Image`), so a round trip is exact.

