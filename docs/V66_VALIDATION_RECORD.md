# Version 66 — 23 reported failures, one shipped defect, and four that were not defects

An external validation of Version 66 ran the full suite serially and reported
**679 passed, 23 failed**, with every failure independently re-run and reproduced
in that environment. It shipped no patch — it handed over evidence, and the
evidence was good enough to find a real bug this project had introduced.

Each of the 23 was re-run against the tree at the time of this record, on a live
PostgreSQL 16. The disposition below is what the code actually did, not what the
report predicted it would do. **One theme was a genuine, self-inflicted defect
blocking six gates. Two more were stale tests over correct product code. Four
did not reproduce at all. The remainder are environment blockers the report
mostly classified correctly.**

| Disposition | Count | Meaning |
|---|---|---|
| **Fixed — real defect** | 6 | One root cause, introduced by this project |
| **Test realigned — product correct** | 2 | The finding's diagnosis was wrong |
| **Did not reproduce** | 4 | Passes here; environment-specific in that run |
| **Environment blocker** | 10 | Missing build artifact, filesystem permissions, absent tool |
| **Not exercised here** | 1 | Needs the reporter's two-node topology |

---

## The one that was ours

Six failures — `acceptance-e2e`, `detection-e2e`,
`blade-offense-find-or-create-race`, `offense-stitch-and-evidence`,
`offense-stitch-terminal-race` and `detection-threshold-precision` — all passed
their functional assertions and then died at cleanup on the same error:

```
update or delete on table "offenses" violates foreign key constraint
"cases_offense_id_fkey" on table "cases"   (SQLSTATE 23503)
```

The report called this "a real repository defect or defective test cleanup
contract, not a sandbox artifact." It was right, and the defect is ours.

`cases.offense_id` referenced `offenses(id)` with **no `ON DELETE` rule**, so
PostgreSQL applied `NO ACTION`. That was harmless for as long as cases were
rare — only manual escalation created them. The case-management round added
`autoCreateCaseForOffense` calls to the correlation pipeline, the alert-stitching
engine and the UEBA/BLADE engine, so **nearly every high/critical offense now has
a case**, and `DELETE FROM offenses` started failing everywhere.

Confirmed by history rather than assumed:

```
$ git show <case-command-center>^:server/realtimePipeline.ts   | grep -c autoCreateCaseForOffense   → 0
$ git show <case-command-center>^:server/alertStitchingEngine.ts | grep -c autoCreateCaseForOffense → 0
```

### The rule is SET NULL, deliberately never CASCADE

A case is the investigation record — curated evidence and chain of custody.
Deleting an offense must **detach** it, not destroy it. `CASCADE` would have made
the tests pass while silently deleting forensic records, which is a worse bug
than the one being fixed.

`SET NULL` is also what the application already did by hand on both delete paths
(`storage.ts` `deleteOffense`, `retentionEngine` purge), so this makes the
database agree with the behaviour the product already intended.

### Applied in three places, because the case schema lives in three places

| Place | Why it is needed |
|---|---|
| Drizzle table definition | The declared shape |
| Boot `CREATE TABLE` DDL | Fresh installs |
| **Idempotent boot repair** | **Every already-deployed database** |

The third is the one that matters. `CREATE TABLE IF NOT EXISTS` silently no-ops
on a table that already exists with the *wrong* constraint, so without an active
repair every existing install would have kept the broken rule forever. Boot now
reads the live rule from `pg_constraint` and repairs only when it is wrong —
the same self-heal contract as `healMissingColumns`.

Proven against a database forced into the pre-fix state:

```
FK rule BEFORE boot: a   (NO ACTION — the broken state every deployed install has)
[case-routes] Repaired cases.offense_id foreign key: ON DELETE NO ACTION -> SET NULL
FK rule AFTER boot:  n   (SET NULL)
DELETE FROM offenses: SUCCEEDED
case survived: true | offense_id detached to NULL: true
```

All six gates now pass.

---

## Two findings whose diagnosis was wrong

Both tests genuinely failed. In both cases the **product was correct and the test
was stale** — so the tests were realigned and the product was left alone. Fixing
either "as reported" would have regressed working behaviour.

### `microsoft-parsers` — nothing was dropped

> Reported as: *"Confirmed parser-field fidelity defect. Valuable activity
> context is dropped from Microsoft risk events."*

It is not dropped. Running the parser on the test's own input:

```
parserUsed         : azure-ad-identity-protection
action             : undefined
fields.findingType : "leakedCredentials"
message            : Identity Protection riskEventType=leakedCredentials user=bob@corp.com …
```

The risk type is surfaced twice — in `fields.findingType` and in the message in
Microsoft's own spelling, which is what the shipped Azure AD rules match on. It
was deliberately moved *out* of `action`, with the rationale recorded in the
parser: Identity Protection **detects** risk; Conditional Access is what allows
or blocks, and that is a different record. A risk type in the verdict column made
`action` read `unfamiliarFeatures` — not a verdict, and not groupable with any
other source's allow/deny.

The test still asserted `r.action === "leakedCredentials"`, the pre-change
contract. It now pins the real one: the risk type must stay surfaced and
queryable, and `action` must not be polluted with a non-verdict.

### `sse-session-revalidation` — a 7-character regex overflow

> Reported as: *"Confirmed streaming authorization wiring defect… weakening
> assurance that session revocation is enforced at subscription time."*

The auth object is built and **is** passed as the fourth argument. The gate was:

```js
/subscribeLiveLogs\(tenantId, res, \{[\s\S]{0,120}\}, auth\)/
```

The options object is **127 characters**; a later-added `sourceTypeFilter` field
pushed it 7 past the window. A brittle gate, not a security regression — exactly
the failure mode this repository's own working agreement warns about ("prefer a
check that reads ground truth from source over one that pins a copy of it").

Replaced with a check that matches the options object at any size and asserts on
the argument that matters. When `auth` is genuinely removed it now reports
`4th arg = req`, which the old regex could not distinguish from cosmetic drift.

---

## Four that did not reproduce

Re-run individually on a live database, these **pass** here. They are reported as
not reproducing, with the evidence, rather than being speculatively "fixed":

| Test | Reported as | Here |
|---|---|---|
| `ai-local-preference` | AI fallback selection defect | Passes |
| `tiering-drain-tie-ordering` | "Confirmed storage-tier starvation defect" | Passes |
| `cluster-connection-budget` | Observability-contract regression | Passes |
| `security-regression` | V8 heap exhaustion (exit 134) | **87 MB peak, exit 0** |

`tiering-drain-tie-ordering` is worth re-checking before anyone acts on it: it
was rated a confirmed starvation defect, and offset pagination over tied sort
keys is a real failure mode worth being sure about — but the gate written to
catch it is green here.

`security-regression` peaking at 87 MB is two orders of magnitude below anything
that exhausts a default V8 heap, so that exit 134 belongs to the runtime it ran
in, not to the suite.

---

## Ten environment blockers

Not product defects, and left untouched — but they are real gaps in test
preflighting, because each fails opaquely instead of stating its prerequisite:

| Cause | Tests |
|---|---|
| `dist/index.js` absent (no prior `npm run build`) | `api-coverage`, `integration-http`, `threat-map-stream-tenant-scope` |
| `EACCES` on `/var/lib/exsiem/cold` and `/frozen` | `orphan-logs-and-tiering-sweep-coverage`, `raw-log-retention-and-search-routing`, `tiering-lifecycle-conservation`, `tiering-purge-drain` |
| `EACCES` on `/opt/exsiem-backups`, `/opt/exsiem-agent` | `secure-backup-restore-roundtrip`, `deb-postinst-failure-semantics` |
| `ar` binary not installed | `agent-installer-artifacts` |

The report was right to classify these as coverage/configuration blockers rather
than as proof that the underlying features are broken — the features were never
exercised. The honest follow-up is harness hardening: these tests should
provision their prerequisite, or skip with a stated reason, rather than fail.

`multinode-connection-exhaustion` (node B never reaching healthy within 180 s)
was **not exercised here** — it needs the reporter's two-node topology, and the
disposition is left open rather than guessed.

---

## Gate

`tests/offense-delete-detaches-case.test.ts` — 10 assertions, wired into
`.github/workflows/ci.yml`. Source pins across all three declaration sites, plus
a live exercise that forces a database into the pre-fix `NO ACTION` state, boots
the repair, and proves the case survives with its offense detached.

Demonstrated red under the reintroduced defect (4 passed / 6 failed) before
green, along with both realigned gates — the parser gate goes red when the risk
type stops being surfaced, and the SSE gate goes red when `auth` stops being
passed.
