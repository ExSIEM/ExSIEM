# Version 67 — the close-out evidence, and the gate that was lying about it

The external validation of Version 67 confirmed the V66 remediation: the
`cases.offense_id` fix is present in every schema surface, the never-CASCADE
intent is asserted, the regression test exists, CI invokes it, and the
203-line validation record is complete and indexed. All five focused gates it
ran returned exit code 0.

Its objection was **evidentiary, not contradictory**, and it was right:

> in this environment it ran only its static schema and boot-repair assertions
> because DATABASE_URL was absent, then explicitly skipped the live deletion
> exercise … this review does not independently prove a live PostgreSQL
> deletion detached a pre-existing case row.

The reviewer could not provision PostgreSQL — a sandbox `ssl-cert`
post-install deadlocked — so three items were left as *CI/staging validation
required* rather than claimed. This record closes all three against a live
PostgreSQL 16, and fixes the reason the ambiguity existed at all.

| Disposition | Count | Meaning |
|---|---|---|
| **Closed with live evidence** | 3 | Ran here against PostgreSQL 16; logs below |
| **Fixed — real weakness** | 1 | A green exit stood in for an unrun exercise |
| **Found here, not in the report** | 2 | A gate CI never ran; a claim in a comment that was false |
| **Correction to the report** | 1 | A file named wrongly; verdict unaffected |

---

## The criticism was correct, and the phrasing made it worse

`offense-delete-detaches-case` exited **0** with no database, having run five
source assertions and skipped the live half. Exit code 0 meant two different
things — fully verified, or half skipped — and nothing downstream could tell
them apart. The reviewer refused to treat that green as proof. That is the
correct reading, and the test invited the misreading by printing:

```
⚠️  DATABASE_URL not set — skipping the live exercise (CI runs it).
```

"(CI runs it)" was true for that gate. It was **false** for
`tiering-drain-tie-ordering`, which printed the same reassurance and was not
wired into `ci.yml` at all. A test that tells the operator CI covers it, when
CI does not, is worse than one that says nothing.

### The fix

`tests/_require-live-db.ts` removes the ambiguity without costing the local
convenience:

- **CI has a database.** A missing `DATABASE_URL` there is a broken job, not a
  reason to pass — so `requireLiveDb` **exits non-zero**.
- **Locally** it returns `false` and prints `NOT VERIFIED … a partial run, not
  a pass`, so the operator never reads an unqualified green.

Verified in all three modes as a real process:

| Mode | Exit | Output |
|---|---|---|
| `DATABASE_URL` set | 0 | live half runs |
| local, no database | 0 | `NOT VERIFIED here (source pins only)` / `a partial run, not a pass` |
| `CI=true`, no database | **1** | `needs a live database and CI provided none` |

`GITHUB_ACTIONS=true` alone also fails closed — a workflow that forgets `CI`
is still CI.

### Scope, stated precisely rather than flatteringly

A source scan flagged **18** tests in `DATABASE_URL`-bearing CI jobs whose
guards skipped and stayed green. Running each one told a different story:
**17 already failed closed** by crashing at import on `DATABASE_URL must be
set`, so their skip branches were unreachable dead code. Only
`rule-verification` genuinely exited 0 with its live half unrun.

All 18 were converted anyway — the dead guards were misleading, and one lazy
import would silently reopen the hole — but this is a **cleanup of 17 and a
real fix of 1**, plus the four genuinely-exposed gates from the V66 round
(`offense-delete-detaches-case`, `case-live-sla`, `mssp-tenant-grants`,
`tiering-drain-tie-ordering`). It is not eighteen live holes closed.

---

## Close-out evidence: the report's four priorities

Run against PostgreSQL 16 (`max_connections` 100, 97 usable).

### Priority 1 — offense deletion detaches its case · **10 passed, 0 failed**

The required success condition was the full relationship exercise, not the
source pins. It ran:

```
✓ precondition: the database is in the pre-fix NO ACTION state
✓ boot repaired the constraint to SET NULL on an already-deployed database
✓ DELETE FROM offenses succeeds even though a case references the offense
✓ the case SURVIVED the offense delete (SET NULL, not CASCADE — evidence is not destroyed)
✓ …with its offense link detached to NULL
```

The first two matter most: they prove the **self-heal**, not just the schema.
Every already-deployed database carries the wrong rule, and
`CREATE TABLE IF NOT EXISTS` silently no-ops on a table that exists, so the
repair had to be exercised from the pre-fix state — which it was.

### Priority 2 — tiering tie-saturated drain · **11 passed, 0 failed**

Ran rather than returning the no-database skip, as required. The report's
reading of this gate is accurate and worth preserving: a tie-saturated plan
can pass under **both** the old and new code because PostgreSQL happens to
return ties stably. That is why the `id` tie-breaker in both drains is the
fix and the test is a regression guard, not a reproduction.

### Priority 3 — multi-node connection exhaustion · **10 passed, 0 failed**

The report could not run this; V66 had called it a *confirmed multi-node
availability defect*. It does not reproduce:

```
batches: 80×200   0×5xx   0×401   0×other   0×transport
ledger:  accepted 8000 of 8000
PG connection high-water: 50 of 97 usable
```

Both nodes healthy, every batch classified, no unclassified 5xx or transport
error, high-water well inside usable capacity. Per this project's standard,
that is recorded as **not reproducing, with the evidence** — not quietly
patched to look responsive.

### Priority 4 — retain the logs as release evidence

This record is that artifact. Full sweep: `tsc --noEmit` clean, `npm run build`
OK, `ci.yml` parses (18 jobs), **13 no-DB gates** pass, and **8 live-DB gates**
pass — **121 assertions, 0 failures** — plus the 10 multi-node assertions above:

| Live gate | Assertions |
|---|---|
| `mssp-tenant-grants` | 32 |
| `case-live-sla` | 28 |
| `raw-log-retention-and-search-routing` | 19 |
| `tiering-drain-tie-ordering` | 11 |
| `offense-delete-detaches-case` | 10 |
| `orphan-logs-and-tiering-sweep-coverage` | 8 |
| `sweep-r246-fixes` | 7 |
| `soar-step-params-alias` | 6 |

The commit message for the code change (`c0a8cbf`) states 108 for this total;
121 is the correct figure, recomputed per gate above.

---

## Two gaps the report did not find

1. **`tiering-drain-tie-ordering` was in no CI job.** Its "needs a live
   schema'd DB" skip was permanent: no job ever supplied one. Now wired into
   `http-integration`, where the database is.
2. **Nothing enforced any of this.** A helper nobody adopts protects nothing,
   so `tests/db-gates-fail-closed.test.ts` reads ground truth from `ci.yml`
   and the test sources — not a hand-kept list — and checks both halves:
   *structural*, that every database-gated test a DB-bearing job runs routes
   through `requireLiveDb` (22 in scope today); and *behavioural*, spawning
   `requireLiveDb` as a real process in all three modes. A structural check
   alone would have passed against the old silent skip.

Red-proofed three ways, each restored to green:

| Defect reintroduced | Result |
|---|---|
| One test back to the silent skip | 12 passed, **1 failed** |
| `requireLiveDb` returning `false` in CI | 10 passed, **3 failed** |
| `tiering-drain` unwired from `ci.yml` | 12 passed, **1 failed** |

---

## One correction to the report

The report places the Drizzle foreign key in `shared/schema.ts`. The `cases`
table is defined in **`server/caseRoutes.ts:51`**, which owns the boot-created
case schema; `shared/schema.ts:3729` is `attack_paths`, a different table that
also uses `set null`. The FK is present and correct, so the verdict is
unaffected — but the file named is not where it lives, and a future reader
following that pointer would find the wrong table.

---

## Standing

All three items the report left open are closed with live evidence. The
weakness that made the ambiguity possible is fixed, adopted across every
database-gated test in the DB-bearing CI jobs, and gated so it cannot return
silently. What could not be exercised here — Docker, a real provider key — is
still stated as not exercised, never as passing.
