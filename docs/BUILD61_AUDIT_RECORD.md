# Build 61 — what was remediated, and what a second patch did not add

An external auditor supplied a remediation patch for seven Build 61 findings
(B61-CODE-001…007), a full-suite log, and a report. **The patch was not applied.** Every
one of its seven findings was already fixed on `main` in `f7c2263` (2.1100.0), and applying
it would have regressed two of them. This file records why, so the next session does not
re-litigate it from the patch alone.

## The seven findings were already fixed, and differently

| # | The patch's approach | What `main` already does |
|---|---|---|
| 001 | Add `maintenance_check_state` to the Drizzle boot-created filter | Same. The table really is created (`server/maintenanceMonitor.ts`), so it is not a stale entry |
| 002 | Executive risk endpoints 503 with `executive_risk_data_unavailable` | Typed `RiskDataUnavailable`, 503 with `{ dataAvailable: false, unavailableInput }` — names **which** input could not be read |
| 003–005 | ACL lookup failure throws `AiModelAclUnavailableError` / `AiTaskAclUnavailableError` | A three-state `AclState` — `unrestricted` / `restricted` / `unavailable` — in `server/aiAclState.ts`, denying at **four** model-selection sites |
| 006 | Add AI configuration paths to the API-key read floor | Same rule, broader: also `/api/ai-cache-stats`, `/api/ai-agent`, `/api/siem/ai-security` |
| 007 | Wrap ACL replacement in one transaction | Same, identical approach |

## Why applying it would have been a regression

**It turns a live gate red.** The patch reintroduces `getAllowedModelIds`.
`tests/ai-acl-fails-closed.test.ts` asserts `!/getAllowedModelIds/.test(provider)` — the
function was deliberately removed, and the gate exists to keep it removed.

**Its own tests cannot run.** `tests/ai-acl-fail-closed.test.ts` (singular "fail"; `main`'s
is `ai-acl-fails-closed.test.ts`) imports `getAllowedModelIds`, `getAllowedTaskTypes`,
`AiModelAclUnavailableError` and `AiTaskAclUnavailableError`. None are exported on `main`.
Four of its seven imports fail, so the file dies at import before one assertion runs.

**Throwing is weaker than a state here.** A thrown `*UnavailableError` can be swallowed by
any enclosing `try` and resume; a state value has to be handled at each selection site.
`main`'s own docstring gives the reason: *"an unreadable ACL is a state, not an exception,
so a caller cannot accidentally route it into an error path that resumes."*

**It removes a legitimate fallback.** The patch strips the `ANTHROPIC_API_KEY` client from
`getFallbackClient`'s catch unconditionally. `main` denies only when the user is **not**
known-unrestricted (`aclIsKnownUnrestricted`). Under the patch, an env-key install loses AI
entirely on any transient error, for users who were never restricted in the first place.

## What the audit did surface — shipped in 2.1101.0

The patch was redundant; the exercise was not. Four things came out of checking it.

1. **The API-key AI read floor had no test at all.** `git grep "read:ai" -- tests/` returned
   zero hits. The rule landed in 2.1100.0 and nothing exercised it, so it was one careless
   edit from silently reverting. Now `tests/api-key-ai-read-scope.test.ts`.
2. **`/api/ai-analyst` was not covered by that rule.** Found by writing the gate to read the
   mounts out of `server/` rather than pinning a hand-listed set of paths.
   `GET /api/ai-analyst/actions` returns the catalogue of agentic actions the analyst may
   take — AI capability configuration — and it fell through to the lenient default because
   `/api/ai-analyst` does not prefix-match `/api/ai` under the `pre` / `pre + "/"` boundary.
3. **The ACL rollback had only a source-shape gate.** It asserted `db.transaction(...)`
   wraps the DELETE and INSERTs, which cannot tell a real transaction from one whose
   statements escaped it. `tests/ai-model-acl.test.ts` now fails a replacement for real and
   asserts the prior restriction survives.
4. **`b47-tenant-scoped-fetch` was red** on `client/src/pages/mobile-install.tsx`. That fetch
   is a deliberate cross-origin reachability probe against an address the operator typed for
   their phone; it carries `mode: "no-cors", credentials: "omit"` precisely so no session
   cookie or tenant header leaves for a third-party host — the same reason
   `federated-search.tsx` is already exempt. It is now a listed exception whose probe pins
   both properties, so it cannot quietly become a credentialed call.

## The claim that did not reproduce

The report classified `parser-drops-detection-subject` as *"one contradictory parser
expectation"* and recommended aligning the test with "the intentionally active Wazuh
parser". **That was backwards, and the distinction matters more than the outcome.**

The assertion read `!/wazuh|ossec/i.test(parserUsed)` — "the removed third-party HIDS ingest
really is gone". Its premise had genuinely expired: a Wazuh parser was reinstated. But the
assertion was not merely stale. `parseWazuhAlertJson` bound `const d = obj.data ?? {}` and
read only `d.*`, while `syscheck` is a **top-level** key on a Wazuh FIM alert. So the parser
recognised `syscheck` in `rule.groups`, labelled the record `file_integrity`, and then
emitted nothing naming the file. Detection conditions resolve `log.message`; all four
`/etc/passwd` rules checked in the same test file were therefore **inert** against Wazuh
ingest. The gate was catching exactly the defect it is named for, through an assertion that
happened to be aimed at the parser roster instead of the property.

Relaxing it, as recommended, would have ratified a detection gap.

**Resolution:** Wazuh/OSSEC ingest was removed outright — the parser, its dispatch in
`server/logParsers.ts`, and its `parser-universe` coverage — which restores the assertion's
premise. `tests/parser-universe.test.ts` now asserts the absence stays honest: no parser may
claim a Wazuh alert as a Wazuh record, because a record that looks parsed is how removed
ingest gets mistaken for working ingest. Headline parser counts dropped 3,880 → 3,879 in
README, `docs/SUPPORTED_LOG_SOURCES.md` and `docs/DESIGN-PARTNERS.md` in the same commit.

**The general lesson, since it will recur:** "the gate is stale" and "the gate is right and
the new code is wrong" look identical from the failure line alone. Check which before
relaxing an assertion — the detection rules that went quiet here left no other trace.

## Residual full-suite failures, honestly classified

The auditor reported 665 passed / 6 failed and classified three of the six as environmental.
The full 673-file suite was re-run here against a live Postgres 16 instance, with
`npm run build` done first: **672 passed, 1 failed** in 1379s.

| Their failure | Result here |
|---|---|
| `b47-tenant-scoped-fetch` | **Fixed** (above) |
| `parser-drops-detection-subject` | **Fixed** — and it was a real detection gap, not a stale test |
| `deb-postinst-failure-semantics` | **Passes** (0.7s) |
| `multinode-connection-exhaustion` | **Passes** (23.9s) |
| `ingest-node-live-acceptance` | **Passes** (85.4s) |
| `backup-truncation-surfacing` | **Still fails** — `backup-created audit event records the truncated flag` |

Those three were classified as "root-required packaging" and "resource-constrained
multi-node" cases. They ran and passed here, so that classification does not hold in this
environment; whatever constrained them was the auditor's runner, not the code.

`backup-truncation-surfacing` is **pre-existing and unrelated to this change** — it fails
identically (20 passed, 1 failed) on `edfb634`, the commit before this one, and nothing in
this change touches `server/backupService.ts` or the audit-event path. It is left open, not
fixed and not papered over.
