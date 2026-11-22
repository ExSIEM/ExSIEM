# Live Verification

The unit tests, the security-regression **gate**, and the **smoke** suite all prove
pieces of ExSIEM in isolation — no server, no database, no browser. They answer
*"is this function correct?"* They cannot answer *"does the product actually work,
right now, on this box?"* — because the value paths only exist when ingest,
correlation, promotion, search, and the UI are all running together against a real
PostgreSQL.

The **live-verification suite** is that complementary gate. Every tool in it drives
a real running server end to end and **cleans up after itself** — it leaves zero
rows behind (a hard lesson: leaked test tenants compound into ~100k
`correlation_rules` because `seedOutOfBoxRules` tops every tenant up on boot).

## One command

```bash
npm start            # in one shell — server on :5000
npm run verify:live  # in another
```

`verify:live` preflights `/api/health` (so a dead server fails with one clear
message instead of three confusing per-child auth errors), then runs the three
fast paths in order and prints a summary. Its **exit code is 0 only if every check
passed**, so it is usable in CI.

## What runs

| Script | Tool | Proves |
| --- | --- | --- |
| `verify:live` | `tools/verify-live.mjs` | preflight + the three below, summarized |
| `verify:e2e` | `tools/e2e-ingest-to-detection.mjs` | ingest → alert → offense (the value path): a collector-shaped Windows 4625 burst, each stage asserted on its own — both T1110 rules enabled, six rows stored and normalized, the Failed Login Attempt and brute-force alerts raised, an offense opened |
| `verify:search` | `tools/e2e-search-investigation.mjs` | ingest → search (the investigation path) |
| `verify:ui` | `tools/ui-flow-tests.mjs` | the interactive UI flows (suppression builder, offense `#id` search, case create) |
| `verify:ui-sweep` | `tools/ui-browser-sweep.mjs` | all 89 UI routes render in a real browser (~10 min, opt-in) |

`verify:live` intentionally excludes the full browser sweep — it is slow. Run
`npm run verify:ui-sweep` separately when you want full-page coverage.

## The third family: database-backed gates

`verify:live` drives a server **you** started. A separate set of gates needs a real
PostgreSQL but **boots whatever processes it needs itself** — in one case a manager
node *and* an eight-worker ingest node. Those cannot preflight an external server,
and pointing them at a production one would be actively wrong: two write to the
audit trail and the third enrols a cluster node.

```bash
DATABASE_URL=postgresql://…  npm run verify:db
```

| Script | Test | Proves |
| --- | --- | --- |
| `verify:db` | `tools/verify-db-gates.mjs` | preflight + the three below, summarized |
| `verify:audit` | `tests/audit-tamper-evidence.test.ts` | rewriting, deleting or back-dating a sealed audit event is detected — and recomputing the chain root does not help without the signing key |
| `verify:audit-wiring` | `tests/audit-seal-live-wiring.test.ts` | the sealer singleton really runs, and the admin verify/seal routes really work, in a booted server |
| `verify:audit-late` | `tests/audit-seal-late-arrival.test.ts` | a transaction that outlives the seal writes a row inside an already-sealed range — bookkeeping, not tampering — while a back-dated write is still caught |
| `verify:ingest-node` | `tests/ingest-node-live-acceptance.test.ts` | a real 8-worker ingest node enrols once, survives `kill -9`, and keeps forwarding |

Same contract as `verify:live`: **exit 0 only if every gate passed**, so it is
CI-usable. It fails fast (exit 2) with one clear message when `DATABASE_URL` is
absent or unreachable — three children each printing their own "skip" and the run
exiting 0 would look like a pass, and a gate suite that verified nothing must never
be mistaken for a green one.

> **`DATABASE_URL` must point at a DISPOSABLE database.** The audit gates truncate
> `security_audit_events`. That is not laziness: sealing deliberately covers the
> whole table rather than one tenant, because a per-tenant seal would let an
> attacker hide inside another tenant's range — so the gates cannot filter to their
> own rows.

## Prerequisites

- **Server** on `:5000` (`npm start`), or set `EXSIEM_BASE`.
- **An admin login** — the tools authenticate as `loadadmin@test.local`; override
  with `EXSIEM_UI_EMAIL` / `EXSIEM_UI_PASSWORD`.
- **A Chromium** for the browser flows (`npm run verify:ui`): a Playwright build
  under `/opt/pw-browsers/chromium-*` is found on its own; otherwise point
  `EXSIEM_UI_CHROMIUM` at the binary.
- **`DATABASE_URL`** — the tools do DB-authoritative checks (the API caches
  `/api/offenses` for ~15–30s, so freshly promoted offenses are confirmed against
  the database, not the cache) and FK-ordered cleanup.

## Why each check is shaped the way it is

These tools encode several **correct product behaviors** that look like bugs until
you know them — chasing them as regressions wastes hours, so they are documented
here and asserted by gate invariant **#697**:

- **`/api/logs/ingest` returns HTTP 200 even when the gate drops the event**, with
  `{accepted:0, rejected:1}`. The tools count the `accepted` field, not the HTTP
  status.
- **With `LOG_GATE_REDUCTION=on`, the ingest gate dedups identical text for 60s** (by default it stores every accepted event, and only a byte-identical record of a counted kind sent again is treated as a retry). Each run tags its events with
  a unique per-run marker so a re-run is not silently deduped against the last.
- **An ungrouped `threshold:1` rule has a 5-minute global per-window cooldown.** The
  e2e tool resets `last_triggered` for the "Failed Login Attempt" rule at setup so
  the very next matching event fires.
- **Offense promotion is two-tier**: `createOffenseFromAlert` promotes
  critical/high immediately; everything else is promoted by the
  `alertStitchingEngine` on its 60s cycle (~30s observed). The tool polls the
  database, gated on the run's start time, rather than trusting the cached API.

The UI flow tool **waits for elements to render** (`waitFor`) rather than betting
on a fixed delay — under load the Cases page can take longer than a few seconds to
hydrate, which flaked the "New Case button present" check before.

## Cleanup companions

If a tool is interrupted before its cleanup runs, two fail-closed sweepers
recover:

```bash
node tools/cleanup-test-tenants.cjs           # dry-run: report only
node tools/cleanup-test-tenants.cjs --delete  # actually delete
node tools/cleanup-test-users.cjs             # dry-run
node tools/cleanup-test-users.cjs --delete    # actually delete
```

Both **fail closed**: a hard `KEEP` allowlist (the shared tooling admin + the
system account), a positive test-shape match, and a dry-run default — a subject
that is neither allowlisted nor test-shaped is reported and left alone. Deletion
never happens on a guess.
