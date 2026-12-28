# Working agreements for this repository

Several Claude sessions work on ExSIEM at once — three different session IDs appear in a
typical week of `git log`, cutting releases minutes apart. Nothing any one of them keeps
in its head survives into the next. This file is what does.

Everything here was written after the thing it prevents had already happened.

## The README is part of the change, not a follow-up

If a change touches **install steps, environment variables, first-run behaviour, or a
user-visible feature**, it updates `README.md` in the *same commit*. Not the next one,
not "when the docs get a pass".

This is not a style preference. Three consecutive external audits failed at
installation, and in each case the fix reached the code and one or two documents while
the front door still described the old world:

- `BACKUP_DIR` reached `.env.example`, `docs/CONFIGURATION.md` and `GETTING_STARTED.md`
  — but not README, whose Development setup is the exact from-source path that breaks
  without it.
- `PUBLIC_BASE_URL` reached `.env.example` and the reference only. No install document
  mentioned it at all, so the mobile QR code kept pointing phones at themselves.
- `FIELD_ENCRYPTION_KEY` is listed under `── Required ──` and appeared in no install
  guide for months.

Two gates enforce the parts that can be enforced:

- `tests/first-run-docs-coverage.test.ts` — a section in `.env.example` tagged
  `[first-run]` must have every variable it declares named in `README.md`,
  `GETTING_STARTED.md` and `DEPLOYMENT.md`, with an entry in `docs/CONFIGURATION.md`.
  Tag the section and the gate does the remembering.
- `tests/readme-claims-match-source.test.ts` — README's headline counts (parsers,
  rules, playbooks) recomputed from the sources the seeders use. They had drifted, all
  in the flattering direction: SOAR playbooks read `400+` against an actual 52.

A third, `tests/no-competitor-comparison.test.ts`, refuses a current document or screen that
compares ExSIEM to a named competing SIEM (naming one as a log source, format or integration
is fine).

All three cover *claims*. The rest of the rule — that a user-visible change reaches the
front door at all — is still yours to keep.

## Downloads come from the release repository

The source repository `ExSIEM/ExSIEM` is public: install from a clone
(`git clone`, then `sudo bash install.sh`) or the `curl … | sudo bash` one-liner;
`sudo exsiem-update` clones `main`, and `--source <clone>` serves offline hosts.

`ExSIEM/ExSIEM` is the only source repository. The old private `ExSIEM/ExSIEM-fixed`
was deleted on 2026-12-10; work, commits and releases happen here.

What a server **downloads** — the signed Windows MSI, the signed add-ons, and
`latest.json` for the "newer version" check — still comes only from the **public
release repository** `Arkus626/EXSIEM-Agents`, named once in `shared/brand.ts`
(`BRAND_RELEASE_REPO_*`):

- New code that downloads uses `releaseFileUrl()` and honours
  `releaseDownloadsEnabled()` (`server/lib/releaseDownloads.ts`;
  `EXSIEM_RELEASE_DOWNLOADS=off` turns it off per server) — never `BRAND_REPO_API`.
- `.github/workflows/publish-public-release.yml` copies an allow-list of each
  release's files there. It holds release **files** — never source, never release
  notes. A new downloadable file is added to that allow-list; nothing else goes there.
- `tests/downloads-come-from-the-release-repository.test.ts` holds all of this.

## Which document owns what

Put the detail in one place and have the others point at it — duplicating it is how the
three above drifted apart in the first place.

| Document | Role |
|---|---|
| `README.md` | Front door. Quick Start, what the product is, short pointers with a sentence on *why a setting matters*. Never the full option table. |
| `GETTING_STARTED.md` / `DEPLOYMENT.md` | The install paths, step by step. |
| `docs/CONFIGURATION.md` | The environment-variable reference. Every setting gets an entry here. |
| `docs/API_QUICK_REFERENCE.md` | The by-domain endpoint tables (one row per route). A gate that checks "the docs list this route" reads README **and** this file. |
| `CHANGELOG.md` / README banner | Written by the release tool. Never by hand. |
| `docs/RELEASE_HISTORY.md` | Every release banner older than the five the README keeps. The release tool moves the overflow there on each cut (`tools/lib/readme-banners.mjs`); `tests/readme-stays-a-front-door.test.ts` holds the limit. Never by hand. |
| `docs/audits/` | Audit triage, remediation records and internal reviews (V11–V17, B50, …). A new report goes here, not at the root. |

The repository root is the public front page, so a new file does not land there by
default: reports go in `docs/audits/`, hand-run scripts and one-off harnesses in
`scripts/dev/`. `tests/repository-root-stays-tidy.test.ts` allow-lists every top-level
file; a file whose job really is to sit at the root is added to that list with the reason.

## A new test file carries the ExSIEM label on its first line

The release process expects every new test file to open with

```
/** ExSIEM — release regression test. */      (TypeScript)
# ExSIEM — release regression test.           (shell)
```

as the **first** line. This is not decoration: the 2.1366.0 differential retest withheld
an unconditional GO over nine new test files that lacked it (EXSIEM-105-002), and the only
record of the rule was that report. It is written here now, and
`tests/exsiem-label-policy.test.ts` enforces it.

`tests/fixtures/exsiem-label-baseline.json` exempts the 1,180 files that predate the
policy, and only shrinks — the same shape as the lint and env-reference ratchets. A file
added from now on is not on that list, so it must carry the label. Label an old file and
the gate asks you to run `--write`, so the exemption list cannot outlive the files it
excuses.

A mention of ExSIEM further down a docstring does **not** count. One of the nine was
reported as already labelled when all it had was the product name in a prose sentence on
line 2.

## Never hand-edit the release surfaces

`tools/release-notes.mjs` writes `VERSION`, `package.json`, `package-lock.json`,
`README.md`'s version line and "Latest" banner, `docs/RELEASE_HISTORY.md` (the banner the
cut pushes off the README), `CHANGELOG.md`, the two API document
version lines and the Helm chart's `appVersion` — atomically, in one pass, validating
each file before writing any of them. `tools/stamp-docs-version.mjs`
does the same for the published API artifacts.

Cutting a release by hand broke `main` three times: `package.json` shipped with conflict
markers around the version key (invalid JSON, so `npm install` and Node itself refused
to start), and twice more `VERSION` and `package.json` simply disagreed. Use the tool.

## Every fix gets a gate, and the gate must be shown to fail

A test that cannot fail is not protection, and this repo has already shipped one: an
assertion scoped file-wide still matched after the behaviour it pinned was deleted.

So after writing a gate, reintroduce the defect and watch it go red. Then fix it back.
If reintroducing the defect leaves the suite green, the gate is decoration.

Gates live in `tests/*.test.ts`, run standalone via `npx tsx tests/<name>.test.ts`, and
are wired into `.github/workflows/ci.yml`. Prefer a check that reads ground truth from
source (`tests/parser-count-consistency.test.ts`, `tests/npm-install-contract.test.ts`)
over one that pins a copy of it.

## A search change is checked against the database

`tests/exql-agrees-with-the-database.test.ts` seeds 60,000 events and asks ExQL and
PostgreSQL the same question about a hundred ways — every filter shortcut, operator,
boolean form, grouping, statistic, computed field, page and absolute time range — and
requires the same answer. It exists because every wrong answer the engine has given was
found by hand: a bare IP address that matched every log, multi-statistic counts taken
from a 50,000-row sample, a `where count > N` that returned 2 groups of 9, a join that
grouped rows before joining them. None had a failing test, because each test checked the
shape someone already knew to be at risk.

So a new query shape, or a fix to one, adds **a line there** — the ExQL and the SQL that
means the same thing — as well as its own gate. The seed is larger than the engine's
in-memory pool on purpose: an answer worked out over a sample cannot pass for the whole.

## A route is asked for something that is not there

`tests/no-route-fails-on-a-bad-id.test.ts` boots a server, reads its route list from
`GET /api/meta/routes`, and sends every route with a path parameter `nosuch-id-000` and an
all-zero UUID (and every plain GET garbage query values). No reply may be a 5xx or carry SQL,
and the routes that act on an offense, alert or maintenance alert must answer 404. The first
run found 32 routes answering 500, one sending its SQL statement to the client, and five
answering 200 — one of which stored a breach assessment for an offense that did not exist.

A new route is swept automatically. A new route that **acts** on a row (queues, starts,
creates, acknowledges) checks the row exists for the caller's tenant first —
`ownedRowExists()` in `server/lib/requestInputGuard.ts` — and is added to that test's
`must404` list.

## A JSON parser's gate is derived, not written

`server/parsers/jsonDispatch.ts` offers a JSON document only to the vendor parsers
whose opening guard it could pass: each call site carries a test on the document's
keys (`/*key*/`), the chain is cut into parts (`_partNN`), and
`server/parsers/jsonDispatchPartKeys.ts` lists the parts that are skipped whole.
None of that is written by hand. `tools/json-key-gates.ts` reads it off each
parser's own guard:

```
npx tsx tools/json-key-gates.ts --write     # after adding a JSON parser site, or changing a parser's guard
npx tsx tools/json-key-gates.ts --report    # which sites stay ungated, and why
```

Add a new site inside the last part (or a new `_partNN`), run `--write`, and
`tests/json-dispatch-is-key-gated.test.ts` checks the result — including that a
closed gate never hides a record the parser would have claimed. Never edit a
`/*key*/` condition or the part table directly: a gate that names a key its parser
does not require silently stops that vendor's logs being recognised.

## Ask AI's verified examples are generated

`server/nlVerifiedExamples.generated.ts` holds the plain-English → ExQL pairs
Ask AI shows a model, each checked before it is written. It is built from the
built-in translator and two test fixtures, so after changing
`server/nlHeuristicTranslator.ts`, `tests/fixtures/nl-corpus.ts` or
`tests/fixtures/nl-keyword-round.ts`, run
`npx tsx tools/nl-training-set.ts --write`. Never edit the file by hand:
`tests/nl-keyword-searches-find-the-right-events.test.ts` fails when it is
stale.

## A UDP listener does not set reuseAddr, and nothing is deleted on a failed read

Two rules from the syslog restart incident of 2026-12-28
(`docs/audits/SYSLOG_RESTART_INCIDENT_2026-12-28.md`). Both losses were silent.

- **No `reuseAddr` on a UDP socket.** On Linux a second UDP socket that sets it
  can bind a port the first is reading, and is then handed every datagram:
  measured, 200 of 200 lines to the newcomer, 0 to the listener, no error on
  either side. The syslog sockets share their port with this service's own
  sockets through `reusePort` alone; a flow listener given another listener's
  port is refused at start (`server/lib/listenerPorts.ts`). A test that needs
  ports takes them from `tests/_free-port.ts`, which checks UDP as well as TCP
  and never returns the same port twice.
- **"Could not read it" is not "it is empty".** A journal segment that failed to
  read came back as an empty list, and an empty segment is what compaction
  deletes. Anything that reads a file and then deletes it reads through a
  result that can say *error* (`readJournalSegmentChecked`, `readEarlyFile`),
  and keeps the file on error or on a short read. The same goes for handing
  lines to another process: the sender keeps its copy until the receiver says
  they are in its journal (`syslog-early-ack`).

`tests/an-early-line-outlives-the-process-that-read-it.test.ts` and
`tests/a-journal-keeps-what-it-could-not-read.test.ts` hold both.

## Both package managers have to work

The repo ships `package-lock.json` **and** `pnpm-lock.yaml`, and a policy declared for
one is not a policy for the other. `npm install` was broken for four releases because
exact pins were added to `overrides` while `dependencies` kept their caret ranges — npm
refuses that combination, pnpm does not care, and only pnpm had been tested.

- Changing dependency pins or overrides → verify **both** `npm ci` and
  `pnpm install --frozen-lockfile` on a clean extract.
- Regenerating `package-lock.json` → use `tools/regenerate-npm-lock.mjs`, which applies
  the repo's release-age window (npm has no `minimumReleaseAge`; a plain
  `npm install --package-lock-only` will happily lock a package published this morning).

## Say what is true

Report what was verified and how. If something could not be exercised here — Docker, a
live database, a real provider key — say so rather than implying it passed. An audit
finding that does not reproduce gets stated as not reproducing, with the evidence, not
quietly fixed to look responsive.
