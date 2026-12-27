# Contributing to ExSIEM

ExSIEM is published by **Stump Industries, LLC** and licensed to everyone under the
GNU Affero GPL v3 (`AGPL-3.0-only`). Contributions are accepted under the same
licence — **you keep the copyright in what you write** — and you additionally
grant Stump Industries the right to offer your contribution under the commercial
ULA. See
[License of contributions](#license-of-contributions); it is short, and it is the
one thing that has to be right for the project's funding model to work.

Thank you for your interest in contributing to ExSIEM! This guide will help you get started with contributing to our open source MSSP AI SIEM intelligence platform.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [License of contributions](#license-of-contributions)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [How to Contribute](#how-to-contribute)
- [Coding Standards](#coding-standards)
- [Testing Guidelines](#testing-guidelines)
- [Submitting Changes](#submitting-changes)
- [Community](#community)

## Code of Conduct

By participating in this project, you agree to abide by our Code of Conduct. Please be respectful and constructive in all interactions.

## Getting Started

### Prerequisites

- Node.js 18+ 
- PostgreSQL 12+
- Git
- Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS RHEL 9/10 (the releases `install.sh` accepts for production)

### Development Setup

1. Fork the repository on GitHub
2. Clone your fork locally:
   ```bash
   git clone https://github.com/your-username/exsiem.git
   cd exsiem
   ```

3. Install dependencies:
   ```bash
   npm install
   ```

4. Set up your development environment:
   ```bash
   cp .env.example .env
   # Edit .env with your development configuration
   ```

5. Initialize the database:
   ```bash
   npm run db:push
   ```

6. Start the development server:
   ```bash
   npm run dev
   ```

## How to Contribute

### Reporting Bugs

Before creating bug reports, please check the existing issues to avoid duplicates. When creating a bug report, include:

- Clear description of the issue
- Steps to reproduce
- Expected vs actual behavior
- Environment details (OS, Node version, etc.)
- Screenshots if applicable

### Suggesting Features

Feature suggestions are welcome! Please:

- Check existing feature requests first
- Provide clear use case and business value
- Consider MSSP-specific requirements
- Explain how it fits with the current architecture

### Contributing Code

We welcome contributions in these areas:

#### Priority Areas for MSSPs
- **Threat Intelligence Feeds**: New data source integrations
- **Log Parsers**: Support for additional security tools
- **AI Models**: Integration with new threat detection models
- **Multi-Tenancy**: Enhanced isolation and management features
- **Reporting**: Custom report generators for clients
- **APIs**: RESTful endpoints for third-party integrations
- **Dashboards**: Customer-facing threat visualizations
- **Automation**: Threat response and remediation workflows

#### Technical Improvements
- Performance optimizations
- Security enhancements
- Documentation improvements
- Bug fixes
- Test coverage improvements

## Coding Standards

### TypeScript Guidelines
- Use strict TypeScript configuration
- Define proper interfaces for all data structures
- Prefer explicit typing over `any`
- Use meaningful variable and function names

### Frontend (React)
- Use functional components with hooks
- Follow the existing component structure
- Use shadcn/ui components when possible
- Implement proper error handling
- Add data-testid attributes for testing

### Backend (Node.js/Express)
- Follow RESTful API conventions
- Implement proper error handling middleware
- Use Zod for request validation
- Maintain security middleware chain
- Add comprehensive logging

### Database (PostgreSQL/Drizzle)
- Use Drizzle ORM for all database operations
- Follow the existing schema patterns
- Add proper indexes for performance
- Maintain referential integrity
- Document schema changes

### Security Requirements
- Never commit secrets or credentials
- Validate all inputs
- Implement proper authentication checks
- Follow OWASP security guidelines
- Test for common vulnerabilities

**When the production advisory gate fails** (`node tools/production-advisory-gate.mjs --npm`
or `--pnpm`, policy in [SECURITY.md](SECURITY.md#dependency-vulnerability-posture)):
add the advisory it prints to `advisories` in `security/advisory-exceptions.json`, then
either upgrade past it in **both** package managers (the pin goes in `package.json`
`overrides` *and* `pnpm-workspace.yaml`; regenerate the npm lock with
`npm run lock:npm`, never a bare `npm install`) or, if the fix cannot be taken yet,
record an exception there — why, whether it is reachable, the mitigation, a
`tests/*.test.ts` gate that proves the mitigation and runs in CI, and an expiry no
more than 30 days out. A fix younger than the release-age window is a reason for an
exception, never for bypassing the window. Fixed advisories stay listed: that is what
lets `tests/production-advisories-are-fixed-or-excepted.test.ts` catch a lockfile
regenerated back onto a vulnerable version.

**npm and pnpm are two resolved graphs, not one.** The specifiers match, but 53
direct dependencies resolved to different versions under the two lockfiles when
the 2.1402.0 audit counted them (RG-09: `pg` 8.20.0 under npm, 8.23.0 under
pnpm). Most runtime tests run on the npm tree; the pnpm matrix typechecks and
builds. `tests/npm-and-pnpm-resolve-the-same-direct-versions.test.ts` keeps the
existing differences on a list that only shrinks
(`tests/fixtures/npm-pnpm-direct-divergence-baseline.json`): a lock change that
makes a new direct dependency diverge fails, and a converged one must be dropped
with `--write`.

### Linting

ESLint runs type-aware over `server/`, `shared/`, `client/src/`, `tests/` and
`tools/`, and without type information over the endpoint agent's plain CommonJS in
`agent/` (`eslint.config.js`). It is a correctness linter, not a formatter: the
rules are `@typescript-eslint/no-floating-promises`, `no-misused-promises`,
`no-unused-vars` (a leading `_` marks a parameter as deliberately unused),
`eqeqeq`, `no-var`, `prefer-const`, `no-constant-condition`, `no-debugger`,
`no-unreachable` and the `@eslint/js` recommended set. There are no stylistic
rules and no Prettier — nothing reformats the tree.

```bash
npm run lint            # the files your branch changed, readable output
npm run lint:ratchet    # what CI runs: the whole tree against the baseline (~10 min)
                        # CI's whole gate step, incl. red-proof + probes: ~8.5 min
npm run lint:baseline   # rewrite the baseline — only after you have FIXED findings
```

**The ratchet contract.** The tree had thousands of findings the day the linter
was switched on, and they are not being fixed wholesale. Instead
`tests/fixtures/lint-baseline.json` records the count per rule and per file, and
`tools/lint-ratchet.mjs` fails CI when **any rule's count or any file's count is
above the baseline** — it names the rule, the file and the findings. A file that
is not in the baseline has a baseline of zero. So:

- New code is held to every rule. A dropped promise in a new function fails the
  build even though the file next to it has forty of them.
- Old code is held to not getting worse. Touch a file with a baseline of 12 and
  leave it at 13, and CI says so.
- When you fix findings, run `npm run lint:baseline` and commit the result so
  they stay fixed. The ratchet prints a reminder whenever the tree is cleaner
  than the baseline records. Counts may only go down, and `--write` checks that
  the same three ways the gate does: it refuses a higher total, a higher count
  for any **rule**, and a higher count for any **file**. A total that fell does
  not buy one file a higher cap — a change that adds findings to one file and
  fixes more elsewhere is red in CI, and writing the baseline is not how it
  goes green. The exceptions are a new rule, a new directory brought into
  scope, or findings that *moved* to a file that had none because code was
  split out of another; each needs `--allow-increase` and a commit message
  saying which it is.
- A promise you *mean* to drop is `void promise; // why` — the operator is the
  comment's proof that someone decided. `.catch(() => {})` is not the same
  thing; it swallows.

**Why the run is chopped into batches.** `typescript-eslint` stops reporting the
type-aware rules once a single eslint process is given more files than the host
can hold a program for — no error, no warning, no parse failure. The file simply
comes back with its syntactic findings only, and the ratchet reads the smaller
number as progress. That is how `server/netflowRoutes.ts` came to report 2
findings in a full run and 8 linted alone, its six `no-misused-promises` gone.

The limit is not a constant: it was measured above 250 files when the ratchet was
written and had fallen below 102 by the time the tree reached 1,616 files, with
no single file to blame — only the cumulative weight. So `LINT_RATCHET_CHUNK`
(default 60) is a starting point, not the guarantee. The check is the baseline
itself: a file whose count comes in BELOW what the baseline records either got
fixed or got lost, and those look identical from inside the run, so each one is
relinted in a batch of eight. If the small batch finds more, the chunk was
degraded and is relinted in halves; if it agrees, the drop is a real fix and
cost one tiny lint. A single file that still loses is a tool failure — raise
`LINT_RATCHET_HEAP_MB` — not a lint result.

**Why the batches run side by side.** A batch's cost is the TypeScript program
the project service builds before the first rule runs (profiled: 15 of a
chunk's ~25 s), so forty batches one after another were 512 s on a CI runner and
timed out under an assessment's 420 s budget with no verdict. The batches are
independent processes over fixed file lists, so they run `LINT_RATCHET_JOBS` at
a time (default: the CPUs, capped at one per 2.5 GB of available memory — host or cgroup, whichever is tighter) and are
joined in batch order — the same files, the same single process per batch, the
same JSON. A batch the kernel kills for memory is relinted once, one at a time.

A planted sentinel file was tried first and does not work, which is worth
knowing before anyone tries it again: eslint's project service assigns each file
to its nearest `tsconfig.json`, so a fixture under `tests/` lives in the tests
project and reports perfect health while the root project — the one holding
`server/` and `client/src/` — is the one that lost its types.

Leave `LINT_CONCURRENCY` off. eslint's worker threads dodge the problem by
accident, because each worker holds a smaller program, but they split the batch
by a rule this tool does not control and by however many cores the runner has,
so the same commit can measure differently on two machines.

`tests/lint-ratchet.test.ts` is the gate CI runs (`typecheck-and-tests`, after
`tsc`). Before the full run it proves the rule is live: a copy of a small server
file with one unawaited call must be reported by `no-floating-promises`, and the
ratchet must exit 1 on a saved result carrying that one extra finding. It also
holds the finished run to a solo lint of `server/routes.ts`,
`server/netflowRoutes.ts` and `server/nodeRegistry.ts` — if any count disagrees,
the baseline is a fraction of reality and the gate says so.

`tests/tsconfig.json` and `tools/tsconfig.json` exist only so the TypeScript
project service can type files the root `tsconfig.json` excludes; `npx tsc`
and `tsx` do not read them.

## File Structure

```
├── client/                 # React frontend application
│   ├── src/
│   │   ├── components/     # Reusable UI components
│   │   ├── pages/          # Page-level components
│   │   ├── hooks/          # Custom React hooks
│   │   ├── lib/            # Frontend utilities
│   │   └── types/          # TypeScript type definitions
├── server/                 # Express backend application
│   ├── routes.ts           # API route definitions
│   ├── security.ts         # Security middleware
│   ├── storage.ts          # Data access layer
│   ├── db.ts              # Database connection
│   └── auth.ts             # Authentication logic
├── shared/                 # Shared code between frontend/backend
│   └── schema.ts           # Database schema and types
├── deploy/                 # Deployment configurations
├── docs/                   # Additional documentation
└── scripts/                # Build and deployment scripts
```

## Testing Guidelines

**Platform lanes.** `.github/workflows/platform-gates.yml` runs the DB-free agent
gates on `windows-latest` and `macos-latest` on every push, pull request and
manual dispatch, so the branches a Linux run can only simulate — the
single-executable build and the SYSTEM scheduled task it registers, the icacls
DACL on the install directory, Windows PowerShell's parser on the generated
installers, `log show` on the unified log, the launchd plist under plutil — run
on the platform. A gate marks such a section with `onlyOn()` from
`tests/_platform.ts`, which prints where it runs everywhere else instead of
ticking, and `tests/platform-gates-workflow.test.ts` pins the workflow's shape:
both runners, ci.yml's Node version, `npm ci`, no `DATABASE_URL`, and every
gate DB-free and also named by ci.yml so its Linux run is unchanged.

**A failing gate does not hide the others.** In every multi-gate job of
`ci.yml`, a setup step (checkout, `setup-*`, `npm ci`, package installs,
starting PostgreSQL, schema push, build, boot, DB reset) carries an id
`setupN`, and every step after the first runs
`if: ${{ !cancelled() && steps.setupN.outcome == 'success' }}`, naming the
latest setup before it. So one run reports every gate that fails, while a
broken setup still stops the job instead of failing hundreds of gates for one
reason. **Add a new gate with the same `if:` as the step above it.**
`tests/ci-reports-every-failure.test.ts` checks the shape and simulates it
(before this, one red gate in 5304ec4a silenced ~600 for two commits).

### A gate that greps source must grep CODE

Many gates pin an invariant no runtime test reaches cheaply by searching the
source that implements it. That is fine, and it has one failure mode: the
pattern gets matched by the explanatory comment next to the code rather than by
the code. Delete the implementation, keep the comment, and the gate stays green.

This is not hypothetical. `server/sourceConfigCache.ts` was guarded by

```ts
ok(/keep serving the previous snapshot/i.test(scc),
   "sourceConfigCache: refresh failure must fail-open (never drop traffic over a config read)");
```

and that sentence appears in the file exactly once — in a comment. Replacing the
catch body with `_byIp = new Map(); _cidrs = []; throw err;`, which fails CLOSED
and discards the snapshot, left `tests/security-regression.test.ts` reporting
**11933 passed, 0 failed**.

So: **anchor on code.** A `slice()` between two markers, an `indexOf`, a regex —
every one of them should name something the compiler sees. If you want to pin an
explanation as well, say so in the assertion message ("…is documented at the
parser"), so the next reader knows the comment *is* the subject.

`node tools/comment-only-assertions.mjs --files <t>.test.ts` runs the check:
it mirrors the working tree, deletes every comment from `server/`, `shared/` and
`client/src`, proves per file that only comments went (transpile before and
after under `minifyWhitespace` and require identical output), then runs the test
in both trees and prints every assertion that flips. Files it cannot prove it
handled are reported as NOT COVERED rather than assumed clean.
`tests/comment-only-assertions.test.ts` holds the result to a ratchet in
`tests/fixtures/comment-only-assertions-baseline.json`, and runs as its own CI
job because two full runs per baselined file is minutes, not seconds — run
`--jobs N` (or `COMMENT_SCAN_JOBS`) at a time, slowest first, and reported in
request order, so the parallel run prints what a serial one would. The number
may go down, never up. Only the files named there have been measured — 645 test
files read product source, so the rest is unknown rather than zero. A file
listed at **0** is measured clean and pinned there: gaining one fails the gate.

Measured so far, and the shape of the problem: it is concentrated, not spread.
`parser-universe.test.ts` (1,393 assertions), `microsoft-parsers`,
`installer-base-url-guard`, `agent-host-actions` and `agent-exe-build` are all
clean; `ai-agent-identity-system` had one, now fixed. `security-regression.test.ts`
holds all the rest.

Two things the ratchet deliberately does NOT do. It does not count a gate whose
own message says it is pinning an explanation ("…is documented at the parser",
"…and the absence is recorded where the condition would go"): the comment is
what those are for, and counting them puts the ratchet at war with legitimate
documentation pins. And it never reads a missing measurement as a count of
zero — `security-regression.test.ts` imports `server/db.ts`, which throws
unless `DATABASE_URL` is merely SET, so without the dummy URL every child
crashed, the scan compared nothing, and the gate passed reporting "0". The scan
exits non-zero when anything was unmeasured and the gate checks that, the file
count it measured, and every baselined file having produced a number.

### Running the suite

Every file under `tests/` is a standalone `tsx` script; `tools/run-tests.cjs`
runs a set of them and reports a summary (`node tools/run-tests.cjs --help`
lists the flags). The modes that matter:

```bash
node tools/run-tests.cjs                      # serial, one shared database — what CI's db lanes do today
node tools/run-tests.cjs --isolate --jobs 3   # parallel, SAFE: one CREATE DATABASE … TEMPLATE clone per file
node tools/run-tests.cjs --isolate --keep-failed --filter offense   # keep a failing file's clone, debug it in place
node tools/run-tests.cjs --jobs 3             # parallel, UNSAFE: files share one database, and the runner says so
node tools/run-tests.cjs --destructive --isolate   # the files that DROP core tables — what CI's destructive-gates lane runs
```

**Why serial is the default.** About 490 of the files need a live Postgres, and
they all use the one database `DATABASE_URL` names. Some `TRUNCATE`, drop or
replace tables that the others are mid-way through using; run concurrently they
produce failures that look like product defects and are pure cross-talk
(observed: `tenants` left with 3 of its 12 columns; 48 of 459 files red in one
run from a single `DROP TABLE`). Serial is safe by discipline, and discipline is
exactly what a `--jobs` flag removes — so `--jobs` on its own still prints an
UNSAFE warning.

**What `--isolate` does.** For the N-th file it runs `CREATE DATABASE
<base>_r<run>_t<N> TEMPLATE <base>` (`<run>` is an id new for every runner
process, so two runners on one template never want the same name — they used to
share `<base>_t<N>`, and the second runner force-dropped the first one's clone
under a running test), spawns the file with `DATABASE_URL` rewritten to
the clone, and drops the clone afterwards (`DROP DATABASE … WITH (FORCE)`, stray
backends terminated first). A server the file boots inherits the rewritten URL
through `...process.env` — verified by watching `pg_stat_activity` during a run:
the real server's pools (`exsiem-main` ×28, `exsiem-ddl`, `exsiem-interactive`)
appeared on the clone and nothing ever appeared on the template. Nothing a file
does can reach another file, so `--jobs N` is safe and the runner's tenant-leak
report attributes exactly (the clone was private; the purge is the drop). A
runner never drops a clone it did not create, with one exception: a clone whose
runner was killed is dropped by a later run, and only once PostgreSQL confirms
that runner's session is gone (each clone records its run's advisory lock; a
`--keep-failed` clone is marked and never swept). The
clone is disposable by construction, so the runner sets
`ALLOW_DESTRUCTIVE_DB_TESTS=1` for it, and the six files behind
`tests/_destructive-guard.ts` actually run.
Requirements: the role needs `CREATEDB` (CI's `exsiem_ci` has it), `postgres` or
`template1` must be connectable for the maintenance connection, and the template
must have no other session — a server left running, a `psql` in another terminal.
The runner waits 10 s for a just-killed process's backends to go, then aborts and
lists the sessions; it never works around a busy template. The detail is in the
header of `tools/run-tests.cjs`.

**The destructive files.** Six tests DROP core tables (`alerts`, `offenses`,
`tenants`, `honeypots`, `threat_intel_feeds`, `ingest_queue`) and recreate
minimal stubs. They must use the real names, because the production code they
exercise queries those names unqualified, so they can only run against a
disposable database. Three rules keep that honest, and
`tests/destructive-gates-run-for-real.test.ts` pins all three:

- **A shared run excludes them**, and says which it excluded. `npm run test:all`
  and the `--unwired` lane both used to sweep them up — and the runner hands
  every child it launches `ALLOW_DESTRUCTIVE_DB_TESTS=1`, so the guard did not
  stop them there, it waved them through into the database every other file in
  the run was using. `--isolate` lifts the exclusion (a private clone absorbs
  anything), and `--files` names an exact set and is taken at its word.
- **`--destructive` selects them from the tests, not from a list**: a file is
  destructive exactly when it calls `requireDisposableDatabase("…")`. A new one
  joins CI's `destructive-gates` lane the moment it is written, and the flag
  refuses to run without `--isolate`.
- **Under CI the guard fails closed.** Off CI a missing
  `ALLOW_DESTRUCTIVE_DB_TESTS` skips green, so your own database survives; under
  `CI=true` it exits non-zero, because a skip there is not a courtesy but an
  unverified claim. Five of these were named as ordinary `npx tsx` steps in
  `ci.yml` and printed SKIP on every run for months — five green ticks over
  gates that executed nothing. The first run that actually executed them found
  `threat-intel-feed-fetch` red: its live assertion still demanded
  `Authorization: Bearer <key>` three weeks after abuse.ch feeds moved to their
  own `Auth-Key` header.

**Measured** (September 2026; 4 vCPU shared with other work, PostgreSQL 16,
30 MB template). The 12 files: `ingest-queue-resend-charge` (TRUNCATE),
`alerts-offense-index` (drops and replaces `alerts`/`offenses`),
`case-tables-created-before-first-offense` (drops boot-created tables),
`fresh-boot-detection` and `runtime-tables-exist-after-boot` (boot the real
server), `leader-election`, `audit-tamper-evidence`, `mfa-backup-code-atomic`,
`exql-sort-nulls-last`, `offense-stitch-dedup-race`, `startup-ddl-lock-wait`,
`session-cookie-http`.

| Run | Wall clock | Result |
|---|---|---|
| 12 files, serial (default mode) | 202.6 s | 12/12 pass |
| 12 files, `--isolate --jobs 3` | 190.3 s | 12/12 pass — same files, same outcomes, same leaked tenant named |
| 11 files (without the 3-minute boot poll), serial | 24.1 s | 11/11 pass |
| 11 files, `--isolate --jobs 3` | 17.8 s | 11/11 pass |
| 18 files, serial, `ALLOW_DESTRUCTIVE_DB_TESTS=1` on the shared database | 36.6 s | 16/18 — two collateral failures |

Clone overhead: over the 12-file run, create avg 150 ms (max 292) and drop avg
360 ms (max 911) — 6.1 s in total; over the 11-file run 9.0 s (create avg
185 ms, drop avg 636 ms, max 1.6 s — a forced drop costs more while two other
workers are busy). Creates are serialized, drops are not, and both are largely
hidden behind the other workers. The 12-file wall clock is the one 180-second
boot poll in either mode; the parallelism shows in the 11-file rows, and on
this shared 4-vCPU box three `tsx` processes compete for CPU with each other
and with everything else running, so 1.35× is what `--jobs 3` bought here.
The point of the mode is the row below, not the speed-up.

The 18-file row is why the mode exists. With the destructive guard lifted on a
shared database, `alerts-offense-index` replaced `alerts` and `offenses` with
stubs, and two later files died on `column "title" of relation "offenses" does
not exist` and `column "severity" does not exist`. The same files pass under
`--isolate`, where those stubs die with their clone.

**Recommendation.** Locally, `--isolate --jobs 3`. In CI the serial
`db-simulation` lanes are deliberately unchanged by the change that added the
mode; switching them is a separate decision. The natural first candidate is
`unwired-gates`, the only lane that already runs the runner (serial, ~10 min
locally): `--isolate --jobs 2` on a 2-vCPU GitHub runner should roughly halve
it. Two consequences to weigh first: the guarded destructive files would run in
CI for the first time (they may be red for reasons nobody has looked at), and any
earlier step that leaves a server connected to the CI database would trip the
busy-template abort — loudly, which is the intended failure.

The gate is `tests/run-tests-isolation.test.ts`: source pins and DB-free
behaviour without a database, plus — with one — two files that both `TRUNCATE`
the same table run concurrently under `--isolate --jobs 2` and must each see
only their own rows, `--keep-failed` keeping a clone, a busy template refused,
and the same pair without `--isolate` warned about (never asserted to fail: a
shared-database race can pass by luck).

### Running the database-backed gates in a sandbox (no systemd)

Three external reviews in a row could not run the live half of the DB-backed
gates, and each reported the same cause. V67 put it plainly: provisioning
PostgreSQL "stalled in the `ssl-cert` post-install operation". That is not an
ExSIEM failure. It is what `apt install postgresql` does in a container with no
systemd and no TTY — the postinst asks debconf a question, debconf waits on a
terminal that is not there, and it hangs. (`install.sh` is immune: it exports
`DEBIAN_FRONTEND=noninteractive` before its first apt call. A hand-run
`apt install` in a sandbox is not.)

```bash
npm run build                                   # dist/index.js must exist
eval "$(bash tools/sandbox-postgres.sh)"        # exports DATABASE_URL + SESSION_SECRET
npx tsx tests/offense-delete-detaches-case.test.ts
bash tools/sandbox-postgres.sh --stop
```

The script initialises a private cluster under `/tmp` and starts it with
`pg_ctl` — no systemd, no debconf, nothing written outside its data directory.
It also handles the three things that reliably bite in a sandbox: PostgreSQL
refuses to run as root (so the cluster runs as `nobody`), `/var/run/postgresql`
is usually not writable (so the socket directory is redirected), and a killed
container leaves a stale `postmaster.pid` that makes `pg_ctl` refuse to start.

**`drizzle-kit push` alone is not enough**, and this is the step most likely to
be missed. 56 tables — `cases` among them — are created by the server at boot
and are listed in `BOOT_CREATED_TABLES` in `drizzle.config.ts` precisely so the
push never proposes dropping them. On a push-only database the case gates fail
with `relation "cases" does not exist`, which reads like a product bug and is
not one; CI avoids it because the app boots in the same job first. The script
does the same: it boots the built server once, waits for the tables, and stops
it.

### Testing the installer on other base images (CI only)

`install.sh` refuses to run unless the host is Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS — exactly
those releases, not "24.04 or newer" (TimescaleDB / glibc / Node version mismatches
made older releases fail in confusing ways, and the interim releases are
untested and short-lived). To exercise the rest of the installer in CI on a different
base image, set `EXSIEM_ALLOW_UNSUPPORTED_OS=1` — it skips only the OS gate and
prints a loud warning. **Never use this for a production install.**

To support another release, add its `VERSION_ID` to the `supported` list in
`check_os()`, flip the matching assertion in
`tests/installer-os-detection.test.sh` (which refuses the next release by name
until someone does this), add its codename to `_tsdb_previous_lts()` so the
TimescaleDB fallback knows which LTS came before it, verify the schema push and
SQL migrations against the PostgreSQL major that release ships, and update
README, `GETTING_STARTED.md`, `DEPLOYMENT.md` and
`docs/UBUNTU_24_COMPATIBILITY.md` in the same commit — the gate checks that
they name it. Everything else in the installer reads the PostgreSQL major from
the host (`_pg_major`) rather than assuming one, so a new release needs no
other installer change.

### Installer environment overrides

All of these are for CI, mirrors and unusual hosts — none is part of a normal
install:

| Variable | Effect |
|---|---|
| `EXSIEM_ALLOW_UNSUPPORTED_OS=1` | Skip the Ubuntu release gate (see above). Never for production. |
| `EXSIEM_SKIP_TIMESCALEDB=1` | Skip the optional TimescaleDB step entirely. |
| `EXSIEM_TSDB_CODENAME=<codename>` | Use this Timescale apt channel instead of the host codename (a private mirror, or a channel published under another name). Disables the previous-LTS fallback. |

```bash
sudo EXSIEM_ALLOW_UNSUPPORTED_OS=1 bash install.sh --yes --offline --tls-self-signed
```

### Coverage — which modules no test reads

```bash
npm run coverage          # DB-free test subset under c8 → text summary + coverage/lcov.info
npm run coverage:report   # server/*.ts modules at 0% line coverage, largest first
```

A test file is killed after `--timeout` (300 s by default). One that legitimately
needs longer says so in its leading comment — `@needs-seconds 900` — and the runner
gives it the larger of the two (`tools/lib/test-time-limit.cjs`); the lint ratchet
does. Browser tests find their browser through `tests/_browser.ts`:
`EXSIEM_TEST_CHROMIUM` or `CHROME_BIN` if set, then Playwright's own download, then
a system Chromium or Chrome.

`npm run coverage` runs `tools/run-tests.cjs --db-free` — every `tests/*.test.ts`
whose source mentions neither `requireLiveDb` nor `DATABASE_URL` **and** whose
imports never reach `server/db.ts` (`--db-free --why` prints the import chain for
each file left out; the text alone once let in 44 files that failed with no
database) — with `--jobs 4` under
`c8 --all`, so a `server/` or `shared/` module nothing imported is reported at
0% rather than left out. `tools/coverage-report.mjs` reads `coverage/lcov.info`
and lists those modules sorted by size: a module at 40% has a test that at least
loads it; a module at 0% has never been executed by anything that runs without a
database. The DB-backed gates in CI cover more than this number shows.

It is informational. Nothing gates on a percentage — a threshold is met by the
cheapest test that raises the number, not by the test that matters. Read the
zero-coverage list instead, and write the test for the largest module on it that
can be exercised without Postgres.

### Unit Tests
- Write tests for utility functions
- Test API endpoints with different scenarios
- Mock external dependencies
- Aim for good coverage of critical paths

### Integration Tests
- Test complete user workflows
- Verify database operations
- Test authentication flows
- Validate API responses

### Security Tests
- Test authentication and authorization
- Validate input sanitization
- Test rate limiting
- Verify tenant isolation

### MSSP-Specific Tests
- Multi-tenant data isolation
- Client dashboard functionality
- Threat intelligence accuracy
- Reporting system reliability

## Submitting Changes

### Pull Request Process

1. Create a feature branch from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```

2. Make your changes following the coding standards

3. Add or update tests as needed

4. Update documentation **in the same commit**, not as a follow-up. If the change
   touches install steps, environment variables, first-run behaviour or a user-visible
   feature, `README.md` is part of the change — the front door has drifted behind the
   code three times, and each time an external auditor found it before we did. Put the
   detail in `docs/CONFIGURATION.md` and have README point at it. A new setting an
   operator must choose early goes in a `[first-run]` section of `.env.example`, which
   `tests/first-run-docs-coverage.test.ts` then holds the install guides to.

5. Commit your changes with clear messages:
   ```bash
   git commit -m "feat: add threat intelligence feed for AlienVault OTX"
   ```

6. Push to your fork:
   ```bash
   git push origin feature/your-feature-name
   ```

7. Open a pull request with:
   - Clear title and description
   - Reference any related issues
   - Screenshots for UI changes
   - Test results if applicable

### Commit Message Format
Use conventional commits format:
- `feat:` new feature
- `fix:` bug fix
- `docs:` documentation changes
- `style:` formatting changes
- `refactor:` code restructuring
- `test:` adding tests
- `chore:` maintenance tasks

### Sending a release archive

Whoever receives a zip — an assessor, a design partner, a server you install on —
gets exactly what is in it, and a zip that is missing files still opens without
complaint. The 2.1399.0 assessment was run on a copy holding 2,138 of the tree's
2,701 files: GitHub's download was complete, the copy re-packed from it before sending
was not, and the assessor found out one failed command at a time (`db:migrate`,
`check`, `build`, every test script, 389 CI steps) and held the release over it.

1. **Send GitHub's Download ZIP as it is**, or make the same zip from a clone:
   ```bash
   git archive --format=zip --prefix=ExSIEM-main/ -o ExSIEM-main.zip HEAD
   ```
   Don't extract it and zip it again. It is already compressed — re-packing at
   "maximum" saves almost nothing — and a re-pack that stops part-way leaves a smaller
   zip that is missing files. If it must be smaller for an upload limit, it is the
   upload's limit to raise; a `.tar.xz` of the same tree is about two-thirds the size (15 MB against 23 MB).
2. **Check it before it leaves**, from a clone:
   ```bash
   node tools/check-release-zip.mjs ExSIEM-main.zip
   ```
   It reads the zip without extracting it (Node only, any OS) and fails, by name, on:
   a file that is cut off; any file missing, added or changed compared with the commit
   the zip names (`git archive` and GitHub write it as the zip comment — pass
   `--commit <tag>` for a zip that has lost it); a file the release's CI, package
   scripts or Dockerfiles need that is not there; a shell script converted to CRLF
   line endings (a Windows checkout with `core.autocrlf`, which bash then refuses);
   names Windows cannot extract; any member whose contents do not inflate to their
   declared size and CRC-32 (every file, not only the ones it otherwise reads —
   compared with the commit by SHA-256 of the contents, not the zip's own CRC);
   and a path that appears twice or is both a file and a directory.
   `tests/a-cut-off-release-zip-is-caught-before-it-is-sent.test.ts`
   holds it to the 2.1399.0 shape.

## MSSP Business Considerations

### Enterprise Features
Consider these aspects when contributing:
- **Scalability**: Will it handle multiple clients?
- **Compliance**: Does it support security frameworks?
- **Integration**: Can it connect with existing tools?
- **Customization**: Is it configurable per client?
- **Monitoring**: Can MSPs track system health?

### Commercial Opportunities
- Core platform remains open source
- Premium features for enterprise deployments
- Professional services and support
- Custom integrations and consulting
- Hosted/SaaS offerings

## Community

### Getting Help
- [GitHub Issues](https://github.com/ExSIEM/ExSIEM/issues) for bug reports and feature requests
- [exsiem.com/support](https://exsiem.com/support) for troubleshooting, upgrades and where to report what
- [exsiem.com/community](https://exsiem.com/community) for the public beta community (sign in with GitHub):
  install guide, tutorials and videos with comments, and a call every two weeks
- Documentation in this repository for setup and usage guides

### Stay Updated
- Star the repository for updates
- Watch for release announcements
- Follow project roadmap discussions

### Recognition
Contributors will be:
- Listed in project credits
- Mentioned in release notes
- Invited to community events
- Eligible for swag and recognition

## Development Roadmap

### Short Term (3 months)
- Enhanced multi-tenancy features
- Additional log format support
- Improved threat intelligence APIs
- Performance optimizations

### Medium Term (6 months)
- Advanced analytics dashboard
- Custom report builders
- Integration marketplace
- Mobile-responsive UI

### Long Term (12 months)
- Machine learning pipeline
- Advanced threat hunting tools
- Compliance reporting suite
- Partner ecosystem platform

## License of contributions

ExSIEM is free and open source under the **GNU Affero General Public License,
version 3 only** (`AGPL-3.0-only`; see [LICENSING.md](LICENSING.md)). It is also
offered, by Stump Industries, LLC alone, under a commercial agreement — the
[ULA](ULA.md) — which sells operators relief from the AGPLv3's copyleft and
network-source conditions, support, and a warranty.
That is a **dual-licensing** model, and dual licensing only works if the
publisher has the right to license *every line* on both tracks.

So contributions carry two grants, not one. The authoritative wording is the
**contributor license grant** in [LICENSING.md → Contributions](LICENSING.md#contributions);
this section restates it with the sign-off procedure.

### 1. You keep your copyright

You are not assigning anything. The copyright in what you write stays yours, and
you may use your own contribution anywhere else, under any terms you like.

### 2. Outbound to everyone: AGPLv3

Your contribution is licensed to the public under the **AGPLv3**
(`AGPL-3.0-only`), the same as the rest of the Software. This is what keeps
ExSIEM free software.

### 3. To Stump Industries only: the right to also license it commercially

You grant Stump Industries, LLC a perpetual, worldwide, non-exclusive,
royalty-free, irrevocable right to reproduce, modify, distribute and sublicense
your contribution **under the AGPLv3 and under Stump Industries' commercial terms,
including the ULA and any successor to it**.

**Why this clause exists, plainly.** Without it, a contribution would reach the
project AGPLv3-only, and Stump Industries could not include it in a ULA that
grants copyleft relief — because you would still hold the copyright and would not
have permitted that use. The result is the standard dual-licensing failure: a
commercial agreement that quietly grants rights in code its publisher does not own.
This clause prevents that. It does not let Stump Industries take your contribution
away from the commons: §2 stands independently and permanently, so your work
remains AGPLv3 for everyone, including you, whatever happens commercially.

If you are not willing to give this grant, please say so in the pull request
rather than signing off. A contribution can still be discussed, reworked, or
reimplemented — it simply cannot be merged as-is.

### 4. You have the right to give it

You represent that you wrote the contribution or otherwise have the right to
submit it under these terms, and that it does not infringe anyone else's rights.
If your employer holds rights in your work, make sure you have their permission
before submitting.

### 5. Sign off on each commit

Record your agreement to §§1–4 with a `Signed-off-by` line on every commit:

```bash
git commit -s -m "your message"
```

which appends:

```
Signed-off-by: Your Name <your@email>
```

Use your real name and an address you can be reached at. The sign-off is the
evidence that the grant above was given for that specific change.

### Provenance

At the time the ULA was published, and again when ExSIEM was relicensed from the
GPLv2 to the AGPLv3, **every commit in this repository was authored by Stump
Industries, LLC or by an agent acting on its behalf** — there were no outside
contributions to relicense. The grant above is therefore forward-looking:
it exists so the position stays clean as soon as that is no longer true.

---

Thank you for helping make ExSIEM the best open source threat intelligence platform for MSSPs!

## Releasing

Releasing is automatic: update `CHANGELOG.md`, bump the `version` in
`package.json`, and push/merge to `main`. When CI completes successfully, the
**Release** workflow tags that exact green commit as `v<version>` and
publishes a GitHub Release with notes pulled from the matching `CHANGELOG.md`
section. If a release for the current version already exists it does nothing,
so ordinary pushes never re-release. It can also be run manually (Actions tab
→ Release → Run workflow), but only from `main`, for the commit at its head,
and only after a push-triggered CI run for that exact commit has succeeded —
the job asks the Actions API rather than trusting the branch. The optional
`tag` input is a confirmation, not a choice: it must equal
`v<package.json version>`, `VERSION` must agree, and a missing `CHANGELOG.md`
section fails the run instead of being stubbed (each of these was an open gap
an external audit found in the manual path). The job runs in the `release`
deployment environment: put required reviewers and a `main`-only
deployment-branch rule on it under **Settings → Environments → release** —
those rules cannot be declared from the workflow file, which is why the job
names the environment. Nothing can get tagged that didn't pass all CI jobs.
`tests/release-workflow-provenance.test.ts` holds all of this in place.

Each release-gating workflow (CI, Platform gates, security-scan, Fresh DB
smoke) starts a Release run when it finishes, minutes apart. A run whose lanes
are not all finished stops green at its `lanes` job, with a notice naming the
lane it leaves the release to; the run that lane starts on completion is the
one that releases. A red `lanes` job means a lane failed for that commit.
(Before, the early runs waited 30 minutes for CI, which takes ~36, and went
red on nearly every push.)

`.github/CODEOWNERS` names the repository owner for the release-authority
files — those workflows, the `main` ruleset under `.github/rulesets/`, the
Dependabot policy that moves the action pins, the release tooling that writes
the version surfaces, and CODEOWNERS itself — so GitHub requests that review
on any pull request touching them; `tests/codeowners-release-authority.test.ts`
keeps every surface covered and now also parses the ruleset.

`.github/rulesets/main-ci-gate.json` carries the second half as of 2.1339.0: a
`pull_request` rule with `require_code_owner_review: true` and one required
approval, which also ends direct pushes to `main`. **A JSON file in this
repository cannot apply itself** — see *Owner-side settings* below, and apply
it, because until then the ownership declaration only *requests* a review.

Every third-party action the workflows run is pinned to a commit SHA with its
release in a trailing comment; Dependabot bumps both together, and
`tests/workflow-actions-sha-pinned.test.ts` refuses a mutable tag.

### Release assets are attached by workflows the Release job CALLS

The Windows agent MSI and the signed kernel-telemetry add-ons are attached by
`agent-msi.yml` and `agent-addons.yml`, which the Release workflow invokes as
reusable workflows with the tag it just created — not by their `release:`
triggers. **GitHub does not start a workflow run from an event created with the
default `GITHUB_TOKEN`**, and the Release job cuts releases with
`gh release create` under exactly that token, so `release: published` never
fires for one. It looked like it did for weeks: every release published with an
empty asset list while both workflows sat idle, and the only symptom was a
server reporting that no release carried the MSI.
`tests/release-assets-reach-the-release.test.ts` holds the call in place.

#### Dispatching those workflows is build-only (2.1339.0 audit, H-01)

Both asset workflows used to take a `release_tag` on **Run workflow**, and
uploaded with `--clobber` against whatever tag was typed, from whatever
revision was selected, with none of the Release job's checks. That is release
authority without provenance: anyone who could dispatch a workflow could
replace the privileged Windows MSI, the kernel-telemetry sidecars, their
checksums, the add-on manifest and both cosign signatures on an established
release — and because the add-on job holds an OIDC token, the replacement
signatures would be genuine. Sidecar hashes close nothing when one run writes
the package and the hash.

So **Run workflow** no longer offers a tag. A dispatched run builds, signs and
verifies, and leaves the result as a workflow artifact. The upload lives in a
separate `attach-to-release` job that runs in the `release` environment and
re-proves, from the Actions API, everything the Release job proves: the tag
resolves to a commit, that commit is on the default branch, that exact commit
has successful push-triggered `CI` **and** `Platform gates` runs, the tag
equals `v<version>` read from *that commit's* `package.json` and `VERSION`, and
the release carries notes.

**To attach assets to a release that predates this, or to re-attach after a
failed run:** re-run the Release workflow (**Actions → Release → Run
workflow**, from `main`). It no-ops if the release already exists — so for a
re-attach, re-run the failed asset job from the original Release run's page
instead ("Re-run failed jobs"), which keeps the proven tag and commit.
`tests/release-upload-authority.test.ts` enumerates every release write path in
`.github/workflows` and holds each one to this rule, so a third uploader added
later is covered without anyone remembering to add it to a list.

## Branch protection

`.github/rulesets/main-ci-gate.json` is an importable ruleset. It requires
every CI job listed in it to pass — since 2.1402.0 (audit RG-08) that includes
the secret/SAST scan (`gitleaks`, `semgrep`) and both fresh-database lanes, which
`release.yml` and every asset write now also prove for the exact commit — and the branch to be up to date before
changes land on the default branch, refuses deletion and non-fast-forward
pushes, and — since 2.1339.0 — requires a pull request with one approval and a
review from the Code Owner. A repo admin applies it once via **Settings → Rules
→ Rulesets → Import a ruleset** and selecting that file.

## Owner-side settings this repository cannot apply for itself

Three of the controls the audits asked for live in GitHub's settings, not in
any file here. The files below **declare** them and the gates hold the
declarations honest; none of that makes the live setting true. Until an owner
applies each one, treat it as not in force.

**1. Apply the `main` ruleset, including the pull-request rule.**

```
gh api --method POST /repos/ExSIEM/ExSIEM/rulesets \
  --input .github/rulesets/main-ci-gate.json
# already imported once? update it in place instead:
#   gh api /repos/ExSIEM/ExSIEM/rulesets --jq '.[] | "\(.id) \(.name)"'
#   gh api --method PUT /repos/ExSIEM/ExSIEM/rulesets/<id> \
#     --input .github/rulesets/main-ci-gate.json
```

Verify what is actually live, which is the only thing that counts:

```
gh api /repos/ExSIEM/ExSIEM/rulesets/<id> \
  --jq '{enforcement, rules: [.rules[].type], bypass: [.bypass_actors[]?]}'
```

Expect `enforcement: "active"`, a `pull_request` rule among the types, and an
empty bypass list. **Break-glass**, when a direct push to `main` is genuinely
unavoidable: add yourself to `bypass_actors` with
`"bypass_mode": "pull_request"` for the change, and remove it in the same
sitting — `bypass_actors: []` is what the committed file declares and what the
regression expects to read back.

**2. Protect the `release` deployment environment.**

`release.yml`'s job, and both asset workflows' `attach-to-release` jobs, name
`environment: release`. GitHub creates that environment on first use **with no
protection rules at all**, and the rules cannot be declared from a workflow
file — naming it is only how there comes to be something to attach them to.
Under **Settings → Environments → release**:

- add **required reviewers** (this applies to the automatic release path too —
  that is the point, not a side effect);
- set **Deployment branches and tags** to *Selected branches* → `main`.

The deployment-branch rule is what stops the last H-01 path that a file cannot
close: a principal who can push a branch can still edit a workflow on it and
dispatch that revision, but a job naming a protected environment will not start
from a ref the rule excludes.

**3. Configure MSI signing, or accept releases with no MSI.**

`.github/workflows/agent-msi.yml` refuses to attach an unsigned package to a
release (audit M-07). Set the repository secrets `MSI_SIGNING_PFX_BASE64` and
`MSI_SIGNING_PFX_PASSWORD` and the repository variable `MSI_SIGNING_SUBJECT`
(the exact signer subject, as Windows prints it). Repository or organisation
secrets — not `release`-environment secrets: `release.yml` forwards these two to
the MSI workflow by name, and its build job names no environment. Until then, releases publish
**with no MSI asset** — which is the intended failure, not a regression: the
package installs a SYSTEM-level scheduled task, and a checksum from the same
release authenticates nobody. Then set `EXSIEM_MSI_EXPECTED_SIGNER` on each
server so the fetch refuses anything else (`docs/CONFIGURATION.md`).
