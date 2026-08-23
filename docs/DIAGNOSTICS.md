# Diagnostics — recording what happened to an ExSIEM system

**Hit a problem? Run this and send the file.**

```bash
./logs_collect --note="alerts stopped after the upgrade"
```

```
✓ Support bundle written
    /home/ubuntu/Downloads/exsiem-support-104af3d4-2026-08-08T00-14-52Z.tar.gz  (1.5MB)

  ExSIEM 2.840.0 · 29 logs · 46 diagnostics · full inventory
  Redacted by name and by shape. Safe to upload.
```

It lands in your **Downloads** directory, because the next thing that happens to
it is that someone picks it up and sends it. Run it under `sudo` and it still
goes to *your* Downloads rather than root's, chowned back to you, so it is ready
to `scp` off the box.

That one file carries everything needed to diagnose any part of the platform:
the version and build, every dependency, the full configuration shape, the
PostgreSQL inventory, every log on the box, and the state of every service. It
is redacted, so it can travel from a client to their MSSP to whoever maintains
the platform without leaking credentials.

The other two commands:

```bash
npm run issue:report     # just the summary → one .md, no logs attached
npm run health:watch     # record state changes as they happen, over time
```

On an **endpoint agent** rather than the platform, run this from the agent's
install directory instead — same bundle format, `component: "agent"`:

```bash
node exsiem-agent-collect.js --note="agent stopped reporting"
```

---

## Why this exists

During a long hardening session on a development container, all of the following
happened and **none of it was written down anywhere**:

- PostgreSQL died unprompted at least three separate times
- the container itself restarted mid-run
- the host silently went from 8 CPUs to 4
- `/var/log/exsiem` grew to 1.4 GB, with a single 481 MB file and seven
  zero-byte `.gz` archives — rotation "succeeding" while discarding history

Every one of those changes how the system behaves. Every one was invisible after
the fact. Test output said `13 passed, 1 failed` and there was no way to answer
the only question that mattered: *was the database even alive when that ran?*

These tools answer that question.

---

## `npm run issue:report` — what is wrong

Produces a single Markdown file describing the state of the system.

```bash
npm run issue:report
npm run issue:report -- --note="alerts stopped appearing after the upgrade"
npm run issue:report -- --hours=24        # widen the log window (default 6)
npm run issue:report -- --out=./issue.md  # somewhere other than /var/log
```

```
✓ Issue report written
    /var/log/exsiem/exsiem-issue-2026-08-07T23-40-11Z.md  (47KB)
```

The report contains, in this order:

| Section | What it answers |
| --- | --- |
| Summary | What is broken right now, most severe first |
| Service state | postgres, redis, clickhouse, the app, the host, the log dir |
| Build and platform | Version, git commit, whether the tree is dirty, node, OS |
| Errors | Every error in the window, **duplicates collapsed with counts** |
| Service health record | Restarts, CPU changes, resource pressure over time |
| PostgreSQL server log | The `FATAL`/`PANIC`/OOM lines from postgres's own log |
| Log inventory | Every log file and its size |
| Configuration | What is set — secret values withheld, everything else shown |
| Raw snapshot | The complete probe output the report was built from |

Duplicate collapsing matters more than it sounds: a crash loop writes the same
stack thousands of times, and the one line that differs is the one you need.
Messages that differ only by an id or a count are grouped, counted, and shown
once with first/last-seen timestamps.

---

## `./logs_collect` — the support bundle

```bash
./logs_collect                            # everything, last 24h
./logs_collect -a                         # EVERYTHING: all history, no caps
./logs_collect --note="what went wrong"   # describe the problem
./logs_collect --hours=2                  # narrow the window (default 24)
./logs_collect --max-file-mb=100          # keep more of each log file
./logs_collect --no-commands              # logs only, skip diagnostics
./logs_collect --raw                      # NO redaction, local use only
./logs_collect --help                     # all options
```

### Where the bundle is written

| | |
| --- | --- |
| Default | `~/Downloads` — the invoking user's, resolved from `$XDG_DOWNLOAD_DIR` or `~/.config/user-dirs.dirs` if the desktop moved or localised it (`~/Téléchargements`) |
| Under `sudo` | `$SUDO_USER`'s Downloads, **not** root's, and the finished file is chowned back to them |
| `EXSIEM_SUPPORT_DIR=/srv/bundles` | A different default, for a fleet that collects bundles somewhere central |
| `--out=/tmp/bundle.tar.gz` | This one bundle, this one path |
| No usable home | Falls back to the log directory (`/var/log/exsiem`, or `./logs`) and says on stdout why |

The destination is printed **before** collection starts, not only after, because
on a box with a full or missing home that is something to know before spending a
few minutes building an archive.

Bundles used to land in `/var/log/exsiem`: root-owned, not a directory anyone
browses, and — since log discovery walks `/var/log` — every bundle was swept
into the next one.

### `-a` — the complete archive

Default mode is tuned for **sending**: a time window and caps keep the bundle
uploadable. `-a` is tuned for **keeping**: it takes the limits off.

| | default | `-a` |
| --- | --- | --- |
| Time window | last 24h | all history |
| Per-file cap | last 25 MB | whole file |
| Archive cap | 200 MB | effectively none |
| Rotated `.1`, `.2`, `.old` | skipped | **included** |
| Compressed `.gz` archives | skipped | **decompressed and redacted** |
| Binary logs (`wtmp`, `btmp`) | skipped | **rendered via `last` / `lastb`** |
| journald | the window | **every retained boot**, plus the full journal |
| Container logs | state only | **full logs and `inspect` per container** |
| Directory depth | 4 | 8 |
| Command timeout / output | 15 s / 512 KB | 120 s / 32 MB |
| Extra commands | — | **+18** (full pg config, `pg_hba`, Redis `CONFIG GET`, dependency tree, all processes, all open fds, installed packages, full sysctl) |

Explicit flags still win, so `-a --max-total-mb=500` means "everything, but stop
at 500 MB".

Two deliberate choices:

**Compressed archives are decompressed, not copied.** Passing a `.gz` through
untouched would put *unredacted* history straight into the bundle. They are
inflated so the same redaction applies as to everything else. Gzip is detected
by **magic bytes, not the extension** — this system produced seven zero-byte
`.gz` files that aren't gzip at all.

**Redaction stays on.** `-a` is a completeness flag, not a safety flag. Making
it silently disable redaction would be a trap, since a `-a` bundle is exactly
the kind you might later decide to share. Add `--raw` if you specifically want
that, and the manifest will say so loudly.

Expect it to take minutes and produce a much larger file. Ctrl-C is safe.

### Compression

Bundles are compressed with **xz** by default, chosen by measurement rather than
habit. On a 95 MB tar built from four real ExSIEM logs — the realistic case,
where rotated generations of the same log let a large dictionary find cross-file
matches:

| | size | ratio | time |
| --- | --- | --- | --- |
| `gzip -6` | 3.56 MB | 26.8× | 0.8 s |
| **`xz -6 -T0`** *(default)* | **0.77 MB** | **123.7×** | **4.0 s** |
| `xz -9e -T0` (`--compress=max`) | 0.72 MB | 133.0× | 53.7 s |

`xz -6 -T0` is **4.6× smaller than gzip and faster than single-threaded xz**.
`-9e` buys a further 7% for 12× the time, so it is opt-in.

On a real `-a` bundle from this container, the whole pipeline delivers:

```
compressing (xz) ✓ 1370.1MB → 7.7MB (177.0x) in 24.2s
```

**1.37 GB of collected logs into a 7.7 MB file** — down from 32.6 MB under gzip
for byte-identical content.

Memory matters as much as speed here: `xz -6` needs ~10 MB per thread to
compress and ~2 MB to decompress, while `-9e` needs ~674 MB to compress and
**65 MB to decompress**. Defaulting to `-9e` would risk producing a bundle the
recipient cannot open on a small box — which defeats the point.

```bash
./logs_collect --compress=max     # smallest possible (xz -9e, slow)
./logs_collect --compress=fast    # fastest (gzip, ~4.6x larger)
```

The compressor is chosen from what is actually installed —
`xz` → `zstd` → `bzip2` → `gzip` — and the file extension always matches the
bytes. `gzip` is the floor and exists anywhere `tar` does, so a bundle can
always be produced. If `--out` names a known extension (`.tar.gz`, `.tar.xz`,
…) that choice is honoured instead, since the caller knows what the recipient
can open.

The console output, `00-README.txt` and `00-BUNDLE.json` all state the exact
extract command, so whoever receives the file does not need to know what `.xz`
is.

Also available as `npm run logs:collect --`. The `./logs_collect` script needs no
npm, which matters — the times you need a bundle are the times the rest of the
installation is not working.

### What's inside

```
00-README.txt          what this bundle is and how to read it
00-BUNDLE.json         machine-readable, schema-versioned: full inventory + index
00-ISSUE-REPORT.md     what is wrong right now, most severe first
00-MANIFEST.txt        every file: original size, bytes kept, lines dropped, why
inventory/             version, git build, node, every dependency, deployment mode
database/              PostgreSQL: settings, activity, locks, sizes, migrations
diagnostics/           46 read-only commands across 7 groups
logs/                  every log found under /var/log, grouped by service
```

| Section | Answers |
| --- | --- |
| `inventory/platform.json` | What version is this, built from what commit, with which dependencies actually installed, running in which mode |
| `database/` | Settings, connection pressure, blocking chains, table sizes, bloat, unused indexes, sequential scans on big tables, applied migrations, audit-chain state |
| `diagnostics/system/` | OS, kernel, CPU, memory, disk **and inodes**, mounts, PSI pressure, ulimits, sysctls, dmesg, cgroup limits (v1 and v2), whether this is bare metal, a VM, a container or Kubernetes |
| `diagnostics/runtime/` | Process tree, node processes with arguments, open file descriptors per process, listening ports, socket states, DNS, firewall |
| `diagnostics/services/` | systemd units and failures, timers, boot history, core dumps, Docker/Podman/Kubernetes state and events, cron, logrotate config **and state** |
| `diagnostics/journal/` | journald: all errors, ExSIEM's units, dependency units, kernel warnings — each explicitly bounded |
| `diagnostics/postgres`, `redis`, `nginx` | Versions, effective configs, Redis INFO and SLOWLOG, the effective nginx config |

### Exhaustive by discovery

`/var/log` is **walked recursively**, not enumerated from a list. The log you
need is always the one that wasn't on the list — a vendor agent, a sidecar,
something installed last month. Files are grouped by their directory, so a
service nobody anticipated still lands in `logs/<its-name>/`.

Compressed archives, rotated `.1` files, binaries (`wtmp`, `btmp`) and symlinks
are skipped — symlinks matter because `ExSIEM.log` is itself one, and following
it would double-count the file it points at.

Logs outside `/var/log` are picked up too: the `./logs` fallback directory (used
whenever `/var/log` wasn't writable — easy to forget and often where the answer
is), Node crash reports, npm debug logs, and any `EXSIEM_*_DIR`/`_PATH` location.
Variables whose names contain `KEY`, `SECRET` or `CERT` are never read.

### Bounded on purpose

A 1.4 GB log directory becomes a ~1.5 MB archive. Each file is capped at its
last 25 MB, each command at 15 s and 512 KB, and the archive at 200 MB —
newest-first, so if the cap is reached the most recent evidence survives.

**Nothing is dropped silently.** `00-MANIFEST.txt` records every truncation,
skip, unreadable file and failed command, with the original size:

```
file                                            original      kept  lines  dropped(old)  note
logs/exsiem/ExSIEM-2026-08-07.log                 38.6MB     3.0MB   9421          8891  only the last 3MB read
logs/postgresql/postgresql-16-main.log             442KB     201KB    891           140  discovered under /var/log
```

### Every command is read-only

The bundle runs 46 shell commands on a system that is already having a bad day.
Every one of them is read-only and self-terminating, and that is asserted
mechanically in `tests/support-bundle.test.ts` against the registry — a
destructive command fails the test suite rather than shipping. The same gate
covers the 16 SQL queries: each must be a `SELECT`, and none may contain
`INSERT`/`UPDATE`/`DELETE`/`DROP`/`ALTER`/`CREATE`.

Row counts use `pg_class.reltuples` estimates, never `count(*)` — a count over
`security_events` on a real deployment can run for minutes and would time out
the bundle on exactly the busiest systems, which are the ones most likely to
need one.

### The bundle format

`00-BUNDLE.json` carries `schemaVersion` and a `component` field
(`"platform"` here). Bundles outlive the code that produced them, so a reader
written next year can still tell what it is looking at — and endpoint agents can
emit the same format to be read by the same tooling.

Each bundle also carries a `deploymentId`: a stable 12-character hash that lets
multiple bundles from the same installation be correlated, without the hostname
itself travelling. The hostname is only ever included as a hash.

---

## `node exsiem-agent-collect.js` — the endpoint agent

Run **on the endpoint**, from the agent's install directory:

```bash
node exsiem-agent-collect.js --note="agent stopped reporting after cert rotation"
```

```
ExSIEM agent support bundle
  agent 1.29.6 · id ed65338ac57e · linux/x64

  config         ✓ 11 settings shown, 3 withheld
  spool          ✓ 3 file(s), 0.0MB  ! backlogged 6h — the agent cannot deliver
  connectivity   ✗ DNS FAILED (ENOTFOUND)
  diagnostics    ✓ 15 commands

✓ Agent support bundle written  (6KB)
  ! 3 problem(s) detected — see 00-README.txt
```

Same schema-versioned format as the platform bundle, with `component: "agent"`,
so one reader handles both. `00-README.txt` opens with **what looks wrong**,
diagnosed at collection time.

### What it answers

| | |
| --- | --- |
| **Spool backlog** | The most useful agent signal. A deep, *old* spool means the agent is alive and collecting but **cannot deliver** — a completely different problem from a dead agent, and the two look identical from the server side. |
| **Connectivity** | DNS, TCP and HTTP tested *separately*, because "stopped reporting" is nearly always exactly one of them and testing them together tells you nothing. |
| **Config** | Which of the ~30 features are enabled, and whether `agent-config.json` even parses. |
| **Upgrade state** | A staging directory left behind without a marker means a self-update failed part-way — which explains an agent stuck on an old version. |
| **Baselines** | Whether FIM/rootcheck/registry have actually baselined anything (entry counts, not contents). |
| **Platform** | Per-OS diagnostics for Windows, Linux, macOS and AIX — service state, event log or journal, ports, firewall, auditd rules, SELinux/AppArmor. |

### Zero dependencies, by necessity

The agent ships to endpoints on its own, so this file imports **nothing** — not
the server repo, not npm, not the other agent modules. It writes its own tar
archive rather than shelling out to `tar`, which isn't reliably present on
Windows.

That forces the redaction rules to be **duplicated** from
`tools/exsiem-issue-report.mjs`. Two copies of a security control is the single
biggest liability in this design — the copy that drifts is the one running on
ten thousand endpoints. So `tests/agent-bundle.test.ts` runs both
implementations over a shared 46-case corpus and requires they agree character
for character. Adding a rule to one and not the other fails the build.

### Safe to send

`agent-config.json` holds the API key. It is **parsed and filtered key by key
against an allowlist**, never copied — so an option added in a future release is
withheld by default rather than published by default:

```
shown:    agentName, url (credentials stripped), interval, fimEnabled, tags, …
withheld: apiKey (set, 29 chars)
          clientKeyPassword (set, 19 chars)
          someNewFutureOption (present, not on the safe list)
```

`agent-client-key.pem` is **never opened** — only its presence and modification
time are reported. FIM baselines report entry *counts*, not the filesystem
layout of a customer's server. The hostname travels only as a hash.

---

## `npm run health:watch` — the history

The other two commands describe the system *now*. This one records how it got
there, which is the only way to catch something intermittent.

```bash
npm run health:watch                  # sample every 10s until interrupted
npm run health:watch -- --interval=30 --duration=3600
npm run health:once                   # one sample, human summary, exit
npm run health:report                 # read the record back
```

It writes **transitions, not samples**. A recorder that logs "postgres is up"
every ten seconds produces a file nobody reads, so it stays silent while things
are steady and writes when something changes:

| Event | Level | Means |
| --- | --- | --- |
| `postgres_restarted` | error | `postmaster_start_time` moved — a different database process |
| `postgres_down` / `_recovered` | error / info | Reachability flipped |
| `postgres_not_queryable` | error | Accepts connections, will not answer a query |
| `postgres_connections_high` | warn | Crossed 80% of `max_connections` |
| `postgres_deadlock` | error | `pg_stat_database.deadlocks` rose |
| `postgres_log_fatal` | error | A `FATAL`/`PANIC`/OOM line in postgres's own log |
| `redis_restarted` / `redis_evictions` | error / warn | Uptime went backwards; keys being evicted |
| `exsiem_workers_lost` | warn / error | Cluster workers disappeared |
| `exsiem_not_serving` | error | Listening, but `/api/health` is not OK |
| `host_restarted` | error | Boot id changed, or uptime went backwards |
| `cpu_count_changed` | warn | The box was resized — timing results are no longer comparable |
| `oom_kill` | error | The kernel killed a process for memory |
| `memory_low` / `disk_low` / `load_high` | warn | Resource pressure |
| `log_file_large` / `log_archive_empty` | warn | Rotation is failing or losing history |

Warnings are **edge-triggered**: crossing a threshold fires once, not on every
sample it stays above. Coming back down is recorded as a recovery, and
re-crossing fires again — so a flapping service does not report its first
incident and then go silent.

Counter deltas are computed defensively: a service restart zeroes its counters,
and that must not read as a huge negative delta or, worse, as a fake spike.

### Running it continuously

```bash
# systemd
[Unit]
Description=ExSIEM service health recorder
After=network.target

[Service]
ExecStart=/usr/bin/node /opt/exsiem/tools/service-health-recorder.mjs --interval=15
EnvironmentFile=/etc/exsiem/exsiem.env
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

It imports nothing from `server/`, needs no build step and no database
connection to start — deliberately, because it has to keep recording when the
server is the thing that died.

---

## Where everything is written

All under `/var/log`, falling back to `./logs` if `/var/log/exsiem` is not
writable — matching `server/logger.ts` exactly, so the recorder never writes
somewhere the application does not.

| Path | Contents |
| --- | --- |
| `/var/log/exsiem/ExSIEM.log` | Application logs **and** every health event |
| `/var/log/exsiem/ExSIEM.error` | Error-level only, from both |
| `/var/log/exsiem/ExSIEM-<date>-w<N>.log` | Per-worker files in a **clustered** deployment (see below) |
| `/var/log/exsiem/ExSIEM-health.jsonl` | Every raw health snapshot (self-rotating) |
| `/var/log/exsiem/exsiem-issue-*.md` | Generated issue reports |
| `~/Downloads/exsiem-support-*.tar.gz` | Generated support bundles (**not** under `/var/log` — see [Where the bundle is written](#where-the-bundle-is-written)) |

### Why clustered deployments write one file per worker

`winston-daily-rotate-file` tracks the current file size in a **process-local**
counter and rotates when *that* counter passes `maxSize` — not when the file on
disk does. Every ExSIEM worker imports `server/logger.ts`, so when they all wrote
one filename, each rotated on its own share. Measured with 8 writers against a
1 MB cap:

```
run 1: 7.64MB written, 7.64MB kept, biggest file 4.77MB
run 2: 7.64MB written, 2.73MB kept — 64.3% LOST
run 3: 7.64MB written, 7.64MB kept, biggest file 7.64MB
```

The loss comes from concurrent `X.log → X.log.1` renames clobbering each other.
The same fingerprint was sitting in this repository's own `/var/log/exsiem`: a
**398 MB** `ExSIEM-error` log against `maxSize: '50m'` — 7.96×, against a default
worker cap of 8 — plus seven zero-byte `.gz` archives from racing compressions.

Each worker now writes its own file, keyed on `WORKER_INDEX` (the stable slot
`server/cluster.ts` assigns at fork — deliberately *not* `cluster.worker.id`,
which changes on every respawn and would leak a fresh log file per crash). After
the fix, all three runs: **0% lost, biggest file 0.95 MB.**

A process without `WORKER_INDEX` — standalone, or the primary — keeps the
original filenames, so single-process deployments are unchanged, and only that
process maintains the `ExSIEM.log` / `ExSIEM.error` symlinks.

`npm run issue:report` reads the whole **stream** (`ExSIEM-error-*.log`) rather
than following the symlink, so every worker's errors still surface.

Health events share `ExSIEM.log` on purpose: when the app dies you want its last
words and the machine's condition interleaved in one file, ordered by time, not
in two files you have to merge by hand at 3am. They are written in winston's
exact format (`{"timestamp":"YYYY-MM-DD HH:mm:ss.SSS","level":…}`), tagged
`"recorder":"service-health-recorder"` and namespaced `"service":"health:postgres"`
so they can be filtered in or out and can never collide with an application
service name.

---

## Redaction — these files are built to leave the machine

The report and the bundle are meant to be uploaded. This codebase reads ~380
environment variables and dozens carry secrets, so redaction is not a filter
applied at the end — it runs on every string that enters either document,
through **two independent layers**:

1. **By name.** A variable whose name matches `SECRET|PASSWORD|TOKEN|API_KEY|
   PRIVATE_KEY|CREDENTIAL|_CERT|SALT|SESSION|LICENSE|…` never has its value
   read. The report shows `FIELD_ENCRYPTION_KEY — set (64 chars)`; the length is
   diagnostic and the value never leaves.

2. **By shape.** Every surviving string is still scanned for things that *look*
   like credentials: `user:pass@host` in URLs, `Authorization:` headers, Bearer
   and Basic tokens, JWTs, `sk-…`, `ghp_…`, `github_pat_…`, `AKIA…`, `xox…-`,
   `AIza…`, `SG.…`, PEM private key bodies, and bare 32+ character hex or
   base64 blobs.

   Layer 1's knowledge is also applied to free text: any `NAME=value` where the
   name is secret-bearing is masked, as are `--password=`/`--token` style
   arguments. This was **found by a real leak**, not anticipated — generating a
   bundle with planted secrets and grepping every byte of it showed that
   `ps auxww` captures full command lines, so a process started as
   `LDAP_BIND_PASSWORD=hunter2 node dist/index.js` put the password in the
   process table and from there into the bundle. No shape rule can catch that:
   `hunter2` doesn't look like anything.

Layer 2 exists because layer 1 cannot know about the secret someone adds next
week. Neither is trusted alone.

Diagnostic value is kept wherever it is safe to keep it. A database URL is
reported as `postgresql://exsiem:***@127.0.0.1:5432/exsiem`, because the host,
port, user and database name are exactly what you need to see and the password
is the only part that must not travel. Git SHAs, UUIDs, tenant ids, IPs, ports,
file paths, versions and stack frames are deliberately left intact — redaction
that hides everything is as useless as redaction that hides nothing.

`--raw` disables redaction for local-only use. The manifest records loudly that
it was disabled, and such an archive should not be uploaded.

---

## Tests

```bash
npm run test:health
```

3,735 assertions across four suites:

- `tests/service-health-recorder.test.ts` — **131**. One scenario per real
  incident (postgres restart, container restart, CPU change, worker loss,
  log-dir failure), plus edge-triggering, counter resets across a restart, and
  50 healthy samples that must produce **zero** events.
- `tests/exsiem-issue-report.test.ts` — **218**. Every real secret-bearing
  variable in the codebase is planted with a marker, a full report is generated,
  and the marker must not appear anywhere in it. Also asserts the *other*
  direction: SHAs, UUIDs, tenant ids, IPs, paths and operational config like
  `NODE_ENV=production` must survive.
- `tests/support-bundle.test.ts` — **2,926**. Every command in the registry is
  checked against 20 destructive patterns; every SQL query must be a `SELECT`
  and must not contain a mutating keyword. Plus log discovery (finds a service
  nobody listed, skips binaries/archives/symlinks, honours depth and file caps),
  command bounding (a hang is killed, oversized output is capped **and
  declared**, a non-zero exit keeps its output), and inventory shape.

- `tests/agent-bundle.test.ts` — **460**. Its centrepiece is the anti-drift gate:
  both redaction implementations run over a shared 46-case corpus and must agree
  character for character. Plus the config allowlist, the never-opened private
  key, spool-backlog detection, and a hand-written tar validated by having the
  system `tar` read it back.

All four are registered in `.github/workflows/ci.yml` — coverage CI does not run
is not coverage, and the security gate enforces that for the agent family.

The redaction gates are mutation-tested. Disabling the shape layer fails 28
assertions, disabling the name layer fails 63, and dropping key-masking in
`redactDeep` fails 4. Removing the `NAME=value` rule from the agent's copy alone
fails the anti-drift gate with the exact inputs that diverged.

Beyond the unit tests, the end-to-end check that actually found the process-table
leak: plant a marker in every dangerous variable, generate a real bundle, and
grep every byte of the extracted archive for it.
