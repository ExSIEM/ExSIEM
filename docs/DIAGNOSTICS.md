# Diagnostics — recording what happened to an ExSIEM system

Three commands. Use the first when you hit a problem, the second when someone
needs to look at it with you, and the third to have a history worth reading when
the next problem is intermittent.

```bash
npm run issue:report     # what is wrong right now → one uploadable .md
npm run logs:collect     # all the evidence        → one uploadable .tar.gz
npm run health:watch     # record state changes as they happen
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

## `npm run logs:collect` — all the evidence

Produces a single `.tar.gz` containing the actual log files, trimmed to a time
window and redacted.

```bash
npm run logs:collect
npm run logs:collect -- --hours=2                 # narrow the window (default 24)
npm run logs:collect -- --note="what I was doing"
npm run logs:collect -- --max-file-mb=100         # keep more of each file
npm run logs:collect -- --raw                     # NO redaction, local use only
```

```
✓ Log bundle written
    /var/log/exsiem/exsiem-logs-2026-08-07T23-55-02Z.tar.gz  (2.1MB)
```

Inside:

```
00-ISSUE-REPORT.md     a freshly generated issue report — read this first
00-MANIFEST.txt        every file: original size, bytes kept, lines dropped, why
exsiem/                ExSIEM.log, ExSIEM.error, audit/security/performance streams
postgres/              the PostgreSQL server log
redis/                 the Redis log
clickhouse/            the ClickHouse log
system/                syslog, messages, kern.log
```

**It is bounded on purpose.** A 1.4 GB log directory becomes a ~2 MB archive:
each file is capped at the last 25 MB, the archive at 200 MB, and only lines
inside the window are kept. Nothing is dropped silently — `00-MANIFEST.txt`
records every truncation with the original size, so you always know what you
are *not* looking at:

```
file                                    original      kept  lines   dropped(old)  note
exsiem/ExSIEM-2026-08-07.log              38.6MB     5.0MB  12043           8891  only the last 5MB of the file was read
postgres/postgresql-16-main.log            0.4MB     0.2MB    891            140  PostgreSQL server log
```

Files are collected newest-first, so if the cap is hit the most recent evidence
is what survives.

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
| `/var/log/exsiem/ExSIEM-health.jsonl` | Every raw health snapshot (self-rotating) |
| `/var/log/exsiem/exsiem-issue-*.md` | Generated issue reports |
| `/var/log/exsiem/exsiem-logs-*.tar.gz` | Generated log bundles |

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
   `AIza…`, `SG.…`, PEM private key bodies, and bare 40+ character hex or
   base64 blobs.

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

- `tests/service-health-recorder.test.ts` — 131 assertions. One scenario per
  real incident (postgres restart, container restart, CPU change, worker loss,
  log-dir failure), plus edge-triggering, counter resets across a restart, and
  50 healthy samples that must produce **zero** events.
- `tests/exsiem-issue-report.test.ts` — 201 assertions. Every real
  secret-bearing variable in the codebase is planted with a marker, a full
  report is generated, and the marker must not appear anywhere in it. Also
  asserts the *other* direction: SHAs, UUIDs, IPs and paths must survive.

Both gates are mutation-tested. Disabling the shape layer fails 28 assertions,
disabling the name layer fails 63, and dropping key-masking in `redactDeep`
fails 4.
