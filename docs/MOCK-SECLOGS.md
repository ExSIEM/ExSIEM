# `mock_seclogs` — EPS-adjustable mock security-log service

**Complete reference.** For the one-screen version, run `./mock_seclogs -h`.

A load, soak and chaos generator that speaks plain syslog (UDP or TCP) at any
rate from **1 EPS to as fast as the host can push**, against a standalone ExSIEM
or a set of collector nodes. It runs as a service until stopped or for a
duration you set, draws its events from the whole parser library, and can
corrupt a configurable share of them on purpose.

```bash
./mock_seclogs -h                                   # every setting, with defaults
./mock_seclogs --host 10.0.0.10                     # 100 EPS until Ctrl-C
./mock_seclogs --2h --eps 50000 --proto tcp --workers 4
./mock_seclogs --eps 2000 --malformed-rate 0.2      # parser robustness testing
./mock_seclogs --sample 20                          # see what it emits, send nothing
```

| | |
|---|---|
| **Command** | `./mock_seclogs` (repo root) |
| **Engine** | `tools/mock-seclog-firehose.mjs` |
| **Templates** | `tools/lib/mock-seclog-templates.mjs` |
| **Tests** | `tests/mock-seclog-firehose.test.ts` — 101 assertions |
| **Requires** | Node.js 20+ (the installer puts Node 22 on every ExSIEM host) |
| **Depends on** | nothing outside the repo — no npm install, no build step |

---

## Table of contents

1. [When to use it](#1-when-to-use-it)
2. [Targets and transport](#2-targets-and-transport)
3. [Rate control](#3-rate-control)
4. [Duration and running as a service](#4-duration-and-running-as-a-service)
5. [What it sends](#5-what-it-sends)
6. [Malformed events](#6-malformed-events)
7. [Output and telemetry](#7-output-and-telemetry)
8. [Performance and tuning](#8-performance-and-tuning)
9. [Playbooks](#9-playbooks)
10. [Troubleshooting](#10-troubleshooting)
11. [How it works](#11-how-it-works)
12. [Verification](#12-verification)
13. [Safety](#13-safety)
14. [Full option reference](#14-full-option-reference)

---

## 1. When to use it

ExSIEM ships two generators. They answer different questions.

| | `generate_seclogs` | `mock_seclogs` |
|---|---|---|
| Question | *"Do detections fire?"* | *"What breaks under volume or bad input?"* |
| Shape | A coherent company — real products, each in its own log format — with multi-stage attack campaigns that fire rules and playbooks | An unapologetic firehose |
| Rate | 20 EPS default, capped at 100 (`--force-eps` to override) | 100 EPS default, no ceiling |
| Content | Hand-modelled campaigns; seeds IOCs through the API | 3,154 corpus vendor lines + 80 built-in templates |
| Malformed input | none | 17 selectable corruption kinds at any rate |
| Processes | 1 | 1 per 20k EPS (`--workers`) |
| Log sources | One per simulated device (34), each from its own loopback address when run on the ExSIEM host; registered by name with API credentials | Whatever addresses it sends from (`--host`, `--workers`) |

Use `generate_seclogs` for a demo or a detection soak. Use `mock_seclogs` for
capacity, backpressure, parser robustness and ingest-path chaos.

---

## 2. Targets and transport

### Ports

The default is **5514** — the port ExSIEM itself binds (`SYSLOG_PORT`) — so a
stock standalone install needs no `--port` at all. Use `--port 514` for a
collector or relay on the well-known syslog port.

```bash
./mock_seclogs --host 10.0.0.10 --check              # preflight, then exit
./mock_seclogs --host 10.0.0.10                      # ExSIEM's own 5514
./mock_seclogs --host 10.0.0.21 --port 514           # a collector on 514
```

`$EXSIEM_SYSLOG_HOST` and `$EXSIEM_SYSLOG_PORT` set the defaults if you would
rather not repeat them.

### Preflight

`--check` connects (TCP) or sends a probe and waits for ICMP (UDP), prints one
line per target and exits non-zero if any target is unreachable. It is worth one
second before a multi-day run, because **a wrong UDP port sends perfectly and
lands nowhere** — the datagrams leave, nothing tells you they went into a void.

### Multiple collectors

```bash
./mock_seclogs --host 10.0.0.21,10.0.0.22,10.0.0.23 --eps 30000     # round-robin
./mock_seclogs --target 10.0.0.21:514 --target 10.0.0.22:5514 --balance random
```

`--host` with a comma list shares one port; `--target host:port` is repeatable
and lets each collector have its own. `--balance rr` (default) alternates
strictly; `--balance random` picks per event.

### Transport details

| Flag | Applies to | Meaning |
|------|-----------|---------|
| `--proto udp\|tcp` | both | Default `udp`. |
| `--connections <n>` | TCP | Sockets per worker per target (default 1). |
| `--framing lf\|octet` | TCP | Newline-delimited, or RFC 6587 octet-counted. |
| `--mtu <bytes>` | UDP | Payload ceiling, default 1472. Longer events are truncated and counted as `mtu-clipped`. `0` disables. |

TCP coalesces a whole tick's events into one `write()`, so the syscall cost per
event stays flat as the rate climbs. UDP uses a connected socket per target,
which skips per-send address resolution and surfaces ICMP port-unreachable as a
real error — the only way UDP ever admits nothing is listening.

---

## 3. Rate control

```bash
--eps 25                 # low
--eps 250000             # super high (auto-scales to multiple worker processes)
--max-rate               # unpaced: as fast as the host allows
--workers 6              # explicit process count
```

Pacing is a **token bucket on a 20 ms tick** (`--tick-ms`): each tick adds
`eps × elapsed` credits and sends whole events. A tick that runs late is repaid
on the next one, so the average holds — and the backlog is capped at one
second's worth, so a stall can never discharge as one enormous burst.

### Rate profiles

| Profile | Shape | Options |
|---------|-------|---------|
| `constant` | flat `--eps` | — |
| `ramp` | `--eps` → `--ramp-to`, linear | `--ramp-time` (default: the whole run) |
| `step` | staircase to `--ramp-to` | `--steps` (default 5) |
| `sine` | oscillates between `--wave-min`×eps and eps | `--wave-period` (default 300s) |
| `burst` | baseline `--eps` with periodic spikes | `--burst-every` (60s), `--burst-for` (5s), `--burst-mult` (10) |

`--jitter 0.15` adds ±15% wobble on top of any profile.

```bash
# Find the knee: 100 → 100k over ten minutes
./mock_seclogs --duration 10m --profile ramp --eps 100 --ramp-to 100000

# A working day's shape, compressed: 5k baseline, 50k spikes every 5 minutes
./mock_seclogs --forever --eps 5000 --profile burst --burst-every 5m --burst-for 30s
```

### Workers

`--workers auto` (default) starts one sender process per 20k EPS, capped at the
CPU count; `--max-rate` uses `min(cpus-1, 4)`. Each worker gets its own sockets,
its own seed and `eps / workers`. The parent aggregates counters over IPC and
prints one summary.

---

## 4. Duration and running as a service

Default is **forever** — until `SIGINT`/`SIGTERM` (Ctrl-C, `systemctl stop`,
`docker stop`), then it prints a summary. Or bound it:

```bash
--30s  --45m  --2h  --7d  --1w        # shorthand: --<number><unit>
--duration 90m                        # explicit (s/m/h/d/w, or bare seconds)
--max-events 1000000                  # stop at a count instead of a clock
```

A second Ctrl-C exits immediately without the summary.

### systemd

The tool writes its own unit, with the options you gave it baked in:

```bash
./mock_seclogs --eps 5000 --host 10.0.0.10 --forever --print-systemd \
  > /etc/systemd/system/mock-seclogs.service
systemctl enable --now mock-seclogs
journalctl -fu mock-seclogs
```

The generated unit sets `Restart=always`, `Nice=5` (it is deliberately
CPU-hungry — keep it below the SIEM it feeds) and `KillSignal=SIGTERM` so the
summary is printed on stop.

For non-systemd hosts: `--pidfile /run/mock-seclogs.pid` (written at start,
removed on exit) and `--log-file <path>` (appends everything the console shows).

---

## 5. What it sends

Every event is drawn at random from two pools:

1. **The fixture corpus** — 3,154 labelled vendor lines across 47 files in
   `tests/fixtures/parser-corpus`, covering the whole parser library. Every line
   is re-timestamped and re-addressed before sending, so no two events are
   identical and none arrive with a stale date.
2. **80 built-in templates** that render fresh vendor lines from scratch, so the
   tool still works with no corpus present (`--no-corpus` forces this, and the
   built-ins alone still parse at ~100%).

`--builtin-weight` (default 0.35) sets the share taken from the built-ins when
both pools are available.

**Measured with the real `parseLogLine()`: 100% of generated events reach a real
parser, spread across ~1,290 distinct parsers per 3,000 events.** That is what
"exercise the parser library at random" means here, and it is pinned by the test
suite rather than asserted.

### Coverage

27 family buckets across 8 wire formats:

```
misc 1254   cloud 287   firewall 197   identity 194   edr 166   container 111
vuln 98     ids 96      email 96       saas 82        network 80  database 71
web 60      proxy 54    endpoint 54    ot 48          infra 47    auth 43
waf 40      siem 34     vpn 29         dlp 29         intel 24    ai 16
dns 15      physical 8  app 1

kv 1645   json 1235   syslog 154   raw 115   csv 35   cef 24   tsv 19   leef 7
```

`misc` is the catch-all for niche vendors the keyword classifier does not
recognise — those events still parse; they just have no coarse bucket.

### Narrowing the stream

```bash
./mock_seclogs --list-families        # the 27 buckets, with counts
./mock_seclogs --list-formats         # syslog cef leef json kv csv tsv raw
./mock_seclogs --list-parsers         # every source, with its family and format

./mock_seclogs --families firewall,ids --eps 5000
./mock_seclogs --exclude-families misc
./mock_seclogs --formats json --eps 1000
./mock_seclogs --parsers fortigate,okta,crowdstrike
```

Filters compose. A filter set that matches nothing is an error, not a silent
empty stream.

### Mutation

`--mutate full` (default) rewrites timestamps, IPv4 addresses and personal
identities; `light` does timestamps only; `none` replays the fixture verbatim.

Mutation is deliberately conservative:

* **Timestamps** are rewritten to now *in whatever shape the vendor used* — ISO
  with or without milliseconds, BSD `Mmm dd HH:MM:SS`, `YYYY/MM/DD`, Apache CLF,
  Fortinet's split `date=`/`time=`, epoch seconds and epoch millis.
* **Addresses** map consistently within a line, so `src → dst` still reads as one
  flow; private stays private and public stays public.
* **External addresses always come from the RFC 5737 documentation ranges**
  (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`), so synthetic traffic can
  never be confused with — or attributed to — a real host.
* **Structural principals** (`root`, `Administrator`, `SYSTEM`, `krbtgt`) are
  never renamed: rules key on them by name, and renaming them changes what the
  event *means*.

`--hosts 25` and `--users 40` size the device and account pools. Larger pools
spread events across more grouping keys; smaller pools concentrate them, which is
what threshold rules need in order to fire.

### Known-bad indicators

`--attack-rate 0.05` (default) marks a share of events to carry indicators drawn
from a small, stable, seed-derived set of bad IPs, domains and hashes. The set is
deliberately small and **repeats** — correlation and threshold rules cannot fire
on an indicator that never recurs. `--attack-rate 0` sends clean traffic only;
`--attack-rate 1` makes every event carry one.

### Syslog framing

`--wrap auto` (default) adds a `<PRI>` header to text payloads and leaves JSON
alone, which is what a real collector sees. `always` frames everything (a line
that already carries a BSD/ISO header gets the PRI alone, never a second full
header); `never` frames nothing. `--wrap-rate 0..1` mixes the two paths.
`--facility` (13) and `--severity` (5) set the PRI.

Measured parser hit rate by mode: `auto` 100%, `always` 100%, `never` 98.9%.

### Multi-line fixtures

A few fixtures are genuinely multi-line (MySQL slow-query blocks, stack traces).
They are flattened to one event per line by default so the counters mean what
they say; `--keep-multiline` sends them as captured.

---

## 6. Malformed events

```bash
./mock_seclogs --eps 2000 --malformed-rate 0.2               # 20%, all kinds
./mock_seclogs --malformed-rate 1 --malformed-kinds truncate,invalid-utf8
./mock_seclogs --malformed-only --eps 500                    # nothing but damage
./mock_seclogs --list-malformed                              # what each kind does
```

Corruption is applied to the **finished wire bytes**, after syslog framing, so
the header itself is in scope.

| Kind | What it does |
|------|--------------|
| `truncate` | cuts the line off mid-field (lost datagram tail / MTU clip) |
| `overlong` | pads far past any sane line length (`--malformed-size`, default 12000) |
| `bad-pri` | `<999>`, `<abc>`, `<134` unterminated, `<>` |
| `bad-timestamp` | Feb 31, 99:99:99, `not-a-date`, epoch zero |
| `json-broken` | unterminated, trailing comma, unquoted key, bad escapes |
| `kv-broken` | empty values, doubled `=`, unquoted spaces |
| `csv-broken` | wrong field count — added, dropped, ragged |
| `huge-field` | one absurdly long field in an otherwise valid line |
| `null-bytes` | embedded NUL and C0 control characters |
| `invalid-utf8` | lone continuation bytes, truncated sequences, `0xFFFE` |
| `newline-injection` | embedded CR/LF, including a forged second syslog line |
| `empty` | empty or whitespace-only payload |
| `unicode-abuse` | RTL override, zero-width joiners, homoglyphs, astral emoji, BOM |
| `ansi-escapes` | terminal escape sequences in field values (log-viewer injection) |
| `dup-delims` | collapsed/duplicated `\|`, `^`, `,`, `=` |
| `header-only` | a syslog header with no message body |
| `binary-blob` | a wholly binary payload — not a log line at all |

Each kind is individually selectable so a failure can be isolated, and each is
pinned by a test that requires it to corrupt every sampled event and to be the
only kind that appears.

---

## 7. Output and telemetry

```
[mock_seclogs] 00:00:08  19,910 eps/20,000  sent 159,780  35.1 MB
[mock_seclogs] stopped — duration reached
[mock_seclogs]   ran for      00:00:08
[mock_seclogs]   events sent  159,780   (19,702 EPS average)
[mock_seclogs]   bytes sent   35.1 MB
```

| Counter | Meaning |
|---------|---------|
| `events sent` | the socket accepted these |
| `attempted` | shown when it exceeds `sent`; the difference is what the socket refused |
| `dropped` | local backpressure — the SIEM never saw these. Raise `--max-inflight` or lower `--eps` |
| `mtu-clipped` | events truncated to fit `--mtu` |
| `malformed` | events corrupted on purpose |
| `errors` | socket errors; `ECONNREFUSED` prints an explicit hint |
| `reconnects` | TCP peer restarted mid-run and the sender came back |

Everything human-facing goes to **stderr**, so `--dry-run`'s event stream on
stdout stays pipeable.

`--json-stats` emits one JSON object per interval plus a summary object:

```json
{"ts":"…","elapsed_sec":8,"eps":19910,"target_eps":20000,"attempted":159780,
 "sent":159780,"bytes":36848541,"malformed":0,"errors":0,"dropped":0,
 "truncated":0,"reconnects":0,"workers":1,"last_error":null}
{"ts":"…","summary":true,"elapsed_sec":8,"attempted":159780,"sent":159780,
 "bytes":36848541,"avg_eps":19702,"malformed":0,"errors":0,"dropped":0,
 "truncated":0,"reconnects":0,"workers":1,"reason":"duration reached"}
```

`--stats-interval 0` turns the periodic line off; `--quiet` silences the console
entirely (`--log-file` still records).

**By default the SIEM stores every event it accepts.** With
`LOG_GATE_REDUCTION=on` expect the stored count to be lower than the sent count:
that is the log gate cutting volume — dedup, noise filtering, per-source rate
limits — as it was asked to. `./watch_seclogs` shows what actually landed.

---

## 8. Performance and tuning

Measured on a 4-vCPU container against a local sink, generator and sink sharing
the same box:

| Scenario | Result |
|----------|--------|
| 40k EPS, 2 workers, UDP | **319,420 sent = 319,420 received** — zero loss end to end |
| 20k EPS, 1 worker, TCP | byte-exact, 159,780 = 159,780 |
| `--max-rate`, 1 worker | **297k EPS** |
| `--max-rate`, 3 workers | **716k EPS** |
| 6k EPS, 3 workers, 10% malformed | 29,932 sent = 29,932 received |

### The buffer pool

Above ~5,000 EPS the tool pre-renders a pool of finished buffers and cycles it,
rolling the whole pool over every `--pool-ttl` (default 20s) so timestamps stay
current. `--no-pool` renders every event fresh; `--pool <n>` sizes it explicitly;
`--pool auto` (default) is off below 5k EPS and sized to `--eps` above it, capped
at 50k.

`--pool-ttl` is honoured exactly — the fractional refresh is carried as debt
rather than rounded up, so a long TTL really does hold the pool still.

### Receiver-side loss

A single-threaded UDP receiver will lose datagrams long before this sender does.
If sent ≫ received:

* raise the receiver's socket buffer (`net.core.rmem_max`; ExSIEM's installer
  sets 64 MB and the listener asks for it),
* or use `--proto tcp` when you need exact accounting.

The sender's own counters never guess: `sent` is what the socket accepted,
`dropped` is what it refused locally.

### Co-location

The firehose competes with the SIEM for CPU. On a single-box test either run it
from another host, or accept that the measurement includes the generator. At
2,000 EPS the generator itself used ~5% of one core of four — small, but not
zero.

---

## 9. Playbooks

**Does a fresh install actually receive?**
```bash
./mock_seclogs --check && ./mock_seclogs --eps 50 --duration 30s
./watch_seclogs      # what landed
```

**Find the ingest knee.**
```bash
./mock_seclogs --duration 10m --profile ramp --eps 100 --ramp-to 100000 \
  --json-stats > ramp.jsonl
```
Plot `eps` against stored EPS from the SIEM side; the knee is where they diverge.

**Parser robustness.**
```bash
./mock_seclogs --eps 2000 --duration 30m --malformed-rate 0.25
```
Then check the SIEM stayed up, the gate counters moved, and no parser threw.

**One malformed kind at a time** (isolating a suspected crash):
```bash
for k in $(./mock_seclogs --list-malformed | awk 'NR>2{print $1}'); do
  echo "== $k"; ./mock_seclogs --malformed-only --malformed-kinds "$k" \
    --eps 200 --max-events 2000 --forever
done
```

**Multi-collector fan-out.**
```bash
./mock_seclogs --host 10.0.0.21,10.0.0.22,10.0.0.23 --eps 30000 --proto tcp --forever
```

**Week-long soak as a service.**
```bash
./mock_seclogs --duration 7d --eps 250 --malformed-rate 0.02 --attack-rate 0.05 \
  --print-systemd soak > /etc/systemd/system/mock-seclogs.service
systemctl enable --now mock-seclogs
```

**Reproduce a report exactly.** `--seed <n>` fixes the sequence; the same seed
replays the same events (timestamps excepted, since those are the measurement).

---

## 10. Troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| Sends fine, nothing lands | Wrong port. UDP never tells you. Run `--check`; remember ExSIEM binds **5514**, not 514 |
| `errors N (ECONNREFUSED)` | Nothing is listening. The tool prints the hint; check the port and firewall |
| `dropped` climbing | Local backpressure. Raise `--max-inflight`, add `--workers`, or lower `--eps` |
| `mtu-clipped` climbing | Events longer than `--mtu`. Raise it, or accept the clipping (real syslog clips too) |
| Sent ≫ stored | With `LOG_GATE_REDUCTION=on`, the log gate (by design) — compare against `/api/system/gate-stats`. With it off (the default) the gate drops nothing on its own judgement, so look for a drop rule, a rejected batch or backpressure |
| Sent ≫ received at the sink | Receiver-side UDP loss — raise `net.core.rmem_max` or switch to TCP |
| `reconnects` climbing | The TCP peer is restarting or resetting; check the SIEM's own logs |
| Filters return nothing | `--families`/`--parsers` matched no source. `--list-parsers` shows what exists |
| Stale years in events | `--mutate none` replays fixtures verbatim. Use `full` (default) |

---

## 11. How it works

```
mock_seclogs (bash)            locate Node 20+, exec the engine
  └── tools/mock-seclog-firehose.mjs
        ├── arg parsing + validation      every flag checked before the run starts
        ├── corpus loader                 tests/fixtures/parser-corpus/*.json
        ├── tools/lib/mock-seclog-templates.mjs    80 vendor templates
        ├── mutation                      timestamps / addresses / identities
        ├── syslog wrapper                <PRI> + header, per --wrap
        ├── malformer                     17 kinds, applied to wire bytes
        ├── buffer pool                   pre-rendered, rolled every --pool-ttl
        ├── pacer                         token bucket, --tick-ms, rate profiles
        └── senders                       UDP (connected) / TCP (coalesced) / stdout
```

**Multi-process.** Above one worker the parent forks copies of itself with
`--_child <i>`, each holding `eps / workers` and its own seed offset. Children
report counters over IPC once a second; the parent aggregates, prints and owns
shutdown. Any worker that dies is visible in the summary rather than silently
reducing the rate.

**Determinism.** A mulberry32 PRNG seeded by `--seed` drives every choice, so a
run is reproducible. Without `--seed` the tool derives one from the clock and pid
and prints it, so any run can be replayed.

**Why the corpus is mutated rather than replayed.** A replayed fixture is a fixed
string: the same timestamp, addresses and user forever. Dedup collapses it, rules
group everything into one bucket, and every stored event carries a past date.
Mutation makes each send a distinct, current event while leaving the vendor's
syntax — the thing the parser matches on — untouched.

---

## 12. Verification

```bash
npx tsx tests/mock-seclog-firehose.test.ts     # ~3 min, no database needed
```

101 assertions, covering behaviour rather than speed:

* **Parseability** — a 600-event sample through the real `parseLogLine()`:
  ≥95% must reach a real parser across ≥200 distinct parsers, and the built-ins
  must clear the same bar alone. Corpus events must carry current dates.
* **Determinism** — `--seed` reproduces a sequence; a different seed does not.
* **Malformed** — every advertised kind must corrupt all 12 sampled events and be
  the *only* kind that appears; the rate must be honoured within 10 points.
* **Delivery** — against real sockets: every datagram the tool counted must
  arrive, TCP lines must arrive framed, `--dry-run` must send nothing.
* **Rate** — measured EPS within 10% of `--eps`; ramp climbs, step plateaus, sine
  oscillates, burst spikes, `--max-rate` reports no target.
* **Service** — `--duration` self-terminates, `--max-events` stops on count,
  `--pidfile` is written then removed, SIGTERM prints a summary, the emitted
  systemd unit is complete and drops `--print-systemd`.
* **Transport** — octet framing parses back frame-by-frame, multi-target fan-out
  splits evenly, `--connections` opens the requested sockets, `--mtu` is a hard
  ceiling, `--pool` recycles and `--no-pool` does not.

---

## 13. Safety

* Every external address comes from the **RFC 5737 documentation ranges**, so
  synthetic traffic can never be confused with, or attributed to, a real host.
* The tool only *sends* syslog. It never writes to the SIEM's database, never
  calls its API, and never modifies anything on the target.
* `--dry-run` and `--sample` touch no network at all — proven by a test that
  binds a socket and asserts zero datagrams arrive.
* The known-bad indicator set is generated from the run's seed. It is fake by
  construction and matches no real threat feed.
* Point it only at systems you are responsible for. At high `--eps` this is
  indistinguishable from a UDP flood, and any host in between will treat it that
  way.

---

## 14. Full option reference

### Target
| Flag | Default | Meaning |
|------|---------|---------|
| `--host <ip[,ip...]>` | `127.0.0.1` (`$EXSIEM_SYSLOG_HOST`) | Target host(s); comma list is load balanced |
| `--port <n>` | `5514` (`$EXSIEM_SYSLOG_PORT`) | Syslog port |
| `--target <host:port>` | — | Explicit target, repeatable; overrides `--host`/`--port` |
| `--proto udp\|tcp` | `udp` | Transport |
| `--balance rr\|random` | `rr` | Spread across multiple targets |
| `--connections <n>` | `1` | TCP sockets per worker |
| `--framing lf\|octet` | `lf` | TCP framing (RFC 6587 for `octet`) |
| `--mtu <bytes>` | `1472` | UDP payload ceiling; `0` = never truncate |
| `--check` | — | Connectivity preflight, then exit |
| `--dry-run` | — | Print to stdout, send nothing |
| `--sample <n>` | — | Print n sample events and exit |

### Rate
| Flag | Default | Meaning |
|------|---------|---------|
| `--eps <n>` | `100` | Events per second |
| `--max-rate` | — | Unpaced; ignores `--eps` |
| `--workers <n\|auto>` | `auto` | Sender processes (1 per 20k EPS, capped at CPU count) |
| `--profile <p>` | `constant` | `constant\|ramp\|sine\|burst\|step` |
| `--ramp-to <n>` | — | Target EPS for `ramp`/`step` (required for those) |
| `--ramp-time <dur>` | whole run | Time to reach `--ramp-to` |
| `--steps <n>` | `5` | Stages for `step` |
| `--wave-min <0..1>` | `0.25` | Trough of `sine` |
| `--wave-period <dur>` | `300s` | Period of `sine` |
| `--burst-every <dur>` | `60s` | Burst interval |
| `--burst-for <dur>` | `5s` | Burst length |
| `--burst-mult <n>` | `10` | Burst multiplier on `--eps` |
| `--jitter <0..1>` | `0` | Random ± wobble |
| `--max-events <n>` | ∞ | Stop after n events |
| `--tick-ms <n>` | `20` | Scheduler granularity |

### Duration
| Flag | Default | Meaning |
|------|---------|---------|
| `--forever` | ✔ | Run until Ctrl-C / SIGTERM |
| `--duration <dur>` | — | `s`/`m`/`h`/`d`/`w`, or bare seconds |
| `--<n><unit>` | — | Shorthand: `--30s`, `--2h`, `--7d`, `--1w` |

### Content
| Flag | Default | Meaning |
|------|---------|---------|
| `--families <a,b>` | all | Restrict to families (`--list-families`) |
| `--exclude-families <a,b>` | — | Drop families |
| `--formats <a,b>` | all | `syslog cef leef json kv csv tsv raw` |
| `--parsers <substr,…>` | all | Sources whose label matches (`--list-parsers`) |
| `--corpus <dir>` | `tests/fixtures/parser-corpus` | Fixture directory |
| `--no-corpus` | — | Built-in templates only |
| `--builtin-weight <0..1>` | `0.35` | Share drawn from built-ins |
| `--mutate full\|light\|none` | `full` | Rewrite corpus lines before sending |
| `--keep-multiline` | — | Send multi-line fixtures as captured |
| `--hosts <n>` | `25` | Distinct source devices |
| `--users <n>` | `40` | Distinct user accounts |
| `--attack-rate <0..1>` | `0.05` | Share carrying known-bad indicators |
| `--wrap auto\|always\|never` | `auto` | Syslog framing policy |
| `--wrap-rate <0..1>` | — | Explicit wrap probability |
| `--facility <0..23>` | `13` | Syslog facility |
| `--severity <0..7>` | `5` | Syslog severity |
| `--seed <n>` | clock+pid | Deterministic stream |

### Malformed
| Flag | Default | Meaning |
|------|---------|---------|
| `--malformed-rate <0..1>` | `0` | Share of events corrupted |
| `--malformed-kinds <a,b>` | all 17 | Restrict to these kinds |
| `--malformed-size <n>` | `12000` | Target size for `overlong` |
| `--malformed-only` | — | Corrupt everything |

### Performance
| Flag | Default | Meaning |
|------|---------|---------|
| `--pool auto\|off\|<n>` | `auto` | Pre-rendered event pool |
| `--pool-ttl <dur>` | `20s` | Full pool turnover interval |
| `--no-pool` | — | Render every event fresh |
| `--max-inflight <n>` | `20000` | Per-worker unsent cap before local drops |

### Output and service
| Flag | Default | Meaning |
|------|---------|---------|
| `--stats-interval <s>` | `10` | Throughput line cadence; `0` = off |
| `--json-stats` | — | JSON lines instead of text |
| `--quiet` | — | Errors only |
| `--log-file <path>` | — | Append output to a file as well |
| `--pidfile <path>` | — | Write pid, remove on exit |
| `--print-systemd [name]` | — | Emit a systemd unit, then exit |
| `--list-families` / `--list-formats` / `--list-parsers` / `--list-malformed` | — | Inventories |
| `--version`, `-h`/`--help` | — | Version, help |

### Exit codes
| Code | Meaning |
|------|---------|
| `0` | Ran to completion (duration, `--max-events`, or a clean signal) |
| `1` | `--check` found an unreachable target, or a fatal runtime error |
| `2` | Bad arguments — unknown flag, out-of-range value, empty filter set |
| `130` | Second Ctrl-C (immediate exit, no summary) |

---

*ExSIEM — Stump Industries, LLC. See also: [`generate_seclogs`](../README.md#soak-testing--generate_seclogs) for detection soaks, and `./watch_seclogs` for what actually landed.*
