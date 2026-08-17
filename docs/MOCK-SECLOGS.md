# `mock_seclogs` — EPS-adjustable mock security-log firehose

A load, soak and chaos generator that speaks plain syslog (UDP or TCP) at any
rate from **1 EPS to as fast as the host can push**, against a standalone
ExSIEM or one or more collector nodes. It runs as a service until you stop it,
or for a duration you set, and it can generate deliberately malformed logs on
demand.

```bash
./mock_seclogs -h                                   # every setting, with defaults
./mock_seclogs --host 10.0.0.10                     # 100 EPS until Ctrl-C
./mock_seclogs --2h --eps 50000 --proto tcp --workers 4
./mock_seclogs --eps 2000 --malformed-rate 0.2      # parser robustness testing
./mock_seclogs --sample 20                          # see what it emits, send nothing
```

---

## How it differs from `generate_seclogs`

| | `generate_seclogs` | `mock_seclogs` |
|---|---|---|
| Purpose | **Soak** — a coherent enterprise with multi-stage attack campaigns | **Load / chaos** — capacity, backpressure, parser robustness |
| Rate | 20 EPS default, capped at 100 (`--force-eps` to override) | 100 EPS default, no ceiling; measured at 297k EPS/worker on 4 vCPUs |
| Content | Hand-modelled campaigns, IOC seeding through the API | ~3,150 corpus vendor lines + ~80 built-in templates, re-timestamped and re-addressed on every send |
| Malformed input | none | 17 selectable corruption kinds at any rate |
| Processes | 1 | 1 per 20k EPS (`--workers`) |

Use `generate_seclogs` to see detections fire. Use `mock_seclogs` to find out
what breaks when the volume goes up or the input goes bad.

---

## Targets

The default port is **5514** — what ExSIEM itself binds (`SYSLOG_PORT`), so a
stock standalone install needs no `--port` at all. Use `--port 514` for a
collector or relay sitting on the well-known syslog port.

```bash
./mock_seclogs --host 10.0.0.10 --check              # preflight, then exit
./mock_seclogs --host 10.0.0.10                      # ExSIEM's own 5514
./mock_seclogs --host 10.0.0.21 --port 514           # a collector on 514
```

If the tool reports events sent with no errors and nothing lands, that is what
a wrong UDP port looks like — the datagrams leave, and nothing tells you they
went nowhere. `--check` is one second well spent before a multi-day run.

`--check` connects (TCP) or sends a probe and waits for ICMP (UDP), and exits
non-zero when the target is not reachable.

Multiple collector nodes are load balanced, round-robin by default:

```bash
./mock_seclogs --host 10.0.0.21,10.0.0.22,10.0.0.23 --eps 30000
./mock_seclogs --target 10.0.0.21:514 --target 10.0.0.22:5514 --balance random
```

TCP adds `--connections <n>` per worker and `--framing lf|octet` (RFC 6587
octet-counting). UDP truncates at `--mtu` (default 1472) and counts the clips.

---

## Rate

```bash
--eps 25                 # low
--eps 250000             # super high (auto-scales to multiple worker processes)
--max-rate               # unpaced: as fast as the host allows
--workers 6              # explicit process count
```

Pacing is a token bucket over a 20 ms tick, so a stalled tick is repaid rather
than lost — and the backlog is capped at one second's worth, so a stall never
fires as one huge burst.

Rate is not limited to a flat line:

| Profile | Shape | Options |
|---------|-------|---------|
| `constant` | flat `--eps` | — |
| `ramp` | `--eps` → `--ramp-to` | `--ramp-time` |
| `step` | staircase to `--ramp-to` | `--steps` |
| `sine` | oscillates between `--wave-min`×eps and eps | `--wave-period` |
| `burst` | baseline with periodic spikes | `--burst-every`, `--burst-for`, `--burst-mult` |

`--jitter 0.15` adds ±15% wobble to any of them.

```bash
# Find the knee: 100 → 100k over ten minutes
./mock_seclogs --duration 10m --profile ramp --eps 100 --ramp-to 100000

# A working day's shape, compressed: 5k baseline, 50k spikes every 5 minutes
./mock_seclogs --forever --eps 5000 --profile burst --burst-every 5m --burst-for 30s
```

---

## Duration — it is a service

Default is **forever**: it runs until `SIGINT`/`SIGTERM` (Ctrl-C, `systemctl
stop`, `docker stop`), then prints a summary. Or bound it:

```bash
--30s  --45m  --2h  --7d  --1w        # shorthand
--duration 90m                        # explicit
--max-events 1000000                  # stop at a count instead of a clock
```

Install it as a real service — the tool writes its own unit, options included:

```bash
./mock_seclogs --eps 5000 --host 10.0.0.10 --forever --print-systemd \
  > /etc/systemd/system/mock-seclogs.service
systemctl enable --now mock-seclogs
journalctl -fu mock-seclogs
```

`--pidfile /run/mock-seclogs.pid` and `--log-file` are there for the
non-systemd cases.

---

## What it sends

Every event is drawn at random from two pools:

1. **The fixture corpus** (`tests/fixtures/parser-corpus`, ~3,150 labelled
   vendor lines covering the whole parser library) — re-timestamped and
   re-addressed on every send, so no two events are identical and none arrive
   with a stale date.
2. **~80 built-in templates** that render fresh vendor lines from scratch, so
   the tool still works with no corpus present (`--no-corpus` forces this).

Measured with the real `parseLogLine()`: **100% of generated events reach a
real parser**, spread across **~1,290 distinct parsers per 3,000 events**. That
is what "trigger the parsers at random" means here — pinned by
`tests/mock-seclog-firehose.test.ts`.

### Narrowing the stream

```bash
./mock_seclogs --list-families        # 27 buckets: firewall, cloud, edr, identity, …
./mock_seclogs --list-formats         # syslog cef leef json kv csv tsv raw
./mock_seclogs --list-parsers         # every source, with its family and format

./mock_seclogs --families firewall,ids --eps 5000
./mock_seclogs --formats json --eps 1000
./mock_seclogs --parsers fortigate,okta,crowdstrike
./mock_seclogs --exclude-families misc
```

### Mutation

`--mutate full` (default) rewrites timestamps, IPv4 addresses and personal
identities before sending; `light` does timestamps only; `none` replays the
fixture verbatim.

Mutation is deliberately conservative:

* addresses map **consistently within a line**, so `src → dst` still reads as
  one flow, and private stays private while public stays public;
* external addresses always come from the RFC 5737 documentation ranges
  (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`), so synthetic traffic
  can never be confused with — or attributed to — a real host;
* structural principals (`root`, `Administrator`, `SYSTEM`, `krbtgt`) are never
  renamed: rules key on them by name, and renaming them changes what the event
  *means*.

`--hosts 25` and `--users 40` size the device and account pools. Larger pools
spread events across more grouping keys; smaller pools concentrate them, which
is what threshold rules need to fire.

### Known-bad indicators

`--attack-rate 0.05` (default) marks a share of events to carry indicators from
a small, stable, seed-derived set of bad IPs, domains and hashes. The set is
deliberately small and **repeats** — correlation and threshold rules cannot fire
on indicators that never recur. `--attack-rate 0` sends clean traffic only.

---

## Malformed logs

```bash
./mock_seclogs --eps 2000 --malformed-rate 0.2               # 20%, all kinds
./mock_seclogs --malformed-rate 1 --malformed-kinds truncate,invalid-utf8
./mock_seclogs --malformed-only --eps 500                    # nothing but damage
./mock_seclogs --list-malformed                              # what each kind does
```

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
| `ansi-escapes` | terminal escape sequences in field values |
| `dup-delims` | collapsed/duplicated `|`, `^`, `,`, `=` |
| `header-only` | a syslog header with no message body |
| `binary-blob` | a wholly binary payload — not a log line at all |

Corruption is applied to the **finished wire bytes**, after syslog framing, so
the header itself is in scope.

---

## Reading the output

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
| `attempted` | shown when it exceeds `sent` — the difference is what the socket refused |
| `dropped` | local backpressure: the SIEM never saw these (raise `--max-inflight`, or lower `--eps`) |
| `mtu-clipped` | events truncated to fit `--mtu` |
| `errors` | socket errors; `ECONNREFUSED` means nothing is listening, and the tool says so |
| `reconnects` | TCP peer restarted mid-run and the sender came back |

`--json-stats` emits one JSON object per interval plus a summary object, for
scraping. `--stats-interval 0` turns the periodic line off.

**Expect the stored event count to be lower than the sent count.** That is the
log gate doing its job — dedup, noise filtering, per-source rate limits — not
lost data. `./watch_seclogs` shows what actually landed.

---

## Performance notes

* Above ~5,000 EPS the tool pre-renders a pool of finished events and cycles it,
  rolling the whole pool over every `--pool-ttl` (default 20 s) so timestamps
  stay current. `--no-pool` renders every event fresh; `--pool <n>` sizes it
  explicitly.
* `--workers auto` starts one sender process per 20k EPS, capped at the CPU
  count. Each worker gets its own sockets, its own seed and `eps/workers`.
* Measured on a 4-vCPU container against a local sink: **40k EPS with 2 workers,
  zero loss end to end** (319,420 sent = 319,420 received); **297k EPS from one
  worker** with `--max-rate`.
* A single-threaded UDP receiver will lose datagrams long before the sender
  does. If sent ≫ received, raise the receiver's socket buffer before blaming
  the generator — and prefer TCP when you need exact accounting.
* The firehose competes with the SIEM for CPU. On a single-box test, run it
  from another host, or accept that the measurement includes the generator.

---

## Verification

```bash
npx tsx tests/mock-seclog-firehose.test.ts
```

77 assertions covering: parser hit rate through the real `parseLogLine()`
(≥95%, ≥200 distinct parsers), corpus re-timestamping, seed determinism, every
malformed kind individually, exact UDP and TCP delivery against a live socket,
measured EPS within 10% of `--eps`, `--max-events` and `--duration`
termination, the emitted systemd unit, and the filtering flags.
