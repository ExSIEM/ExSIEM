# What you can promise about an ExSIEM install

**For:** anyone writing a spec sheet, a proposal, a tender answer or an internal SLA for
ExSIEM on hardware the published benchmarks did not run on — most often one mid-range
server or workstation with a single consumer GPU.

Every figure here comes from [BENCHMARKS.md](../BENCHMARKS.md), which names the box each
one was measured on. A number that is not in that file is a design target, not a
measurement, and must not be promised as one.

## The rule

There are three kinds of claim, and they are made differently.

1. **Properties** — zero loss, exactly-once, one leader, bytes per event, noise rate. They
   held on every box the harnesses ran on. Promise them everywhere.
2. **Floors** — throughput and latency measured on hardware *weaker* than the target. Quote
   the number, name the box it came from, and say the target will land at or above it.
3. **Hardware-bound numbers for hardware nobody has run** — do not promise them. The
   benchmark is one command; run it on that class of machine first (see
   [getting a number for your hardware](#getting-a-number-for-your-hardware)).

## Promise these today

| Claim | Measured | Where it was measured | Say this with it |
|---|---|---|---|
| **No silent loss.** Every accepted event is persisted; drops are counted and visible. | persisted = accepted on every ingest run, 100k to 600k events | every box | the strongest claim you have; it is a property of the writer, not of the hardware |
| **Half a billion events a day on one 4-vCPU node.** | 7,363 events/s with PostgreSQL on the same 4 vCPUs; 19,025 on a dedicated 4-vCPU VM | §1 and §2 | quote "500M+/day on 4 vCPU"; an 8-core machine with NVMe lands at or above that, but has not been measured |
| **Searchable retention for dollars.** | 41.5 bytes per event cold, 17.6× compression, ≈ $0.95 per billion events-month on S3 (Glacier IR $0.17) | §1 | a property of the Parquet + BROTLI + AES-GCM format; transfers to any hardware and any log mix within reason |
| **Alerts in tens of milliseconds.** | 13.7 ms p50, 21.6 ms p95, event in → alert queryable | §5 | unloaded, single-event rules; under sustained load it rises to the lane flush interval (10 to 100 ms) |
| **A quiet console on a normal day.** | 0.00 % single-event false positives over 100,300 benign events and 1,276 rules; 0 of 215 threshold rules fire | §6 | curated corpus, so a lower bound on noise; a bespoke application the corpus omits can still be noisy |
| **A 25-analyst SOC on one box.** | 28 ms p50 / 81 ms p95 to open a case with 25 analysts working the queue; 50 analysts at 201 / 481 ms; 0 errors; 50 simultaneous "take next" → 50 distinct cases | §8, 4 vCPU shared with PostgreSQL | promise 25 comfortably on a small box; 50 with the latency stated, or on more cores |
| **High availability that was actually killed.** | exactly-once draining across four nodes, never more than one leader, survivor promoted 1.3 s after an unclean `SIGKILL` | §7 | promise the behaviour; the aggregate throughput was one shared host and does not transfer |
| **Fast parsing.** | 141.5 µs median per line (~7,000 lines/s per core), 1.1 ms worst shape | §3 | per core, single-threaded; multiply by the cores you give ingest |

## Do not promise yet

- **Anything about the AI features' speed or quality on "one GPU".** Natural-language
  search, the AI analyst, incident narratives and rule generation depend on which model
  fits in that card's memory, and none of them were timed in the campaign (every run had
  no model configured). See [the GPU section](#what-one-gpu-changes-and-what-it-does-not).
- **Staging mode as a throughput multiplier.** `SYSLOG_STAGING_TABLE=true` absorbs a burst
  (100k rows accepted in 2.4 s instead of 13 s) and then persists at the indexed table's
  rate — 3.9 to 6.7k events/s on the benchmark box, no more than the default path.
- **Horizontal scale-out numbers.** Four nodes were measured on one host sharing one
  database. A stock 100-connection PostgreSQL could not run four nodes at all; the sizing
  line in [docs/HA_AND_RECOVERY.md](HA_AND_RECOVERY.md) §9 is the promise if you sell
  multi-node.
- **Sub-second three-tier queries over real S3.** The 458 to 661 ms figures used a local
  object store; a real bucket adds a WAN round trip per object fetched.
- **"500k EPS".** It appears in the code and the PostgreSQL guide as the design target for
  `security_logs`. No run has measured it.
- **Petabyte scale.** 600k events is the largest dataset a published run used. The
  benchmark is designed so the petabyte run is the same command on bigger iron; until
  someone runs it, it is not a claim.

## What one GPU changes, and what it does not

**Not the numbers above.** Ingest, search, correlation, tiering and case handling run on
CPU cores, RAM and the disk PostgreSQL sits on. The spec sheet should name those, and the
PostgreSQL tuning block in [docs/CONFIGURATION.md](CONFIGURATION.md) (`shared_buffers`
at 25 % of RAM, `max_connections` sized for the workers and nodes), before it names a GPU.

**The AI control plane.** At startup ExSIEM reads the GPU vendor and VRAM and assigns a
hardware tier (`gpu_small` for 6 to 12 GB cards such as an RTX 3060, `gpu_medium` for
13 to 24 GB such as an RTX 4090 — the full table is under *AI Harness* in the
[README](../README.md)), then routes each AI task to the smallest capable local model
for that tier and escalates when confidence is low. What a single consumer GPU buys,
and what you can promise, is that those features run **locally**: no log line leaves
the box for a third-party model, and there is no per-token bill. That is a privacy and
cost claim, not a throughput claim.

**What to measure before quoting more.** Load the model you intend to ship for that tier,
then time two things on the card: a natural-language search translation on the Search
page, and an Ask-AI answer on a real case. Every call records its latency, model and
escalation chain in `ai_inference_events`, so the numbers are there after a day of use.
Quote them with the model name and VRAM, the way the ingest figures are quoted with the
vCPU count.

## Getting a number for your hardware

Run the harnesses on the class of machine you will promise for, with PostgreSQL where it
will really live (same box or separate), and publish what they printed:

```bash
# ingest, tiering, three-tier queries, economics — the receipts table
DATABASE_URL=… npx tsx tools/bench-cross-tier.ts 100000 500000

# single-node ingest ceiling, nothing else running
DATABASE_URL=… npx tsx tests/ingestion-load.bench.ts 100000 5000

# a SOC working the case queue
DATABASE_URL=… npx tsx tools/bench-case-analysts.ts --quota 0 --profiles 10,25,50 --cases 2000 --seconds 20 --think-ms 300

# multi-node correctness and failover (size max_connections for the fleet first)
DATABASE_URL=… npx tsx tools/bench-cluster.ts 4 25000
```

Record with each number: CPU model and core count, RAM, the disk under PostgreSQL,
whether PostgreSQL shared the box, its `shared_buffers` and `max_connections`, the
ExSIEM version, and anything else that was running. The harness output itself carries
the caveats that go with the figure; keep them next to it.

## Wording you can copy

> ExSIEM persists every event it accepts — drops are counted, never silent. On a 4-vCPU
> node it sustained 7,363 events/s (over half a billion events a day) with PostgreSQL on
> the same machine, and 19,025 events/s on a dedicated VM; your hardware will be measured
> before any higher figure is quoted. Cold retention costs about $0.95 per billion events
> per month at S3 list price, at 41.5 bytes per event, and a 95-day investigation across
> all three storage tiers answered in under a second on that 4-vCPU box. Alerts are
> queryable within tens of milliseconds of an event arriving. On a benign day, 0.00 % of
> 100,300 events raised a single-event alert and no threshold rule fired. Twenty-five
> analysts working the case queue at once opened cases in 28 ms (81 ms p95) with no
> errors. In a four-node cluster every event was persisted exactly once and a survivor
> took over 1.3 s after the leader was killed. With a local GPU, the AI features run on
> the box: no log data leaves it and there is no per-token charge.

Everything in that paragraph is in [BENCHMARKS.md](../BENCHMARKS.md) with the box named.
Nothing about AI speed is in it, because nothing about AI speed has been measured.
