# ExSIEM Design Partner Program

*A one-page brief for SOC leads, security engineers, and MSSPs evaluating ExSIEM.*

## What ExSIEM is

ExSIEM is a **free, open-source (GPLv2) SIEM** built on the architecture the current
generation of security-data platforms is converging on: **storage decoupled from
compute**. Hot data lives in PostgreSQL for millisecond search, long-range data in
ClickHouse, and cold data as encrypted columnar Parquet on any S3-compatible object
store — queried transparently through one search language (ExQL). Retention length
stops being a licensing decision.

There is no ingest-based pricing, no feature gating, and no license key. Every
feature works on a bare install.

## Who's behind it

ExSIEM is designed and maintained by a SIEM practitioner and threat researcher —
it's the tool built from years of living inside the incumbents' consoles and
invoices, not a product-manager's feature matrix. The design bets (retention on
object storage, shadow-mode coexistence, detection content as a first-class
citizen) are practitioner decisions. Development is AI-accelerated and
adversarially verified — 500+ reviewed PRs, a 1,219-invariant regression gate on
every change, reproducible benchmarks, and a public root-caused changelog — and
every line is open for audit. Ask anything about how it's built; you'll get a
straight answer.

## Why it's worth an hour of your time

**Measured, reproducible numbers** — not marketing (methodology and honesty caveats
in [BENCHMARKS.md](../BENCHMARKS.md); the benchmark is one command and runs the real
production code paths end-to-end):

| Claim | Measured |
|---|---|
| Sustained ingest on one 4-vCPU node sharing its box with PostgreSQL, zero-loss verified | 7,363 events/s (~640M/day; 19,025 on the earlier 2.583.0 VM — different hardware) |
| Cold storage footprint (AES-256-GCM encrypted Parquet) | 41.5 bytes/event (17.6× compression) |
| Cost to retain 1 **billion** events for a month, S3 list price | $0.95 |
| 95-day investigation across all three tiers | 0.46–0.66 s p50 |
| Detection latency, event in → alert queryable | 13.7 ms p50 |
| False positives over a benign day, 1,276 rules | 0.00 % |

Which of these transfer to your hardware, and what to measure before promising more:
[WHAT-TO-PROMISE.md](WHAT-TO-PROMISE.md).

**Depth you can audit**: 3,888 parsers, 1,328 ATT&CK-mapped detection rules, 52
SOAR playbooks, UEBA, Sigma import, OTLP in/out, Splunk HEC/CEF/LEEF egress,
multi-tenancy, compliance packs — and every line of it is open source, developed
through 500+ adversarially-reviewed pull requests with a 1,219-invariant security
regression gate on every change. The engineering log is public in the
[CHANGELOG](../CHANGELOG.md): every fix root-caused, nothing hidden.

## What we're asking from design partners

**Not money.** We're looking for 3–5 teams who will:

1. **Run it** — a lab, a homelab, a non-critical segment, or shadow-mode next to
   your current SIEM (the OTLP/HEC egress makes side-by-side easy).
2. **Break it and tell us** — file issues, be blunt. You've seen how fast
   root-caused fixes land.
3. **Shape it** — a 30-minute call each month on what a SIEM should do that yours
   doesn't.

## What design partners get

- **Direct line to the maintainer** — issues from design partners jump the queue;
  the track record is same-week root-caused fixes.
- **Roadmap influence** — early partners set the priorities (detection content,
  integrations, deployment targets).
- **Founding-partner standing** — free forever is already true for everyone (GPLv2);
  partners additionally get first access to the managed/cloud offering when it
  exists, and public credit if you want it.

## Try it in 15 minutes

```bash
# Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS: everything installed and configured for you
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash -s -- --tls-self-signed

# Or Docker on any host:
git clone https://github.com/ExSIEM/ExSIEM-fixed.git && cd ExSIEM-fixed
bash scripts/quickstart.sh
```

Open `http://localhost:5000`, register the first admin at `/register`, point any
syslog source at port 5514, and watch detections fire.

## Suggested 30-minute demo walkthrough

1. **Ingest** (5 min) — point a syslog source (or replay a pcap/log file) at 5514;
   watch live logs stream in, parsers auto-classify, severity normalize.
2. **Detect** (5 min) — a brute-force pattern in the stream fires an ATT&CK-mapped
   rule; the alert stitches into an offense with SmartScore prioritization.
3. **Investigate** (10 min) — ExQL search across the full retention window
   (`logs last 90d sourceIp:x.x.x.x | tail 100`); show the query plan badge
   reporting which storage tiers served the answer; pivot to the entity timeline.
4. **Respond** (5 min) — trigger a SOAR playbook from the offense (block-IP /
   notify); show the visual playbook builder.
5. **The bill** (5 min) — open [BENCHMARKS.md](../BENCHMARKS.md) and walk the
   storage-economics table; retention is object-storage-priced.

## Honest current status

ExSIEM is **pre-1.0 and pre-production-proven**. It has deep engineering (500+
reviewed PRs, published benchmarks, a large regression harness) and **zero
production deployments so far** — that's precisely what the design-partner program
exists to change, and why partners get outsized influence. It has not yet had an
independent third-party security audit (an internal adversarial audit trail is
public in the changelog). Don't put it in the critical path on day one; run it in
shadow mode and judge it on behavior.

## Contact

Open an issue or discussion on GitHub: **github.com/ExSIEM/ExSIEM-fixed** — or
reach the maintainer directly (contact in the repo profile).
