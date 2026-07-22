# Auditor Notes — v2.418.0 → v2.427.0

Prepared for the next external audit round. Baseline: the v2.413 Defect
Register audit (all F-items closed as of v2.418.0). This document maps every
substantive change since, states each headline claim next to the command that
independently verifies it, and lists the places we would attack first if we
were you.

Machine-checked invariants for everything below live in
`tests/security-regression.test.ts` (#505–#529, **917 checks**). Baseline for
all commands: `npm ci`, Node 22, repo root.

---

## 1. Quick verification (run these first)

```bash
npm run check                                   # tsc clean
npx tsx tests/security-regression.test.ts       # 917/917
npm test                                        # smoke: 13,882
npx tsx tests/parser-corpus.test.ts             # 678/678 real-data lines
npx tsx tests/parser-count-consistency.test.ts  # README count vs source
cd go-processor && go vet ./... && go test ./...
```

Parity contract (Go lane may punt, never mis-claim):

```bash
cd go-processor && go build -o /tmp/exsiem-parity ./cmd/parity && cd ..
npx esbuild server/logParsers.ts --bundle --platform=node --format=esm \
  --outfile=/tmp/parsers-standalone.mjs --log-level=error
node tools/parity-go-node.mjs     # expect: 0 MIS-CLAIMS
```

ClickHouse tier, live, no clickhouse-server needed (embedded engine):

```bash
pip install chdb && npm run ch:dev &            # real ClickHouse 25.8 as a library
CLICKHOUSE_URL=http://127.0.0.1:8123 npx tsx tests/clickhouse-live.test.ts   # 17/17
```

---

## 2. Change map by round

### 2.419.0–2.423.0 (parsing intelligence — audited context, summarized)
Parser affinity cache (per-source memo, 24x on the worst case, sampled
verifier, results provably identical to cold dispatch — invariant #512);
universal ECS normalization on every ingest path + OCSF bridge; per-source
parser-health tracking with drift → T1562.006 alerts; weighted queue
shedding + poison-line quarantine + custom-parser CPU budgets; deterministic
UTC RFC3164 with per-source timezone enforcement; AI parser promotion
generates generalized regexes (not sample-value stamps); real-data corpus
397 → 665 lines / 137 → 293 distinct vendor parsers, all machine-verified by
`tools/verify-corpus.mjs` (route to a non-generic parser AND extract asserted
fields, or the line is dropped).

### 2.424.0 — ClickHouse tier: first live bring-up found 3 latent wire-format defects
All three would have broken **any stock clickhouse-server deployment** and
were invisible to unit tests (found via the chdb live bring-up):

1. Inserts sent ISO-8601-`Z` timestamps; default `date_time_input_format=
   'basic'` rejects them in JSONEachRow → every insert would throw → the
   dual-write silently degrades to PG-only forever. Fix: client sends
   `date_time_input_format: "best_effort"` (invariant #521).
2. Strict `{x:DateTime64(3)}` typed params reject ISO-`Z` (Code 457) → every
   time-bounded CH query failed → ExQL fan-out logged a warning and silently
   served ZERO ClickHouse rows. Fix: `parseDateTime64BestEffort({x:String})`
   on all six query surfaces (invariant #522).
3. Read-back returned naive local-zone strings, parsed in the Node process's
   local timezone. Fix: epoch-ms over the wire, ISO-UTC out — live-proved
   exact-ms round-trip (invariant #522).

Also: `EXQL_CH_PRIMARY=on` read mode (CH consulted on every time-bounded
query; merge semantics unchanged, PG wins id overlaps — additive only,
invariant #523); tenant-scoped CH mutations (invariant #524); schema codecs
(DoubleDelta timestamps, ZSTD(3) messages); `tools/ch-dev-server.py`.

**Live evidence**: dual-write tier parity EXACT under a 67k-EPS burst and a
flood-limited run (PG count == CH count both times, zero divergence);
4,000/4,000 (100.0%) delivered to both stores when paced within per-source
thresholds.

### 2.425.0 — 1,635 of 3,898 parser functions were dead code
A reachability audit found 42% of `parse*` functions had **no call sites** —
whole authored vendor batches never dispatched, plus 34 `DupNNNNN`
duplicates — all counted in the README's "3,869 parsers".

- `tools/codemod-wire-dead-parsers.mjs` deleted the 34 duplicates and wired
  the 1,601 real parsers late-chain (AFTER the hand-ordered vendor chain,
  BEFORE kv-generic — can only claim lines nothing else recognized).
- README/docs count corrected to the honest **3,864**.
- Invariant #525 re-runs the reachability scan on every gate run: a parser
  without a call site can never exist again.
- Five shadowing collisions fixed + corpus-locked (invariant #526):
  Forcepoint (`action=DROP` alone claimed), Prisma (bare `policyId` claimed
  MCAS + leaked `[object Object]` usernames), google-workspace (bare
  `actor.email`), OpsGenie/Lacework (generic `{alertId,severity,status}`),
  generic-Cisco (ASA connection dst=src; FTD SrcPort-as-port). The Microsoft
  cloud-security JSON batch now dispatches BEFORE generic alert batches.
- Go/Node punt contract: `PUNT_TOPIC` (Go) + `PUNT_CONSUMER=on` (Node,
  through `processIngestedLogs` — identical gate/UUID/dual-write path);
  produce failure falls back to store-raw (invariant #527).

### 2.426.0 — Go lane claims the volume kings
Seven vendor families ported to `go-processor/internal/parser/vendors.go`
with identity extraction mirroring the Node chain; CEF/LEEF gates changed
from prefix-only to contains (syslog-headered CEF no longer punts). Corpus
punt rate 56.8% → 46.0% at **0 mis-claims** (366/366 identity-field
agreement). Invariant #528.

### 2.427.0 — Reproducible PB benchmark harness
`bench/pb-harness/`: loadgen → Redpanda → go-processor → ClickHouse.
Zero-drop is CHECKED (loadgen counts only Kafka-ACKed events; `measure.sh`
exits 1 on a stalled drain); seed-deterministic traffic mix; harness CH
schema mirrors production DDL byte-for-byte. Invariant #529.

**Executed in the dev sandbox** (4-core Xeon @2.10GHz, 30s sustained,
parse-lane mode): 189,478 EPS, 5,684,355 lines, 0 errors.

---

## 3. Claims register — claim ⇄ verification ⇄ what is NOT claimed

| Claim | Verify with | Explicitly NOT claimed |
|---|---|---|
| 3,864 parsers, zero dead | count-consistency test; gate #525 | that all 3,864 are corpus-proven (293 are; corpus grows per round) |
| Corpus 678/678 verified vendor lines | `npx tsx tests/parser-corpus.test.ts` | coverage beyond the asserted fields per line |
| Affinity 24x, results identical to cold | `tests/parser-affinity.test.ts`, `tools/bench-affinity.mjs` | speedup for sources with no stable format |
| CH tier correct vs real engine | `tests/clickhouse-live.test.ts` 17/17 vs chdb | clickhouse-SERVER throughput (chdb is a correctness harness) |
| Dual-write zero tier divergence | Round-280 live runs (CHANGELOG); re-runnable via ch:dev + syslog | delivery above per-source flood thresholds (shed by design, both stores equally) |
| Go lane never mis-claims | `node tools/parity-go-node.mjs` → 0 violations | Go field EXTRACTION parity beyond identity fields (source/dest IP, port, user) |
| 189k EPS/4-core parse lane | `go run ./cmd/loadgen -mode=parse -workers=4 -duration=30s` | end-to-end Kafka→CH EPS (needs `docker compose up` on an image-pulling host) |
| 12.8k EPS 0-drop single-node pipeline | DB-backed CI job (pre-existing, still pinned by #431) | anything above it without the firehose lane |

## 4. Where we would attack first (honest weak points)

1. **The late-chain dispatch block (1,601 parsers)** — placement makes
   stealing impossible, but the newly reachable parsers' own OUTPUT quality
   was only spot-checked (Semperis/Tenable/HAProxy corpus lines). Fuzz lines
   at the late-chain gates and check field sanity.
2. **Tightened JSON gates** — five gates now require vendor-distinctive
   signals. We corpus-locked the legit-vendor lines we know; a real OpsGenie/
   Lacework/Prisma variant we haven't seen could now fall through to
   kv-generic/raw (fail-safe direction, but a coverage regression).
3. **Punt consumer** — `server/puntConsumer.ts` trusts `tenantId` from the
   Kafka message. The topic is internal (produced by go-processor from
   authenticated ingest), but if your Kafka is shared/multi-writer, topic ACLs
   are the control. Level/category default to info/general pre-gate;
   gateLog re-derives.
4. **chdb-only CH verification** — every CH-tier behavior was proven against
   the real engine (25.8) but through the HTTP dev shim; async_insert
   semantics specifically are config-asserted (#521), not load-tested against
   clickhouse-server. The pb-harness exists to close exactly this.
5. **EXQL_CH_PRIMARY off by default** — the PB read posture is opt-in and
   its merge behavior is proven additive-only; audit the boundary math in
   `exqlEngine.ts` (`fanoutBoundaryDays`, `useFanout`) if you enable it.
6. **Go authlog claims systemd/CRON lines** — intentional (Node does too via
   syslog3164_auth family) but the Go `Source` is the hostname while message
   semantics stay unparsed beyond user/action. Identity parity holds; deeper
   field parity is future work.

## 5. Open items (tracked, not hidden)

- Detection validation loop (continuous ATT&CK emulation → assert detections
  fire) — designed, queued behind the PB track by owner decision.
- Corpus punt-rate on Go lane is 46% BY CONSTRUCTION of a long-tail-heavy
  corpus; a production-mix punt-rate measurement belongs in the pb-harness
  run (enable PUNT_TOPIC).
- Palo Alto SYSTEM/CONFIG rows and Junos non-UI/RT_FLOW families punt to
  Node deliberately.
- Multi-node published numbers (EPS/node × N, ingest-to-searchable p95,
  $/PB) await real hardware; the harness is the receipt printer.
