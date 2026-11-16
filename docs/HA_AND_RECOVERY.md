# ExSIEM — High Availability, Capacity & Recovery Runbook

**Applies to:** ExSIEM 2.345.0+
**Audience:** operators standing up / running ExSIEM in a SOC or MSSP.
**Scope:** deployment topologies, the HA primitives already in the platform, single-node capacity numbers, and step-by-step recovery procedures. Every mechanism below is grounded in the shipped code (file references included) — this documents existing behavior, it does not describe aspirational features.

> This runbook exists to close the "documented recovery procedures" gap called out in the 2.344.0 readiness assessment. Capacity numbers come from the repeatable benchmark in `tests/ingestion-load.bench.ts` (see [§7](#7-capacity--sizing)).

---

## 1. Deployment topologies

| Topology | When | How |
|----------|------|-----|
| **Single process** (dev / small pilot) | ≤ a few hundred EPS, one host | `NODE_ENV=development` or `CLUSTER_WORKERS=1`. One process runs everything. |
| **Single-host cluster** (default prod) | one capable host | `NODE_ENV=production`; workers auto-scale to `min(cpuCount, CLUSTER_WORKERS_MAX=8)` (`server/cluster.ts:41-55`). All workers share the listen ports via `SO_REUSEPORT`. |
| **Multi-node horizontal** (HA / scale-out) | resilience + higher sustained EPS | Several hosts, each a cluster, coordinated by the durable ingest queue + leader election + node registry (§3–§5). Roles set via `EXSIEM_MODE`. |

**Node roles** (`EXSIEM_MODE`, `server/ingestForwarder.ts:74`): `standalone` (default), `ingest` (collector that forwards/queues), `manager` (correlation/UI hub), `database` (dedicated PostgreSQL host). The preferred scale-out wiring is the **durable Postgres queue** (§4), not the legacy HTTP forwarder.

---

## 2. Cluster & worker model (`server/cluster.ts`)

- **Worker count** — `resolveWorkerCount()` (`cluster.ts:41-55`): `CLUSTER_WORKERS` (explicit) wins; otherwise production uses `min(os.cpus().length, CLUSTER_WORKERS_MAX)` with `CLUSTER_WORKERS_MAX` defaulting to **8**. This cap (F-001) stops per-worker DB-pool floors from multiplying past PostgreSQL's `max_connections` on high-core hosts.
- **Stable worker slots** — leader-gating keys off `WORKER_INDEX` (a stable slot), not `cluster.worker.id`, so gating survives respawns (`cluster.ts:74-83`).
- **Crash-loop guard** — a worker slot that dies ≥ `MAX_RESTARTS=5` times in `RESTART_WINDOW_MS=60s` stops being respawned, with exponential backoff 1→16s (`cluster.ts:123-165`). **Clean exits (SIGTERM / code 0) are never respawned** — this is what makes rolling restarts safe.
- **Primary role** — the primary forks workers and aggregates metrics only; it runs no HTTP server (`cluster.ts:172,231-298`).

- **Worker roles — ingest is kept off the API workers** (`cluster.ts`, `resolveWorkerRole`). Every worker used to bind the syslog/NetFlow/Beats listeners via `SO_REUSEPORT` *and* serve the API. Correlation is CPU-bound and single-threaded per worker, so a worker draining the firehose cannot answer HTTP promptly: measured on a 4-vCPU node holding 583k events at 2,000 EPS, one worker sat pegged at 100% CPU and requests routed to **that** worker took seconds (p50 5.5 s, one request 72 s) while the identical query took 3 ms in PostgreSQL and requests landing on the other worker returned in ~20 ms — latency was bimodal purely by which worker the kernel picked.

  The highest worker slots are now **ingest** workers: they bind the high-volume listeners and listen for HTTP only on an ephemeral loopback port, so the kernel never hands them a public connection. The remaining (low) slots are **api** workers and never bind the firehose. Slot 1 stays an API worker so leader-gated singletons are unaffected. After the split, the same sustained test measured **p50 6.0 ms / p95 15.5 ms / max 290 ms, with 0 of 221 requests over 1 s.**

  | Workers | API | Ingest |
  |---------|-----|--------|
  | 1 | \- | \- | (single process does both — unchanged) |
  | 2 | 1 | 1 |
  | 4 | 2 | 2 |
  | 8 | 4 | 4 |

  Ingest capacity scales with the number of ingest workers, so size `CLUSTER_WORKERS` to the host: a 2-worker node dedicates only one worker to the firehose. `INGEST_WORKERS=<n>` overrides the split (`0` restores the old shared behaviour); it is clamped so at least one worker always serves the API and at least one always ingests.

**Env:** `CLUSTER_WORKERS` (unset → auto), `CLUSTER_WORKERS_MAX` (8), `INGEST_WORKERS` (unset → half the fleet, rounded up).

---

## 3. Leader election & singleton engines (`server/leaderElection.ts`)

Schedulers and singleton engines (retention, storage tiering, rollup refreshers, maintenance monitor, node-health monitor, SOAR sweeps, threat-intel, UEBA, …) must run in **exactly one place** or they double-fire.

- **Mechanism** — a PostgreSQL **session advisory lock** (`pg_try_advisory_lock`, `leaderElection.ts:36-37,123-133`) held on a pinned connection. The first process to win is leader for its session lifetime; **on its death PostgreSQL auto-releases the lock and a follower acquires it on its next poll → automatic failover** (no external coordinator).
- **Modes** (`CLUSTER_LEADER_ELECTION`, default **off**):
  - **Off** (single-host cluster): falls back to the per-node `workerId() <= 1` gate — worker-1 of the node runs singletons. Correct for one host.
  - **On** (multi-node): only the single advisory-lock holder across the whole fleet runs singletons. **Required for multi-node HA** or every node re-runs retention/tiering.
- **Split-brain prevention** — on losing leadership, `onLoseLeader → stopSingletonEngines()` cancels pending timers and stops engines in reverse order (`server/index.ts:167-233,827-830`). Graceful shutdown explicitly unlocks for fast peer promotion (`leaderElection.ts:155-166`).

**Env:** `CLUSTER_LEADER_ELECTION=true` (multi-node), `CLUSTER_LEADER_POLL_MS` (15000).

> **Rule:** run 1 node with `CLUSTER_LEADER_ELECTION` unset → fine. Run ≥2 nodes → set `CLUSTER_LEADER_ELECTION=true` on **all** of them.

---

## 4. Durable ingest & zero-loss (`server/ingestQueue.ts`, `ingestQueueDrain.ts`, `batchLogWriter.ts`)

Four layers protect ingested events from loss:

1. **Durable Postgres queue** (`INGEST_QUEUE_MODE=pg`, default off) — events land in a **LOGGED** `ingest_queue` table (survives crash), drained by **every node's worker-1** with an atomic `DELETE … RETURNING → INSERT … ON CONFLICT DO NOTHING` CTE using `FOR UPDATE SKIP LOCKED`, so N nodes drain the same queue concurrently, at-least-once → exactly-once (`ingestQueueDrain.ts:65-82`). This replaces the legacy single-manager HTTP forwarder SPOF. **Enqueue never drops — it throws on DB error so the caller backpressures.**
2. **Batch COPY writer** (`batchLogWriter.ts`) — 4 priority lanes (critical/high/medium/low), bulk `COPY FROM STDIN`. On saturation it **spills to a durable disk spool** (`INGEST_SPOOL_ENABLED`) rather than dropping; only when the spool disk cap is physically full does it drop and count it (`totalDropped`, `spoolDroppedDiskFull`). With the spool enabled and adequate disk, **`totalDropped` stays 0**.
3. **Ingest-node forward spool** (`ingestForwarder.ts`) — an `EXSIEM_MODE=ingest` node forwards to the manager and **never touches the batch writer**, so layer 2 does not cover it. Its own 50,000-event in-memory forward buffer is backed by the **same durable spool** under the **same `INGEST_SPOOL_ENABLED` flag**: overflow spills to disk instead of shedding the oldest, shutdown flushes the remaining backlog, and the heartbeat cycle replays it oldest-first with **at-least-once** delivery (a batch is ack'd only after the manager accepts it). Without the flag, overflow is dropped and counted — see `exsiem_forward_buffer_dropped_total`. Residency is bounded **across all tenants** by `EXSIEM_FORWARD_BUFFER_MAX_TOTAL` (200,000; never below the 50,000 per-tenant cap) — the per-tenant cap alone allowed 50,000 × *tenants* resident, so an outage on a busy multi-tenant collector ended in an OOM kill rather than a graceful shed. Eviction is **max-min fair**, so a flooding tenant cannot displace a quiet tenant's telemetry.
4. **Optional staging table** (`SYSLOG_STAGING_TABLE=true`) — absorbs bursts by taking COPY into an index-free table. The table is write-ahead logged: rows in it survive a database crash and are drained after restart.

**Env:** `INGEST_QUEUE_MODE` (off|pg|kafka), `INGEST_SPOOL_ENABLED`, `INGEST_SPOOL_DIR`, `INGEST_SPOOL_MAX_DISK_MB` (10240), `SYSLOG_STAGING_TABLE`, `SYSLOG_FAST_LANE`.

> **For HA, set `INGEST_QUEUE_MODE=pg` and `INGEST_SPOOL_ENABLED=true`.** Together they give zero-loss ingest across node crashes and DB blips.

> Rows the drain moves are handed to the correlation engine (they used to bypass it entirely in queue mode), and a row the main table refuses is parked in `ingest_queue_dead` rather than wedging the queue — see *Ingest Queue Mode* in `docs/CONFIGURATION.md`. The ClickHouse mirror is not written on the queue path.

---

## 5. Node health / fleet monitoring (`server/nodeRegistry.ts`)

- Nodes self-register (`POST /api/cluster/nodes/register`) and heartbeat (`/heartbeat`) into a **LOGGED `cluster_nodes`** table, authenticated by a shared `CLUSTER_KEY` (constant-time compare) **plus** a per-node issued secret.
- **Stale-node reaper** — the leader-gated `startNodeHealthMonitor()` (`nodeRegistry.ts:489-518`) marks a node `offline` when `last_heartbeat < NOW() - 90s`, every 60s.
- Fleet status: `GET /api/cluster/status` (alias `/api/system/cluster-status`) and the per-node registry are both superadmin-only — node totals, fleet EPS and the manager's address are facts about the platform, not about a tenant.

**Env:** `CLUSTER_KEY` (required for multi-node), `EXSIEM_MANAGER_URL` (ingest nodes).

---

## 6. Database HA (`server/db.ts`)

- **Connection budget (F-001)** — per-worker main + COPY pools are **clamped** so `(main × replicaFactor + copy) × workers` fits `DB_MAX_CONNECTIONS` with **15% headroom** (`db.ts:67-77`). Set `DB_MAX_CONNECTIONS` to your actual PostgreSQL `max_connections` so the budget is computed against the real ceiling.
- **Read-replica failover** — set `DATABASE_REPLICA_URL` to route replica-safe reads (dashboards, analytics, log search) to a replica; on a replica connection error the read **transparently retries on the primary** and marks the replica unhealthy until the next successful health ping (`db.ts:163-278`). Writes and read-after-write always use the primary. A replica outage degrades to primary-only, never to an error.
- **DB restart survival** — idle-client error handlers on both pools (`db.ts:141-146`) prevent a single idle-backend death (DB restart/failover) from crashing the cluster.
- **Statement timeouts** — main 30s, COPY 60s, replica 30s; `connectionTimeoutMillis` 5s everywhere.

**Env:** `DATABASE_URL`, `DATABASE_REPLICA_URL`, `DB_POOL_MAX` (50), `DB_MAX_CONNECTIONS` (100), `COPY_POOL_SIZE` (16), `DB_REPLICA_PING_MS` (10000).

### Connection-budget worked example
On an 8-worker node with `DB_POOL_MAX=50`, `COPY_POOL_SIZE=16`, no replica: main `max(2, 50/8)=6` × 8 = 48, copy `max(4,16/8)=4` × 8 = 32 → **80 total**, which fits `DB_MAX_CONNECTIONS=100` with headroom. If you raise `DB_POOL_MAX` on a big host, **raise PostgreSQL `max_connections` and `DB_MAX_CONNECTIONS` together**, or the clamp will shrink the pools to fit.

---

## 7. Capacity & sizing

### Measured single-node throughput (repeatable)
`tests/ingestion-load.bench.ts` drives the real COPY writer (`batchLogWriter`) into a real PostgreSQL `security_logs` and reports sustained events/sec, drops, and latency. Reference results on a **4-core** host, single process, offline mode:

| Events | Wall-clock | Sustained EPS | Drops | Silent loss |
|-------:|-----------:|--------------:|------:|:-----------:|
| 20,000 | 1.56 s | **~12,800 /s** | 0 | none |
| 60,000 | 5.04 s | **~11,900 /s** | 0 | none |

Throughput is **flat across scale** (no degradation at 3× volume) and **zero-drop / zero-silent-loss** — every accepted event persisted. This is a single-process figure; a production cluster adds capacity roughly linearly per worker (each worker has its own writer + COPY-pool share), bounded by the DB connection budget (§6) and PostgreSQL write bandwidth.

Run it yourself:
```bash
DATABASE_URL=postgres://…  npx tsx tests/ingestion-load.bench.ts 40000 5000
```

### Backpressure & rate limits (so capacity is bounded, not unbounded)
- **Batch writer** spills-then-drops on lane/global saturation (`GLOBAL_QUEUE_MAX` 900k; 3M in fast-lane).
- **Gate** applies a per-source EPS cap (`logGate.ts` `checkSourceRate`, `rate-blocked`/`rate-tighten`).
- **HTTP** `apiLimiter` 500/15min per `${ip}:${userId}`; `authLimiter` 5/15min; `aiSearchLimiter` 10/5min.
- **Per-tenant quota** `TENANT_DEFAULT_QUOTA` 10000/min between tenants sharing a server; skipped on a single-organisation install (0 = unlimited; per-tenant `api_quota_per_minute`).
- **Capacity monitor** exposes state/queueDepth/enqueueRate/drainRate at `/metrics` and `/api/health`.

### Sizing quick-reference
| Target sustained EPS | Starting point |
|---------------------:|----------------|
| ≤ 5k | single-host cluster (auto workers), `DB_POOL_MAX=50` |
| 5k–20k | single big host, 8 workers, `INGEST_SPOOL_ENABLED=true`, tune `COPY_POOL_SIZE`/`DB_MAX_CONNECTIONS` |
| 20k+ | multi-node + `INGEST_QUEUE_MODE=pg` + `CLUSTER_LEADER_ELECTION=true` + a DB with headroom (and optionally a read replica) |

> These are conservative starting points from a single 4-core measurement. **Validate against your own hardware and event mix before committing an SLA** — that sustained-load validation on production-representative hosts is the outstanding item for the assessment's 8.0 band.

---

## 8. Recovery procedures

### 8.1 Rolling restart / upgrade (no data loss)
1. Drain: stop feeding new events to the node (LB/health-check out) if multi-node.
2. `SIGTERM` the process. Graceful shutdown (`index.ts:862-965`): stops accepting connections → stops engines → stops ingest producers → releases leadership → **`batchLogWriter.flushAll()`** → **`spillAllLanes()`** to durable spool if the DB is unreachable. 30s hard-exit backstop.
3. Deploy the new build; start. **Boot replays the spool** (`index.ts:536-541`, idempotent `ON CONFLICT id`) and the durable queue redelivers any in-flight rows.
4. Multi-node: bring nodes back one at a time; leadership auto-transfers via the advisory lock.

### 8.2 Node crash (unclean)
- **Ingested events**: safe if `INGEST_QUEUE_MODE=pg` (LOGGED queue redelivers) and/or `INGEST_SPOOL_ENABLED=true` (disk spool replays at boot). Without either, only the in-memory lane contents (sub-second) are at risk.
- **Ingest nodes specifically**: `INGEST_SPOOL_ENABLED=true` also covers the forward backlog. Without it, a crash or redeploy while the manager is unreachable loses the node's entire in-memory forward buffer — up to 50,000 events **per tenant** — and beyond that cap the oldest are shed live. Both losses are counted in `exsiem_forward_buffer_dropped_total` (and folded into `exsiem_ingest_dropped_total`), so alert on either being non-zero.
- **Singletons**: if `CLUSTER_LEADER_ELECTION=true`, another node acquires the advisory lock within one poll (`CLUSTER_LEADER_POLL_MS`, ~15s) and resumes retention/tiering/etc. Nothing to do manually.
- **Cold-tier**: `sweepColdTmp()` clears any stale plaintext `.tmp` export left mid-write (`storageTieringEngine.ts:184-196`).
- **Staging table**: if `SYSLOG_STAGING_TABLE=true`, rows accepted but not yet drained are still in `security_logs_staging` after the restart (it is write-ahead logged) and the drain carries them into `security_logs`. Nothing to do manually.

### 8.3 Database failover
- With `DATABASE_REPLICA_URL` set, reads auto-fail-over to the primary if the replica dies (and vice-versa the replica is used again once healthy). For a **primary** failover, point `DATABASE_URL` at the promoted primary and restart the app; the durable queue + spool cover the gap. Idle-client handlers mean a brief DB bounce does not crash workers.

### 8.4 Connection exhaustion ("remaining connection slots reserved")
- The clamp (§6) prevents this at boot. If it still happens, PostgreSQL `max_connections` is lower than the app + admin + replication demand: **lower `DB_POOL_MAX`/`COPY_POOL_SIZE`/`CLUSTER_WORKERS`, or raise PostgreSQL `max_connections` and set `DB_MAX_CONNECTIONS` to match.** The boot log prints the resolved budget (`[DB] connection budget: …`).

### 8.5 Backup / restore
- Configuration (rules, playbooks, parsers, settings) can additionally be committed to a Git repository on a schedule — readable, diffable, and without secrets. It complements the database backup and does not restore by itself: [CONFIG_BACKUP_GIT.md](CONFIG_BACKUP_GIT.md).
- PostgreSQL is the system of record for everything except the transient in-memory/disk-spool buffers. Use standard `pg_dump`/PITR. `tests/backup-restore.sh` is a reference harness. Restore, then start the app; boot replays any spool.

### 8.6 Upgrade rollback
- ExSIEM schema changes are additive via `drizzle-kit push` / the `db:push` bootstrap (creates `pg_trgm`/`pgcrypto` first, exits non-zero on failure). **Before a production upgrade, snapshot the DB** (§8.5). To roll back: redeploy the previous build; if a migration must be reversed, restore the pre-upgrade snapshot. Validate the upgrade + rollback on a **staging clone of production** before the live window — automated coverage of the fresh-DB apply path lives in the `fresh-db-smoke` CI workflow and `tests/full-install-simulation.ts`, but a rollback drill on a production-representative host is an operator step.

---

## 9. Recommended production configurations

**Single-host SOC pilot**
```
NODE_ENV=production
# workers auto → min(cpus, 8)
DB_POOL_MAX=50
DB_MAX_CONNECTIONS=<postgres max_connections>
INGEST_SPOOL_ENABLED=true
INGEST_SPOOL_DIR=/var/lib/exsiem/spool
```

**Multi-node HA cluster**
```
NODE_ENV=production
CLUSTER_LEADER_ELECTION=true          # on EVERY node
CLUSTER_KEY=<shared secret>
INGEST_QUEUE_MODE=pg                   # durable, drained by all nodes
INGEST_SPOOL_ENABLED=true
DATABASE_URL=<primary>
DATABASE_REPLICA_URL=<replica>         # optional read offload + read HA
DB_MAX_CONNECTIONS=<postgres max_connections>   # sized for all nodes combined
DB_CLUSTER_NODE_COUNT=<number of nodes>         # on EVERY node — see below
```

`DB_CLUSTER_NODE_COUNT` is not optional on a multi-node install. Each node sizes
its pools inside `max_connections × 0.85 ÷ nodes`; left undeclared, every node
claims the whole 85% and together they oversubscribe the server ("sorry, too
many clients already" mid-ingest — the B39 live audit, and the 2026-10-13
four-node drill before the harness declared it). It is also the replay guard's
authoritative pod count (`docs/CONFIGURATION.md`). A declared topology that
cannot fit the measured ceiling refuses to start rather than failing under load.

**Air-gapped** — additionally: install offline (`install.sh --offline`, validates a pre-installed PostgreSQL and fails fast before host mutation), and the world-atlas map + `pg_trgm` bootstrap ship in-repo, so no outbound calls are needed.

---

## 9b. Multi-node cluster drill (`tools/bench-cluster.ts`)

The single-node bench in §7 cannot answer the questions that actually matter for HA: does concurrent draining stay exactly-once, is there ever more than one leader, and does an **unclean** leader death actually fail over? `tools/bench-cluster.ts` answers all three by spawning N **real OS processes**, each a genuine cluster member running the shipped primitives (`leaderElection`, `ingestQueue`, `ingestQueueDrain`, `batchLogWriter`) against one shared PostgreSQL.

```bash
DATABASE_URL=postgres://…  npx tsx tools/bench-cluster.ts 3 5000      # 3 nodes × 5k events
BENCH_SKIP_FAILOVER=1 npx tsx tools/bench-cluster.ts 4 20000          # capacity phases only
```

Every spawned node declares `DB_CLUSTER_NODE_COUNT` (the fleet size, or the value in your environment), so the drill runs the topology §9 prescribes. Its first four-node run on a stock 100-connection server did not — four nodes × 70 budgeted slots — and died of `sorry, too many clients already` with the drain timing out: the exact outage the setting prevents. Declared, the same four nodes fit that server at 20 slots each and starved instead (connect timeouts, the threshold-waiter queue filling, `DETECTION LOST` logged, drain timed out); at `max_connections = 300` (63 slots per node) every run completed — the 2026-10-13 figures in [BENCHMARKS.md](../BENCHMARKS.md) §7 are from that server. Size `max_connections` for the fleet (≈ 70 slots per single-worker node ÷ 0.85, plus the superuser reserve) or front PostgreSQL with PgBouncer before adding nodes.

Separate OS processes are the point: leadership is a PostgreSQL **session** advisory lock on a pinned connection, so failover depends on PostgreSQL noticing a dead backend. The drill uses `SIGKILL`, not `SIGTERM` — `SIGTERM` would run the graceful `stopLeaderElection()` unlock, which is the easy case. The hard case is a node that dies without unlocking, and each node runs in its own **process group** so the kill reaches the real worker (killing only the launcher pid leaves an orphan holding the lock, which makes the drill silently prove nothing).

**Measured — 4 vCPU / 16 GB host, PostgreSQL 16 stock, 3 nodes × 5,000 events:**

| | Result |
|---|---|
| Leaders at boot | **1** (across 3 processes) |
| Durable enqueue | 15,000 / 15,000 · **100,000 EPS** |
| Persisted / distinct ids | 15,000 / **15,000** — 0 duplicates, 0 lost |
| **Exactly-once under concurrent drain** | ✅ 3 nodes draining one queue |
| **Failover after unclean SIGKILL of the leader** | ✅ survivor promoted in **0.97 s / 1.35 s** across two runs (1,000 ms poll — i.e. roughly one poll interval; PostgreSQL frees the lock promptly on backend death and the next poll wins it) |
| Max concurrent leaders over the whole run | **1** (every transition replayed) |

**Scale-out — read this before quoting a capacity number.** At 1 node vs 4 nodes (20,000 events each) on the same box, durable-enqueue throughput rose (64,935 → 72,398 EPS) while the **end-to-end aggregate stayed flat (~7,700 → ~7,050 EPS)**. That is not a finding about the architecture: every simulated node here shares **one host's CPU and one PostgreSQL**, so the drain→COPY path saturates the shared database exactly as expected. The useful reading is a **sizing** one — *scale the database before adding ingest nodes* — and the harness prints that caveat itself so the number is not mistaken for a scale-out result. A true horizontal figure requires one member per **host** against a database with headroom.

The correctness invariants (exactly-once, single leader, promotion) **are** asserted and exit non-zero on violation, because they are properties of the code. Throughput is recorded, never asserted — it is hardware-dependent and would flake.

---

## 10. Honest limitations (what this runbook does NOT claim)

The following are operational-maturity milestones beyond the platform primitives above; they require validation on your hardware, not code changes:

- **Sustained-load validation on production-representative hosts** and a **true horizontal capacity benchmark** — one fleet member per host against a database with headroom. §9b establishes the coordination correctness and a single-host saturation point; it does not establish a scale-out curve, and says so in its own output.
- **Kill-the-primary (database) failover drills** and **upgrade/rollback drills** on staging clones. The kill-the-**leader** drill is now automated and repeatable (§9b); the database-failover equivalent is not.
- **Backup/restore RPO/RTO targets** formalized for your retention + storage tier. (Restore itself is implemented — `POST /api/soc/backups/secure/:id/restore`, superadmin-only, `merge` or `replace` — but an RPO/RTO commitment is a measurement on your infrastructure.)

These are the items standing between "controlled beta / SOC pilot" and "enterprise candidate." The HA primitives to build them on are all present and documented above.
