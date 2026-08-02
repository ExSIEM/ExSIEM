# PostgreSQL Resilience — architecture and verified behavior

ExSIEM treats a PostgreSQL outage as a **degradation, never a failure cascade**.
Every layer below was live-drilled on 2026-08-02: the postmaster was SIGKILLed
under a running 4-worker cluster and every claim in this document was observed,
not assumed.

## What happens when PostgreSQL dies

| Layer | Behavior | Where |
|---|---|---|
| Worker processes | **Survive.** Every pool (main, COPY, interactive, replica) carries an `'error'` listener; node-postgres emits `'error'` on the Pool when an idle backend dies, and unhandled that event kills the worker. | `server/db.ts` |
| `/api/health` | **Fails closed**: `503 {"status":"degraded"}` the moment the DB probe fails, so a load balancer stops routing to the node. Probed on the isolated interactive pool so analytics saturation cannot fake an outage. | `server/routes/health.ts` |
| `/api/readiness`, `/ready` | 503 — node leaves rotation. `/alive`, `/api/liveness` stay 200 (the process is alive; do not restart it). | `server/routes/health.ts` |
| Log ingest | **Zero-drop.** Inserts throw → the durable disk spool engages → events replay when the DB returns (at-least-once, restart-safe). The only loss is a counted, disk-bound eviction. | `server/batchLogWriter.ts`, `tests/ingest-outage-spill.test.ts` |
| Recovery | **Transparent.** When PostgreSQL returns, pools reconnect on demand; health goes 200 again with **no application restart**. | drilled live |

## How PostgreSQL itself comes back

- **Production (systemd)** — `scripts/pg-tune.sh` installs a drop-in:
  `Restart=always` + `RestartSec=5` (an OOM-killed SIEM database must return;
  an operator's explicit `systemctl stop` is still respected) and
  `TimeoutStartSec=600` (the 90s default kills PostgreSQL *mid-WAL-replay*
  after an unclean kill and crash-loops it forever).
- **Dev containers** — the platform checkpoint/restores containers with a
  SIGKILL to the postmaster, and any background watchdog dies with the same
  event, so the heal lives in harness hooks instead: `tools/ensure-postgres.sh`
  (SessionStart + before every shell command; ~60ms no-op when healthy).
  In the drill it healed a real SIGKILL so fast the application logged zero
  errors.

## Re-running the drill

```bash
# one shell invocation, so the dev-container heal hook can't interfere:
PGPID=$(head -1 /var/lib/postgresql/16/main/postmaster.pid)
kill -9 $PGPID; sleep 4
curl -s -w ' [%{http_code}]' http://localhost:5000/api/health   # expect 503 degraded
pgrep -fc 'dist/index.js'                                       # expect unchanged count
pg_ctlcluster 16 main start; sleep 4
curl -s -w ' [%{http_code}]' http://localhost:5000/api/health   # expect 200 healthy
```

Gate invariant **#674** pins the pool listeners and the fail-closed health
check; `tests/ingest-outage-spill.test.ts` pins the zero-drop spool.
