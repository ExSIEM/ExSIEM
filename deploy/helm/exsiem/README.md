# ExSIEM Helm chart

Deploys the ExSIEM application pods to Kubernetes: a Deployment (schema
migration as an init container), a ClusterIP Service for the UI/API, an
optional LoadBalancer Service for the ingest listeners, an optional Ingress,
a Secret (or your own), a ConfigMap, a PVC for the ingest spool and backups, a
ServiceAccount and an optional HPA.

**Not bundled:** PostgreSQL and ClickHouse. Bring a managed PostgreSQL 16 or an
operator-managed cluster; [`docs/HA_AND_RECOVERY.md`](../../../docs/HA_AND_RECOVERY.md)
§6 and §8 describe what the app expects of it (connection budget, read
replica, backups/PITR, failover). ClickHouse is optional (`clickhouse.enabled`).

Requires Helm ≥ 3.10 (uses `fromJsonArray`) and Kubernetes ≥ 1.25.

## Install

```bash
# 1. An image. This repository's CI publishes none — build deploy/Dockerfile:
docker build -f deploy/Dockerfile -t registry.example.com/exsiem:$(cat VERSION) .
docker push registry.example.com/exsiem:$(cat VERSION)

# 2. The three settings with no safe default, as a Secret (never in a values file):
kubectl create namespace siem
kubectl -n siem create secret generic exsiem-secrets \
  --from-literal=DATABASE_URL='postgresql://exsiem_user:PASSWORD@pg-primary.db.svc:5432/exsiem_db?sslmode=require' \
  --from-literal=SESSION_SECRET="$(openssl rand -base64 64)" \
  --from-literal=FIELD_ENCRYPTION_KEY="$(openssl rand -base64 32)"

# 3. Install. values-example.yaml is a complete two-replica production install.
helm upgrade --install exsiem deploy/helm/exsiem -n siem \
  --set image.repository=registry.example.com/exsiem \
  --set secrets.existingSecret=exsiem-secrets \
  --set config.publicBaseUrl=https://siem.example.com \
  --set ingress.enabled=true --set 'ingress.hosts[0].host=siem.example.com'
```

Then register the first admin at `/register`. Registration is accepted only
from a loopback or private address as the app sees it (`TRUSTED_PROXY_HOPS`
decides how); `kubectl port-forward svc/exsiem 5000:5000` always qualifies.

Any `replicaCount` is safe on first install against an **empty** database: the
migrate init container takes a cluster-wide advisory lock around the whole
schema push, so a second pod waits and then finds the work recorded
(`values.yaml`, EXSIEM-106-005).

## What must be set

| Setting | Env var | Why |
|---|---|---|
| Secret key `DATABASE_URL` (or `postgresql.externalUrl`) | `DATABASE_URL` | The database. Required. |
| Secret key `SESSION_SECRET` (or `secrets.sessionSecret`) | `SESSION_SECRET` | Cookie signing. The server refuses to boot without it. |
| Secret key `FIELD_ENCRYPTION_KEY` (or `secrets.fieldEncryptionKey`) | `FIELD_ENCRYPTION_KEY` | Master key for credentials at rest, the audit seal and agent-action signatures. Its own value: the server refuses to start when it is unset or equal to `SESSION_SECRET`. |
| `config.publicBaseUrl` | `PUBLIC_BASE_URL` | The mobile-app QR code and every agent installer are minted from it. Unset, the app guesses per request — on a pod network, a pod IP. |
| `secrets.vapidPublicKey` / `.vapidPrivateKey` (or Secret keys `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY`), `config.vapidEmail` | `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, `VAPID_EMAIL` | The Mobile App's web-push key pair; every phone that enables offense alerts is bound to it. Mint one with `npx web-push generate-vapid-keys`. Unset, each pod mints its own at every start: alerts stop after a restart, and with more than one replica a phone works only with the pod it enrolled on. |
| `config.trustedProxyHops` | `TRUSTED_PROXY_HOPS` | `1` behind one Ingress controller (default). `0` if clients reach the Service directly. Wrong in either direction is a security or a rate-limit problem. |
| `persistence.*` | `BACKUP_DIR`, `INGEST_SPOOL_DIR` | The in-app Backup & Recovery dashboard writes to `<mountPath>/backups`; the durable ingest spool (what keeps acked events across a SIGTERM) lives in `<mountPath>/spool`. |
| `image.repository` | — | No image is published; point at yours. `image.tag` defaults to the chart `appVersion`. |

The full environment-variable reference is
[`docs/CONFIGURATION.md`](../../../docs/CONFIGURATION.md); anything not
surfaced as a value goes in `config.extra` (plain) or `secrets.extra` /
your existing Secret (sensitive).

## Secrets

Set `secrets.existingSecret` to the name of a Secret whose **keys are the env
var names** — `DATABASE_URL`, `SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, and
optionally `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, `DATABASE_REPLICA_URL`, `EXSIEM_COLD_MASTER_KEY`,
`CLICKHOUSE_PASSWORD`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
`SENDGRID_API_KEY`, `CLUSTER_KEY`, `AGENT_MANIFEST_SIGNING_KEY`. The pod reads
it with `envFrom`, so any key you add is an env var. When it is set the chart
renders no Secret of its own.

Otherwise the chart writes one Opaque Secret from `postgresql.externalUrl`,
`postgresql.replicaUrl`, `secrets.sessionSecret`, `secrets.fieldEncryptionKey`,
`secrets.coldMasterKey`, `secrets.vapidPublicKey`, `secrets.vapidPrivateKey`,
`clickhouse.password` and `secrets.extra`. Nothing from
those values is ever templated into the ConfigMap —
`tests/helm-chart.test.ts` checks that by planting values and rendering.

## Ingest listeners

| Listener | Port | Where |
|---|---|---|
| Syslog UDP / TCP | 5514 | `<release>-ingest` Service |
| NetFlow v5/v9 | 2055/udp | `<release>-ingest` Service |
| IPFIX | 4739/udp | `<release>-ingest` Service |
| Beats (Lumberjack) | 5044/tcp | `<release>-ingest` Service |
| OTLP/gRPC (off by default) | 4317/tcp | `<release>-ingest` Service |
| HEC `/services/collector`, OTLP/HTTP `/v1/logs`, endpoint agents | HTTP port | Ingress / `<release>` Service |

The ingest Service defaults to `LoadBalancer` with `externalTrafficPolicy:
Local` so senders keep their source address: the syslog trust gate accepts
unmatched senders only from private/reserved space and events are attributed
by source IP, and `Cluster` would SNAT every sender to a node IP. One Service
carrying UDP and TCP needs a load balancer that accepts mixed protocols
(Kubernetes ≥ 1.26 and cloud support); `ingestService.mixedProtocol: false`
renders `-ingest-udp` and `-ingest-tcp` instead.

## Replicas and HA

Sessions live in PostgreSQL, so no sticky sessions. Above one replica (or with
autoscaling) the chart sets `CLUSTER_LEADER_ELECTION=true` — a Postgres
advisory lock elects one pod to run the singleton engines and failover is
automatic ([`docs/HA_AND_RECOVERY.md`](../../../docs/HA_AND_RECOVERY.md) §3).
For durable ingest across pod restarts set `config.ingestQueueMode: pg` (§4).

The data volume is one PVC. A `ReadWriteOnce` claim cannot follow pods across
nodes, so with more than one replica use a `ReadWriteMany` storage class, or
disable persistence and rely on the `pg` queue (the spool then lives in an
`emptyDir` and dies with the pod). With a RWO claim the Deployment strategy
defaults to `Recreate` — a surge pod could never mount the volume the old pod
holds, and the rollout would hang.

Every pod adds `config.clusterWorkers × ~4` PostgreSQL connections; set
`DB_MAX_CONNECTIONS` (in `config.extra`) to the real `max_connections` so the
per-worker pools are budgeted against it (§6).

The ConfigMap declares the fleet size for you: **`DB_CLUSTER_NODE_COUNT`** is
rendered at every replica count from the most pods the release can run —
`autoscaling.maxReplicas` when the HPA is in charge, `replicaCount` otherwise.
Two things read it and neither may be left to guess:

- Each pod sizes its connection pools inside `max_connections × 0.85 ÷ nodes`,
  so two pods cannot jointly oversubscribe the server (§6). **If the declared
  topology cannot fit the ceiling, a production pod refuses to start and names
  the `max_connections` it needs** — raise it (or lower `config.clusterWorkers`,
  or front PostgreSQL with PgBouncer) rather than letting the fleet exhaust the
  server under load.
- The one-time-artifact replay guard (TOTP codes, SAML assertion ids, OIDC
  `jti`) refuses an artifact when its shared store fails, unless the process is
  provably alone. It never treats a pod as alone: Kubernetes injects
  `KUBERNETES_SERVICE_HOST`, and a rolling update runs the new pod beside the
  old one even at one replica.

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `1` | App pods. Turns on leader election above 1. Ignored with autoscaling. |
| `image.repository` / `image.tag` / `image.pullPolicy` | `exsiem` / chart `appVersion` / `IfNotPresent` | Build `deploy/Dockerfile`; no image is published. |
| `imagePullSecrets` | `[]` | Registry credentials. |
| `nameOverride` / `fullnameOverride` | `""` | Resource naming. |
| `serviceAccount.create` / `.name` / `.annotations` / `.automountServiceAccountToken` | `true` / `""` / `{}` / `false` | The app never calls the Kubernetes API. |
| `podAnnotations` / `podLabels` | `{}` | Extra pod metadata. |
| `podSecurityContext` | non-root uid/gid/fsGroup 1001, RuntimeDefault seccomp | `deploy/Dockerfile` runs as uid 1001; the root Dockerfile as 1000 — change all three together. |
| `securityContext` | no privilege escalation, all capabilities dropped | Container security context (also used by the init containers). |
| `command` / `args` | `[]` / `["node", "dist/index.js"]` | Empty `command` keeps the image ENTRYPOINT (tini). The default args skip `deploy/entrypoint.sh`, whose `pg_isready` wait assumes a host named `postgres`. |
| `terminationGracePeriodSeconds` | `60` | Graceful shutdown flushes and spills to the spool with a 30 s hard backstop. |
| `strategy` | `{}` | Empty → `Recreate` with a RWO volume, `RollingUpdate` (surge 1, unavailable 0) otherwise. |
| `postgresql.externalUrl` | `""` | `DATABASE_URL`, written into the chart Secret. Leave empty with `existingSecret`. |
| `postgresql.replicaUrl` | `""` | `DATABASE_REPLICA_URL` for lag-tolerant reads. |
| `secrets.existingSecret` | `""` | Pre-created Secret with env-var-named keys. |
| `secrets.sessionSecret` / `.fieldEncryptionKey` / `.coldMasterKey` | `""` | `SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_COLD_MASTER_KEY`. |
| `secrets.vapidPublicKey` / `.vapidPrivateKey` | `""` | `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY` — one web-push key pair for every pod. |
| `secrets.extra` | `{}` | Further secret env vars for the chart Secret. |
| `config.port` | `5000` | HTTP port inside the pod (`PORT`). |
| `config.publicBaseUrl` | `""` | `PUBLIC_BASE_URL`. |
| `config.vapidEmail` | `""` | `VAPID_EMAIL` (the app's default when empty: `mailto:admin@exsiem.local`). |
| `config.trustedProxyHops` | `1` | `TRUSTED_PROXY_HOPS`. |
| `config.clusterWorkers` | `"2"` | `CLUSTER_WORKERS`. `auto` reads the host's cores, not the pod's limit. |
| `config.leaderElection` | `false` | Force `CLUSTER_LEADER_ELECTION=true` (automatic above one replica). |
| `config.ingestQueueMode` | `""` | `INGEST_QUEUE_MODE`: `pg` for the durable multi-pod queue. |
| `config.ingestSpoolEnabled` | `true` | `INGEST_SPOOL_ENABLED`. |
| `config.offline` | `false` | `EXSIEM_OFFLINE=true` for air-gapped clusters. |
| `config.osvMirrorEcosystems` | `auto,starter` | `OSV_MIRROR_ECOSYSTEMS`: what the local vulnerability mirror keeps. The default downloads the starter set (about 1 GB, mostly Ubuntu) in the background once the leader pod is up and adds the releases the fleet runs; `auto` alone downloads only those. Needs room on the data volume (see `persistence.size`) — the advisories themselves live in PostgreSQL, the download is staged in the pod's temp directory (`TMPDIR`). Air-gapped (`config.offline`): copy the OSV `.zip` archives into `<persistence.mountPath>/osv-import` (`OSV_MIRROR_IMPORT_DIR`). |
| `config.extra` | `{}` | Further plain env vars. Never a secret. |
| `clickhouse.enabled` / `.url` / `.user` / `.database` / `.password` | `false` / … | `CLICKHOUSE_URL`, `CLICKHOUSE_USER`, `CLICKHOUSE_DB`; the password goes to the Secret. |
| `ingest.syslog.enabled` / `.udpPort` / `.tcpPort` | `true` / `5514` / `5514` | `SYSLOG_ENABLED`, `SYSLOG_PORT`, `SYSLOG_TCP_PORT`. |
| `ingest.netflow.enabled` / `.port` | `true` / `2055` | `NETFLOW_PORT`; `enabled` only controls Service exposure. |
| `ingest.ipfix.enabled` / `.port` | `true` / `4739` | `IPFIX_PORT`; as above. |
| `ingest.beats.enabled` / `.port` | `true` / `5044` | `BEATS_ENABLED`, `BEATS_PORT`. |
| `ingest.otlpGrpc.enabled` / `.port` | `false` / `4317` | `ENABLE_OTLP_GRPC`, `OTLP_GRPC_PORT` (h2c). |
| `persistence.enabled` / `.existingClaim` / `.storageClass` / `.accessModes` / `.size` / `.mountPath` / `.annotations` / `.initDirs` | `true` / `""` / `""` / `[ReadWriteOnce]` / `20Gi` / `/var/lib/exsiem` / `{}` / `true` | The data volume. `initDirs` creates `backups/` (0700), `spool/`, `cold/`, `frozen/`, `uploads/` on it. |
| `migration.enabled` / `.command` / `.resources` | `true` / `node tools/db-push.cjs --force` / `{}` | Schema push init container. |
| `service.type` / `.port` / `.nodePort` / `.annotations` | `ClusterIP` / `5000` / `""` / `{}` | HTTP Service. |
| `ingestService.enabled` / `.type` / `.annotations` / `.loadBalancerIP` / `.loadBalancerSourceRanges` / `.externalTrafficPolicy` / `.mixedProtocol` / `.exposeHttp` | `true` / `LoadBalancer` / `{}` / `""` / `[]` / `Local` / `true` / `false` | Ingest Service(s). |
| `ingress.enabled` / `.className` / `.annotations` / `.hosts` / `.tls` | `false` / … | Standard networking.k8s.io/v1 Ingress. |
| `resources` | 500m / 1Gi requests, 4Gi limit | Raise CPU together with `config.clusterWorkers`. |
| `probes.startup` / `.liveness` / `.readiness` | `/api/health` (30×10 s) / `/api/liveness` / `/api/readiness` | Readiness is `/api/readiness`, not `/api/health`: it answers 503 until the built-in correlation rules are loaded and while ingest capacity is critical, so a pod joins the Service only once events it accepts will actually be correlated (EXSIEM-106-005). Liveness stays `/api/liveness` — alive even when degraded, so a database outage drains the pod rather than restarting it. |
| `autoscaling.enabled` / `.minReplicas` / `.maxReplicas` / `.targetCPUUtilizationPercentage` / `.targetMemoryUtilizationPercentage` | `false` / `2` / `5` / `70` / `""` | HPA (autoscaling/v2). |
| `extraEnv` / `extraEnvFrom` / `extraVolumes` / `extraVolumeMounts` | `[]` | Raw additions to the container spec. |
| `nodeSelector` / `tolerations` / `affinity` / `topologySpreadConstraints` / `priorityClassName` | `{}` / `[]` / `{}` / `[]` / `""` | Scheduling. |

## Versioning

`Chart.yaml`'s `appVersion` tracks the repo `VERSION` file. Helm cannot read a
file at template time, so it is a literal, and `tools/release-notes.mjs` — the
only thing allowed to write `VERSION` — writes it in the same pass. The gate
`tests/helm-chart.test.ts` fails the suite when the two disagree (they sat nine
releases apart before the tool learned the chart). `version` (the chart's own)
is bumped by hand when the templates or values change.

## What the gate checks

`npx tsx tests/helm-chart.test.ts` — with `helm` on PATH (or `HELM=/path`)
it runs `helm lint` and `helm template` with the defaults and with
`values-example.yaml`; without it, it reads the files: every `.Values.*` a
template references exists in `values.yaml` and every `values.yaml` leaf is
read by a template, every key in `values-example.yaml` exists, `appVersion`
equals `VERSION`, every `[first-run]` setting in `.env.example` reaches the
Secret/ConfigMap templates or this README, the readiness probe is
`/api/readiness`, and the ConfigMap template reads nothing secret-bearing.
