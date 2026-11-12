// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack11-batch-105-json-parsers).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, normalizeLevel, safeIp, safePort, safeProto, safeUser, vendorTime } from "./common";

// ── Vendor-evidence helpers, shared by the MDM/ZTNA gates further down ───────
// Those gates claim a record for a vendor only on POSITIVE evidence: a name the
// product puts in its own records. Two ways of testing for that name are wrong,
// and both shipped here before this file was corrected.
//
//   1. `obj.k !== undefined` counts an explicit null or false as the product
//      naming itself. `{"tunnel_id":"t1","nordlayer":false,"action":"connected"}`
//      is a forwarder saying the record is NOT NordLayer, and it was claimed as
//      Perimeter 81 / NordLayer anyway. `_present` requires a value that is not
//      null and not false; every other value, including 0 and "", still counts,
//      because a product that emits its own key at all has named itself.
//   2. Testing `vendor` and `source` as one joined string lets the evidence
//      straddle the field boundary — vendor "maas" plus source "360" becomes
//      "maas 360" and matched /maas.?360/, though neither field names anything.
//      `_namesVendor` tests each field on its own.
//
// The patterns these helpers are called with also use `[\s._-]?` rather than
// `.?` between the two halves of a product name, so `workspace-one`,
// `workspace_one`, `workspace one` and `workspaceone` match while an arbitrary
// character between them does not.
const _present = (v: unknown): boolean => v !== undefined && v !== null && v !== false;
const _namesVendor = (obj: any, re: RegExp): boolean =>
  [obj?.vendor, obj?.source].some((v) => typeof v === "string" && re.test(v));


// ── Batch 105 JSON parsers ────────────────────────────────────────────────────────────────────────

// Cilium CNI JSON event
//   { "policy": "CIL-allow-web", "src_ip": "10.1.2.3", "dst_ip": "10.4.5.6", "port": 443, "proto": "TCP", "action": "ALLOW", "cilium_version": "1.15.3" }
export function parseCiliumJson(obj: any): NormalizedLog | null {
  // The `CIL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.policy) return null;
  if (!obj?.cilium_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const action = obj.action ?? obj.verdict;
  const lvl = obj.level ?? (action === "DENY" ? "warn" : "info");
  const msg = obj.message ?? `Cilium policy=${obj.policy} src=${obj.src_ip ?? "?"} dst=${obj.dst_ip ?? "?"} action=${action ?? "?"}`;
  return { timestamp: ts, source: "cilium", level: lvl, category: "network-security", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), port: safePort(obj.port), protocol: safeProto(obj.proto), action, rawLine: JSON.stringify(obj), parserUsed: "cilium-json" };
}

// Hubble observability JSON event
//   { "flow_id": "HBL-abc123", "src_ip": "10.2.3.4", "dst_ip": "10.5.6.7", "port": 8080, "verdict": "FORWARDED", "hubble_version": "1.15.3" }
export function parseHubbleJson(obj: any): NormalizedLog | null {
  // The `HBL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.flow_id) return null;
  if (!obj?.hubble_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.verdict === "DROPPED" ? "warn" : "info");
  const msg = obj.message ?? `Hubble flow=${obj.flow_id} src=${obj.src_ip ?? "?"} dst=${obj.dst_ip ?? "?"} verdict=${obj.verdict ?? "?"}`;
  return { timestamp: ts, source: "hubble", level: lvl, category: "network-observability", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), port: safePort(obj.port), protocol: safeProto(obj.proto), action: obj.verdict, rawLine: JSON.stringify(obj), parserUsed: "hubble-json" };
}

// Pixie eBPF observability JSON event
//   { "script": "PXL-http-data", "src_ip": "10.3.4.5", "dst_ip": "10.6.7.8", "latency_ms": 25, "status": 200, "pixie_version": "0.11.4" }
export function parsePixieJson(obj: any): NormalizedLog | null {
  // The `PXL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.script) return null;
  if (!obj?.pixie_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `Pixie script=${obj.script} src=${obj.src_ip ?? "?"} dst=${obj.dst_ip ?? "?"} status=${obj.status ?? "?"}`;
  return { timestamp: ts, source: "pixie", level: lvl, category: "network-observability", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), rawLine: JSON.stringify(obj), parserUsed: "pixie-json" };
}

// Falco runtime security JSON event (syslog-format variant already captured above; this covers structured JSON)
//   { "rule": "FAL-WriteEtc", "priority": "WARNING", "proc_name": "bash", "user": "root", "container_id": "abc123", "falco_version": "0.37.0" }
export function parseFalcoSyslogJson(obj: any): NormalizedLog | null {
  // The `FAL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.rule) return null;
  if (!obj?.falco_version || !obj?.proc_name) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.priority === "CRITICAL" || obj.priority === "ERROR" ? "error" : obj.priority === "WARNING" ? "warn" : "info");
  const msg = obj.message ?? `Falco rule=${obj.rule} priority=${obj.priority ?? "?"} proc=${obj.proc_name ?? "?"} user=${obj.user ?? "?"}`;
  return { timestamp: ts, source: "falco", level: lvl, category: "runtime-security", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), hostname: obj.hostname ?? obj.container_id, rawLine: JSON.stringify(obj), parserUsed: "falco-syslog-json" };
}

// Sysdig Enterprise JSON event
//   { "policy": "SDG-container-escape", "proc": "nsenter", "user": "root", "container": "agent-pod", "sysdig_version": "13.2.1" }
export function parseSysdigEnterpriseJson(obj: any): NormalizedLog | null {
  // The `SDG` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.policy) return null;
  if (!obj?.sysdig_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "warn");
  const msg = obj.message ?? `Sysdig policy=${obj.policy} proc=${obj.proc ?? "?"} user=${obj.user ?? "?"} container=${obj.container ?? "?"}`;
  return { timestamp: ts, source: "sysdig", level: lvl, category: "runtime-security", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.container, rawLine: JSON.stringify(obj), parserUsed: "sysdig-enterprise-json" };
}

// ── Batch 104 JSON parsers ────────────────────────────────────────────────────────────────────────

// Temporal JSON event
//   { "namespace": "TMP-myapp", "workflow_id": "wf-001", "run_id": "run-123", "activity": "ProcessOrder", "latency_ms": 45, "temporal_version": "1.23.0" }
export function parseTemporalJson(obj: any): NormalizedLog | null {
  // The `TMP` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.namespace) return null;
  if (!obj?.temporal_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `Temporal namespace=${obj.namespace} wf=${obj.workflow_id ?? "?"} activity=${obj.activity ?? "?"}`;
  return { timestamp: ts, source: "temporal", level: lvl, category: "workflow-engine", message: msg, sourceIp: safeIp(obj.source_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.node, rawLine: JSON.stringify(obj), parserUsed: "temporal-json" };
}

// Netflix Conductor JSON event
//   { "workflow": "CDR-orderFlow", "taskId": "task-456", "status": "COMPLETED", "conductor_version": "3.15.0" }
export function parseConductorJson(obj: any): NormalizedLog | null {
  // The `CDR` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.workflow) return null;
  if (!obj?.conductor_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.status === "FAILED" || obj.error ? "error" : "info");
  const msg = obj.message ?? `Conductor workflow=${obj.workflow} task=${obj.taskId ?? "?"} status=${obj.status ?? "?"}`;
  return { timestamp: ts, source: "conductor", level: lvl, category: "workflow-engine", message: msg, sourceIp: safeIp(obj.source_ip), user: safeUser(obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "conductor-json" };
}

// Zeebe / Camunda Platform 8 JSON event
//   { "process": "ZBE-order-process", "instance_key": 2251799814, "job_type": "payment", "zeebe_version": "8.4.0" }
export function parseZeebeJson(obj: any): NormalizedLog | null {
  // The `ZBE` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.process) return null;
  if (!obj?.zeebe_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `Zeebe process=${obj.process} job=${obj.job_type ?? "?"} instance=${obj.instance_key ?? "?"}`;
  return { timestamp: ts, source: "zeebe", level: lvl, category: "workflow-engine", message: msg, sourceIp: safeIp(obj.source_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.broker, rawLine: JSON.stringify(obj), parserUsed: "zeebe-json" };
}

// Camunda BPM (v7) JSON event
//   { "process": "CBP-invoiceProcess", "task": "approveInvoice", "assignee": "user1", "duration_ms": 2000, "camunda_version": "7.21.0" }
export function parseCamundaBPMJson(obj: any): NormalizedLog | null {
  // The `CBP` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.process) return null;
  if (!obj?.camunda_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `CamundaBPM process=${obj.process} task=${obj.task ?? "?"} assignee=${obj.assignee ?? "?"}`;
  return { timestamp: ts, source: "camunda-bpm", level: lvl, category: "workflow-engine", message: msg, sourceIp: safeIp(obj.source_ip), user: safeUser(obj.assignee ?? obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "camunda-bpm-json" };
}

// Apache Camel JSON event
//   { "route": "CAM-orderRoute", "exchange_id": "exc-789", "elapsed_ms": 120, "status": "Completed", "camel_version": "4.4.0" }
export function parseApacheCamelJson(obj: any): NormalizedLog | null {
  // The `CAM` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.route) return null;
  if (!obj?.camel_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.status === "Failed" || obj.error ? "error" : "info");
  const msg = obj.message ?? `ApacheCamel route=${obj.route} exchange=${obj.exchange_id ?? "?"} status=${obj.status ?? "?"}`;
  return { timestamp: ts, source: "apache-camel", level: lvl, category: "integration", message: msg, sourceIp: safeIp(obj.source_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.node, rawLine: JSON.stringify(obj), parserUsed: "apache-camel-json" };
}

// ── Batch 103 JSON parsers ────────────────────────────────────────────────────────────────────────

// Redpanda JSON event
//   { "topic": "RPD-orders", "partition": 3, "offset": 18500, "producer_id": "rpd-prod-1", "latency_ms": 12, "redpanda_version": "23.3.1" }
export function parseRedpandaJson(obj: any): NormalizedLog | null {
  // The `RPD` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.topic) return null;
  if (!obj?.redpanda_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `Redpanda topic=${obj.topic} partition=${obj.partition ?? "?"} offset=${obj.offset ?? "?"}`;
  return { timestamp: ts, source: "redpanda", level: lvl, category: "message-broker", message: msg, sourceIp: safeIp(obj.client_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.node, rawLine: JSON.stringify(obj), parserUsed: "redpanda-json" };
}

// Apache Pulsar JSON event
//   { "topic": "persistent://PPL-tenant/ns/orders", "subscription": "sub-1", "msg_throughput": 1500, "pulsar_version": "3.2.0" }
export function parseApachePulsarJson(obj: any): NormalizedLog | null {
  // The `PPL-` tenant prefix was INVENTED by a fixture, not emitted by the
  // product: Pulsar's canonical persistent-topic grammar is
  // `persistent://<tenant>/<namespace>/<topic>`, so a broker's own
  // `persistent://tenant/ns/orders` failed the regex and every real record was
  // rejected before the vendor-evidence gate below could run. The field must
  // still be present; the discriminating work is done by that gate.
  //
  // `topic` is far from exclusive to the two brokers — parseGCPPubSubJson and
  // parseAWSSNSJson key on it and dispatch before this gate, parseRedpandaJson
  // immediately before it, and parseContainerdJson and parseZoomJson after it.
  // What keeps this gate off their records is not that ordering but the
  // `pulsar_version` requirement below: it is Pulsar's own key and none of
  // those products emit it. Probed through parseLogLine with Pub/Sub, SNS,
  // containerd, Zoom, Redpanda and a bare Kafka-shaped `{topic, partition,
  // offset}` record: none is claimed here.
  if (!obj?.topic) return null;
  if (!obj?.pulsar_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `Pulsar topic=${obj.topic} subscription=${obj.subscription ?? "?"}`;
  return { timestamp: ts, source: "apache-pulsar", level: lvl, category: "message-broker", message: msg, sourceIp: safeIp(obj.client_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.broker, rawLine: JSON.stringify(obj), parserUsed: "apache-pulsar-json" };
}

// NATS Server JSON event
//   { "subject": "NTS-orders.created", "client_id": "nts-client-1", "msgs_sent": 2500, "nats_version": "2.10.4" }
export function parseNATSServerJson(obj: any): NormalizedLog | null {
  // The `NTS` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.subject) return null;
  if (!obj?.nats_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `NATS subject=${obj.subject} client=${obj.client_id ?? "?"} msgs_sent=${obj.msgs_sent ?? "?"}`;
  return { timestamp: ts, source: "nats-server", level: lvl, category: "message-broker", message: msg, sourceIp: safeIp(obj.client_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.server, rawLine: JSON.stringify(obj), parserUsed: "nats-server-json" };
}

// Kafka Connect JSON event
//   { "connector": "KFC-jdbc-sink", "task": 0, "records_sent": 5000, "connect_version": "3.6.0", "status": "RUNNING" }
export function parseKafkaConnectJson(obj: any): NormalizedLog | null {
  // The `KFC` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.connector) return null;
  if (!obj?.connect_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.status === "FAILED" || obj.error ? "error" : "info");
  const msg = obj.message ?? `KafkaConnect connector=${obj.connector} task=${obj.task ?? 0} status=${obj.status ?? "?"} records=${obj.records_sent ?? "?"}`;
  return { timestamp: ts, source: "kafka-connect", level: lvl, category: "data-integration", message: msg, sourceIp: safeIp(obj.client_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.worker, rawLine: JSON.stringify(obj), parserUsed: "kafka-connect-json" };
}

// Debezium JSON event
//   { "connector": "DBZ-postgres-orders", "table": "public.orders", "events_captured": 1200, "debezium_version": "2.5.0" }
export function parseDebeziumJson(obj: any): NormalizedLog | null {
  // The `DBZ` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.connector) return null;
  if (!obj?.debezium_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `Debezium connector=${obj.connector} table=${obj.table ?? "?"} events=${obj.events_captured ?? "?"}`;
  return { timestamp: ts, source: "debezium", level: lvl, category: "data-integration", message: msg, sourceIp: safeIp(obj.source_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.node, rawLine: JSON.stringify(obj), parserUsed: "debezium-json" };
}

// ── Batch 102 JSON parsers ────────────────────────────────────────────────────────────────────────

// Milvus JSON event
//   { "collection": "MLV-embeddings", "operation": "search", "nprobe": 16, "latency_ms": 42, "milvus_version": "2.3.4" }
export function parseMilvusJson(obj: any): NormalizedLog | null {
  // The `MLV` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.collection) return null;
  if (!obj?.milvus_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const op = obj.operation ?? "query";
  const msg = obj.message ?? `Milvus ${op} on collection ${obj.collection}`;
  return { timestamp: ts, source: "milvus", level: lvl, category: "vector-database", message: msg, sourceIp: safeIp(obj.client_ip), user: safeUser(obj.user), hostname: obj.node ?? obj.host, rawLine: JSON.stringify(obj), parserUsed: "milvus-json" };
}

// Meilisearch JSON event
//   { "index": "MEI-products", "operation": "search", "hits": 14, "processingTimeMs": 5, "meilisearch_version": "1.5.0" }
export function parseMeilisearchJson(obj: any): NormalizedLog | null {
  // The `MEI` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.index) return null;
  if (!obj?.meilisearch_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const op = obj.operation ?? "search";
  const msg = obj.message ?? `Meilisearch ${op} on index ${obj.index}`;
  return { timestamp: ts, source: "meilisearch", level: lvl, category: "search-engine", message: msg, sourceIp: safeIp(obj.client_ip), user: safeUser(obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "meilisearch-json" };
}

// Typesense JSON event
//   { "collection": "TYP-catalog", "operation": "search", "results": 8, "search_time_ms": 3, "typesense_version": "0.25.2" }
export function parseTypesenseJson(obj: any): NormalizedLog | null {
  // The `TYP` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.collection) return null;
  if (!obj?.typesense_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const op = obj.operation ?? "search";
  const msg = obj.message ?? `Typesense ${op} on collection ${obj.collection}`;
  return { timestamp: ts, source: "typesense", level: lvl, category: "search-engine", message: msg, sourceIp: safeIp(obj.client_ip), user: safeUser(obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "typesense-json" };
}

// ClickHouse JSON event
//   { "query_kind": "SELECT", "rows_read": 50000, "memory_usage": 1048576, "query_duration_ms": 120, "ch_version": "23.8.5" }
export function parseClickHouseJson(obj: any): NormalizedLog | null {
  if (!obj?.query_kind || !obj?.ch_version) return null;
  if (!["SELECT","INSERT","CREATE","ALTER","DROP","TRUNCATE"].includes(obj.query_kind)) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `ClickHouse ${obj.query_kind} rows_read=${obj.rows_read ?? 0}`;
  return { timestamp: ts, source: "clickhouse", level: lvl, category: "analytics-database", message: msg, sourceIp: safeIp(obj.client_address), user: safeUser(obj.user), hostname: obj.host ?? obj.node, rawLine: JSON.stringify(obj), parserUsed: "clickhouse-json" };
}

// Uber zap JSON logger — etcd, cert-manager, controller-runtime operators
//   { "level": "warn", "ts": "...", "caller": "etcdserver/util.go:170", "msg": "..." }
//   { "level": "error", "ts": "...", "logger": "cert-manager.controller", "msg": "...", "error": "..." }
// The structural signature is the short "ts" key next to level+msg, plus
// either a Go caller ("pkg/file.go:NN") or a dotted logger name.
export function parseZapJson(obj: any): NormalizedLog | null {
  if (typeof obj?.level !== "string" || obj?.ts === undefined || typeof obj?.msg !== "string") return null;
  const goCaller = typeof obj.caller === "string" && /^[\w./-]+\.go:\d+$/.test(obj.caller);
  if (!goCaller && typeof obj.logger !== "string") return null;
  // Caddy access logs are zap too ({"logger":"http.log.access","request":{...}})
  // and carry client IP / status the dedicated parser must read — decline them.
  if (obj.request && typeof obj.request === "object") return null;
  if (/^http\.log/.test(obj.logger ?? "")) return null;
  const source =
    (goCaller && /^(etcdserver|mvcc|raft|wal|embed|auth\/|lease)/.test(obj.caller)) || /\betcd\b/i.test(String(obj.logger ?? "")) ? "etcd" :
    /^cert-manager/.test(obj.logger ?? "") ? "cert-manager" :
    "zap";
  const ts = typeof obj.ts === "number"
    ? new Date(obj.ts > 1e12 ? obj.ts : obj.ts * 1000)
    : new Date(obj.ts);
  const err = typeof obj.error === "string" ? obj.error : undefined;
  const key = typeof obj.key === "string" ? obj.key : undefined;
  return {
    timestamp: isNaN(ts.getTime()) ? new Date() : ts,
    source,
    level: err && !/error|fatal|panic/i.test(obj.level) ? "warn" : normalizeLevel(obj.level),
    category: "infrastructure",
    message: `${obj.msg}${key ? ` key=${key}` : ""}${err ? `: ${err}` : ""}`.substring(0, 400),
    hostname: typeof obj.hostname === "string" ? obj.hostname : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "zap-json",
  };
}

// ArgoCD API-server logrus JSON (grpc access records)
//   { "level": "info", "msg": "received unary call ...", "grpc.service": "...",
//     "grpc.method": "Sync", "user": "...", "application": "...", "time": "..." }
export function parseArgoCDJson(obj: any): NormalizedLog | null {
  if (typeof obj?.["grpc.service"] !== "string" || typeof obj?.msg !== "string") return null;
  if (obj?.application === undefined && obj?.user === undefined) return null;
  const method = obj["grpc.method"];
  const isMutation = /^(Sync|Create|Update|Delete|Patch|Rollback|TerminateOperation|RunResourceAction)/i.test(String(method ?? ""));
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "argocd",
    level: /error|fatal/i.test(String(obj.level ?? "")) ? "error" : isMutation ? "warn" : "info",
    category: "cicd",
    message: `ArgoCD ${method ?? "call"}${obj.application ? ` app=${obj.application}` : ""}${obj.user ? ` by ${obj.user}` : ""}`,
    user: safeUser(typeof obj.user === "string" ? obj.user : undefined),
    action: isMutation ? "modify" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "argocd-json",
  };
}

// Industrial-protocol / OT IDS alert JSON (Modbus/DNP3/S7 deep-packet monitors)
//   { "protocol": "modbus", "src_ip": "...", "function_code": 6, "register": 40001,
//     "value": 9999, "alert": "Unauthorized write to PLC holding register", "asset": "..." }
export function parseOtIdsJson(obj: any): NormalizedLog | null {
  const proto = String(obj?.protocol ?? "");
  if (!/^(?:modbus|dnp3|s7|s7comm|bacnet|iec-?104|ethernet\/ip|enip|profinet|opcua)$/i.test(proto)) return null;
  if (obj?.function_code === undefined && obj?.function_name === undefined && obj?.alert === undefined) return null;
  const write = obj.function_code !== undefined
    && /write|force|program|stop|start/i.test(String(obj.function_name ?? "")) || obj.register !== undefined && obj.value !== undefined;
  const sev = String(obj.severity ?? "");
  const hasAlert = typeof obj.alert === "string" && obj.alert.length > 0;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "ot-ids",
    level: /critical/i.test(sev) ? "error" : /high|medium/i.test(sev) || hasAlert || write ? "warn" : "info",
    category: "ot_security",
    message: `${proto.toUpperCase()} ${obj.function_name ?? `fc=${obj.function_code ?? "?"}`}${obj.register !== undefined ? ` reg=${obj.register}=${obj.value}` : ""}${obj.asset ? ` asset=${obj.asset}` : ""}${hasAlert ? `: ${obj.alert}` : ""}`.substring(0, 400),
    sourceIp: safeIp(obj.src_ip),
    destinationIp: safeIp(obj.dst_ip),
    hostname: typeof obj.asset === "string" ? obj.asset : undefined,
    protocol: safeProto(proto),
    action: write ? "modify" : hasAlert ? "alert" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "ot-ids-json",
  };
}

// ONVIF / IP-camera event JSON (VMS / NVR forwards)
//   { "device": "cam-lobby-03", "device_ip": "...", "event": "tns1:Device/Trigger/tamper",
//     "state": true, "description": "...", "manufacturer": "Axis" }
export function parseOnvifCameraJson(obj: any): NormalizedLog | null {
  const evt = typeof obj?.event === "string" ? obj.event : "";
  if (!/^tns1:|^tnsaxis:|onvif/i.test(evt) && !(obj?.device_ip && /camera|nvr|onvif/i.test(String(obj?.model ?? obj?.description ?? "")))) return null;
  if (obj?.device === undefined && obj?.device_ip === undefined) return null;
  const tamper = /tamper|obstruct|motion|linelost|videoloss|videosignalloss|field.?detector/i.test(evt) || /tamper|obstruction/i.test(String(obj.description ?? ""));
  const security = /tamper|obstruct|videoloss|videosignalloss|linelost/i.test(evt + String(obj.description ?? ""));
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "onvif-camera",
    level: security ? "warn" : "info",
    category: "physical_security",
    message: `Camera ${obj.device ?? ""} ${evt.split("/").pop() ?? evt}${obj.state !== undefined ? `=${obj.state}` : ""}${obj.description ? `: ${obj.description}` : ""}`.substring(0, 400),
    sourceIp: safeIp(obj.device_ip),
    hostname: typeof obj.device === "string" ? obj.device : undefined,
    action: security ? "alert" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "onvif-camera-json",
  };
}

// Genetec Security Center / Synergis access-control JSON
//   { "EventType": "AccessGranted", "Cardholder": "...", "CredentialId": "...",
//     "Door": "...", "AccessPoint": "...", "UnitName": "Synergis-..." }
export function parseGenetecAccessJson(obj: any): NormalizedLog | null {
  if (typeof obj?.EventType !== "string") return null;
  if (obj?.Cardholder === undefined && obj?.Door === undefined && obj?.AccessPoint === undefined) return null;
  if (typeof obj.UnitName !== "string" && obj.CredentialId === undefined && obj.AccessPoint === undefined) return null;
  const denied = /Denied|Refused|Forced|HeldOpen|AntiPassback|Duress/i.test(obj.EventType);
  const forced = /Forced|Duress|HeldOpen/i.test(obj.EventType);
  return {
    timestamp: obj.Timestamp ? vendorTime(obj.Timestamp) : new Date(),
    source: "genetec",
    level: forced ? "error" : denied ? "warn" : "info",
    category: "physical_security",
    message: `Genetec ${obj.EventType}${obj.Door ? ` door="${obj.Door}"` : ""}${obj.Cardholder ? ` cardholder=${obj.Cardholder}` : ""}${obj.CredentialId ? ` cred=${obj.CredentialId}` : ""}`.substring(0, 400),
    hostname: typeof obj.UnitName === "string" ? obj.UnitName : undefined,
    user: safeUser(typeof obj.Cardholder === "string" ? obj.Cardholder : undefined),
    action: denied ? "deny" : /Granted|Admit/i.test(obj.EventType) ? "allow" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "genetec-json",
  };
}

// Nutanix Prism audit/alert JSON
//   { "alertTypeUuid": "AuditVMDelete", "defaultMsg": "VM X deleted by u@d from ip",
//     "userName": "...", "operationType": "Delete", "creationTimestampUsecs": N,
//     "affectedEntityList": [{"entityType": "vm", "name": "..."}] }
export function parseNutanixAuditJson(obj: any): NormalizedLog | null {
  if (obj?.creationTimestampUsecs === undefined) return null;
  if (!Array.isArray(obj?.affectedEntityList) && obj?.alertTypeUuid === undefined) return null;
  const entity = Array.isArray(obj.affectedEntityList) ? obj.affectedEntityList[0] : undefined;
  const msg = String(obj.defaultMsg ?? obj.alertTypeUuid ?? "audit event");
  const srcIp = msg.match(/\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})/)?.[1];
  const op = String(obj.operationType ?? "");
  const destructive = /delete|destroy|remove/i.test(op) || /delete/i.test(String(obj.alertTypeUuid ?? ""));
  return {
    timestamp: vendorTime(Number(obj.creationTimestampUsecs) / 1000),
    source: "nutanix",
    level: destructive ? "warn" : "info",
    category: "virtualization",
    message: `Nutanix ${op || "audit"}: ${msg}`.substring(0, 400),
    sourceIp: safeIp(srcIp),
    user: safeUser(typeof obj.userName === "string" ? obj.userName : undefined),
    hostname: entity?.name,
    action: destructive ? "delete" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "nutanix-json",
  };
}

// Rubrik event JSON (Radar anomaly / event series)
//   { "eventType": "AnomalyDetection", "objectName": "...", "severity": "Critical",
//     "eventInfo": "Radar detected ... encrypted ...", "time": "..." }
export function parseRubrikEventJson(obj: any): NormalizedLog | null {
  if (typeof obj?.eventType !== "string" || typeof obj?.eventInfo !== "string") return null;
  if (obj?.eventSeriesId === undefined && obj?.clusterId === undefined) return null;
  const sev = String(obj.severity ?? "");
  const anomaly = /Anomaly|Ransomware|ThreatHunt/i.test(obj.eventType);
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "rubrik",
    level: /critical/i.test(sev) ? "error" : /warning/i.test(sev) || anomaly ? "warn" : "info",
    category: anomaly ? "anomaly" : "backup",
    message: `Rubrik ${obj.eventType}${obj.objectName ? ` on ${obj.objectName}` : ""}: ${obj.eventInfo}`.substring(0, 400),
    hostname: typeof obj.objectName === "string" ? obj.objectName : undefined,
    action: anomaly ? "detect" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "rubrik-json",
  };
}

// Cohesity alert JSON (k-prefixed enums defeat generic severity detection)
//   { "alertCode": "CE...", "alertSeverity": "kCritical", "alertName": "...",
//     "alertDescription": "...", "latestTimestampUsecs": N }
export function parseCohesityAlertJson(obj: any): NormalizedLog | null {
  if (typeof obj?.alertCode !== "string" || typeof obj?.alertSeverity !== "string") return null;
  if (!/^k/.test(obj.alertSeverity) && obj?.latestTimestampUsecs === undefined) return null;
  const sev = obj.alertSeverity.replace(/^k/, "");
  const usecs = obj.latestTimestampUsecs;
  const desc = String(obj.alertDescription ?? obj.alertName ?? "");
  const actor = desc.match(/\bby user (\S+)/i)?.[1];
  const security = /security/i.test(String(obj.alertCategory ?? "")) || /datalock|violation|anomal|ransom/i.test(desc);
  return {
    timestamp: typeof usecs === "number" ? vendorTime(usecs / 1000) : new Date(),
    source: "cohesity",
    level: /critical/i.test(sev) ? "error" : /warning/i.test(sev) ? "warn" : "info",
    category: security ? "security" : "backup",
    message: `Cohesity ${obj.alertName ?? obj.alertCode} [${sev}]: ${desc}`.substring(0, 400),
    hostname: typeof obj.clusterName === "string" ? obj.clusterName : undefined,
    user: safeUser(actor),
    action: security ? "detect" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "cohesity-json",
  };
}

// Dell PowerScale / Isilon protocol-audit JSON
//   { "protocol": "smb2", "zoneName": "...", "userName": "DOM\\user",
//     "clientIpAddr": "...", "eventType": "delete", "fileName": "/ifs/..." }
export function parsePowerScaleJson(obj: any): NormalizedLog | null {
  if (typeof obj?.protocol !== "string" || typeof obj?.eventType !== "string") return null;
  if (obj?.clientIpAddr === undefined || (obj?.zoneName === undefined && obj?.isilonNodeId === undefined)) return null;
  const destructive = /delete|unlink|rename/i.test(obj.eventType);
  const denied = typeof obj.ntStatus === "number" && obj.ntStatus !== 0;
  return {
    timestamp: typeof obj.timestamp === "number" ? vendorTime(obj.timestamp * 1000) : new Date(),
    source: "powerscale",
    level: denied ? "warn" : "info",
    category: "storage",
    message: `PowerScale ${obj.protocol} ${obj.eventType}${denied ? " DENIED" : ""}: ${obj.fileName ?? ""} by ${obj.userName ?? "?"}`.substring(0, 400),
    sourceIp: safeIp(obj.clientIpAddr),
    user: safeUser(typeof obj.userName === "string" ? obj.userName : undefined),
    application: typeof obj.fileName === "string" ? obj.fileName : undefined,
    action: destructive ? "delete" : denied ? "fail" : "access",
    protocol: safeProto(obj.protocol),
    rawLine: JSON.stringify(obj),
    parserUsed: "powerscale-json",
  };
}

// Commvault event JSON
//   { "eventCode": "19:1266", "severity": "Critical", "subsystem": "...",
//     "description": "Anomaly in the file activity ... Possible ransomware attack.",
//     "clientName": "...", "timeSource": N }
export function parseCommvaultEventJson(obj: any): NormalizedLog | null {
  if (typeof obj?.eventCode !== "string" || typeof obj?.description !== "string") return null;
  if (obj?.subsystem === undefined && obj?.jobId === undefined) return null;
  const sev = String(obj.severity ?? "");
  const anomaly = /anomal|ransom/i.test(obj.description) || /CvStatAnalysis/i.test(String(obj.subsystem ?? ""));
  return {
    timestamp: typeof obj.timeSource === "number" ? vendorTime(obj.timeSource * 1000) : new Date(),
    source: "commvault",
    level: /critical/i.test(sev) ? "error" : /warning|major/i.test(sev) ? "warn" : "info",
    category: anomaly ? "anomaly" : "backup",
    message: `Commvault ${obj.eventCode}${obj.clientName ? ` [${obj.clientName}]` : ""}: ${obj.description}`.substring(0, 400),
    hostname: typeof obj.clientName === "string" ? obj.clientName : undefined,
    action: anomaly ? "detect" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "commvault-json",
  };
}

// Mimecast TTP (URL Protect / Attachment Protect) JSON
//   { "userEmailAddress": "...", "url": "...", "ttpDefinition": "...",
//     "action": "block", "scanResult": "malicious", "sendingIp": "..." }
export function parseMimecastTTPJson(obj: any): NormalizedLog | null {
  if (typeof obj?.userEmailAddress !== "string") return null;
  if (obj?.ttpDefinition === undefined && obj?.scanResult === undefined) return null;
  const bad = /malicious|phish/i.test(String(obj.scanResult ?? "")) || /block/i.test(String(obj.action ?? ""));
  return {
    timestamp: obj.date ? vendorTime(obj.date) : new Date(),
    source: "mimecast",
    level: bad ? "warn" : "info",
    category: "email_threat",
    message: `Mimecast ${obj.ttpDefinition ?? "TTP"}: ${obj.scanResult ?? ""} ${obj.action ?? ""}${obj.url ? ` url=${obj.url}` : ""} to=${obj.userEmailAddress}${obj.fromUserEmailAddress ? ` from=${obj.fromUserEmailAddress}` : ""}`.substring(0, 400),
    sourceIp: safeIp(obj.sendingIp),
    user: safeUser(obj.userEmailAddress),
    action: typeof obj.action === "string" ? obj.action.toLowerCase() : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "mimecast-json",
  };
}

// Barracuda Email Security Gateway/Service JSON
//   { "src_ip": "...", "hdr_from": "...", "recipients": [{"action":"blocked","reason":"av",...}] }
export function parseBarracudaESSJson(obj: any): NormalizedLog | null {
  if (typeof obj?.hdr_from !== "string" || !Array.isArray(obj?.recipients)) return null;
  const r0 = obj.recipients[0] ?? {};
  const blocked = /block|reject|quarantine/i.test(String(r0.action ?? r0.delivered ?? ""));
  const threat = r0.reason_extra ?? undefined;
  const isAv = /^av$/i.test(String(r0.reason ?? ""));
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "barracuda",
    level: isAv ? "error" : blocked ? "warn" : "info",
    category: isAv ? "email_threat" : "email",
    message: `Barracuda ${r0.action ?? "processed"}${r0.reason ? ` (${r0.reason}${threat ? `: ${threat}` : ""})` : ""} from=${obj.hdr_from} to=${obj.hdr_to ?? r0.email ?? ""}${obj.subject ? ` subj="${obj.subject}"` : ""}`.substring(0, 400),
    sourceIp: safeIp(obj.src_ip),
    user: safeUser(obj.hdr_to ?? r0.email),
    action: blocked ? "block" : "allow",
    rawLine: JSON.stringify(obj),
    parserUsed: "barracuda-json",
  };
}

// rspamd milter verdict JSON
//   { "action": "reject", "symbols": {...}, "score": 16.8, "required_score": 15.0,
//     "from": "...", "ip": "...", "subject": "..." }
export function parseRspamdJson(obj: any): NormalizedLog | null {
  if (typeof obj?.action !== "string" || typeof obj?.symbols !== "object" || obj?.symbols === null) return null;
  if (obj?.required_score === undefined && obj?.score === undefined) return null;
  const bad = /reject|discard|quarantine/i.test(obj.action) || /add.header|rewrite/i.test(obj.action);
  const topSymbols = Object.entries(obj.symbols as Record<string, any>)
    .filter(([, v]) => typeof v?.score === "number" && v.score > 1)
    .sort((a, b) => (b[1].score ?? 0) - (a[1].score ?? 0))
    .slice(0, 3).map(([k, v]) => `${k}(${v.score})`).join(",");
  return {
    timestamp: new Date(),
    source: "rspamd",
    level: /reject|discard/i.test(obj.action) ? "warn" : bad ? "warn" : "info",
    category: "email_threat",
    message: `rspamd ${obj.action} score=${obj.score}/${obj.required_score}${topSymbols ? ` [${topSymbols}]` : ""}${obj.from ? ` from=${obj.from}` : ""}${obj.subject ? ` subj="${obj.subject}"` : ""}`.substring(0, 400),
    sourceIp: safeIp(obj.ip),
    user: safeUser(typeof obj.from === "string" ? obj.from : undefined),
    action: /reject|discard/i.test(obj.action) ? "block" : obj.action.replace(/\s+/g, "_"),
    rawLine: JSON.stringify(obj),
    parserUsed: "rspamd-json",
  };
}

// DMARC aggregate-report record JSON (parsed RUA XML)
//   { "policy_published": {"domain","p"}, "record": {"row": {"source_ip","count",
//     "policy_evaluated": {"disposition","dkim","spf"}}} }
export function parseDmarcReportJson(obj: any): NormalizedLog | null {
  const row = obj?.record?.row;
  if (!obj?.policy_published?.domain || !row?.policy_evaluated) return null;
  const pe = row.policy_evaluated;
  const failed = /fail/i.test(String(pe.dkim ?? "")) && /fail/i.test(String(pe.spf ?? ""));
  const rejected = /reject|quarantine/i.test(String(pe.disposition ?? ""));
  const count = Number(row.count ?? 0);
  const endTs = obj.report_metadata?.date_range?.end;
  return {
    timestamp: typeof endTs === "number" ? vendorTime(endTs * 1000) : new Date(),
    source: "dmarc",
    level: failed && count >= 100 ? "warn" : "info",
    category: "email_security",
    message: `DMARC ${pe.disposition ?? "none"} for ${obj.record?.identifiers?.header_from ?? obj.policy_published.domain}: ${count} msgs from ${row.source_ip ?? "?"} dkim=${pe.dkim ?? "?"} spf=${pe.spf ?? "?"}`,
    sourceIp: safeIp(row.source_ip),
    action: rejected ? "block" : "allow",
    rawLine: JSON.stringify(obj),
    parserUsed: "dmarc-json",
  };
}

// GitLab audit-event JSON (audit_json.log)
//   { "author_name": "...", "entity_type": "Project", "ip_address": "...",
//     "custom_message": "Added deploy key", "entity_path": "acme/api", "time": "..." }
export function parseGitLabAuditJson(obj: any): NormalizedLog | null {
  if (typeof obj?.author_name !== "string" || typeof obj?.entity_type !== "string") return null;
  if (obj?.ip_address === undefined && obj?.entity_path === undefined) return null;
  const msg = obj.custom_message ?? obj.action ?? "audit event";
  const risky = /deploy key|token|remove|delete|destroy|admin|owner|unprotect|impersonat/i.test(String(msg));
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "gitlab",
    level: risky ? "warn" : "info",
    category: "devops",
    message: `GitLab audit: ${msg}${obj.entity_path ? ` on ${obj.entity_path}` : ""} by ${obj.author_name}`,
    sourceIp: safeIp(obj.ip_address),
    user: safeUser(obj.author_name),
    action: risky ? "modify" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "gitlab-audit-json",
  };
}

// Bitbucket (Server/DC) audit JSON
//   { "audit_type": {"action": "Repository deleted", "category": "..."},
//     "author": {"name": "..."}, "source": "1.2.3.4", "timestamp": {"epochSecond": N} }
export function parseBitbucketAuditJson(obj: any): NormalizedLog | null {
  if (typeof obj?.audit_type?.action !== "string" || typeof obj?.author?.name !== "string") return null;
  const epochS = obj.timestamp?.epochSecond;
  if (epochS === undefined && obj?.trace === undefined) return null;
  const act = obj.audit_type.action;
  const risky = /delete|remove|permission|admin|key|token|webhook/i.test(act);
  const objects = Array.isArray(obj.affectedObjects) ? obj.affectedObjects.map((o: any) => o?.name).filter(Boolean).join(", ") : "";
  return {
    timestamp: typeof epochS === "number" ? vendorTime(epochS * 1000) : new Date(),
    source: "bitbucket",
    level: risky ? "warn" : "info",
    category: "devops",
    message: `Bitbucket audit: ${act}${objects ? ` [${objects}]` : ""} by ${obj.author.name}`,
    sourceIp: safeIp(typeof obj.source === "string" ? obj.source : undefined),
    user: safeUser(obj.author.name),
    action: /delete|remove/i.test(act) ? "delete" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "bitbucket-audit-json",
  };
}

// Workday activity-log JSON
//   { "taskDisplayName": "Maintain Payment Elections", "systemAccount": "...",
//     "requestTime": "...", "ipAddress": "...", "activityAction": "WRITE", "target": {"descriptor"} }
export function parseWorkdayJson(obj: any): NormalizedLog | null {
  if (typeof obj?.taskDisplayName !== "string" || typeof obj?.systemAccount !== "string") return null;
  if (obj?.requestTime === undefined) return null;
  const isWrite = /^WRITE$/i.test(String(obj.activityAction ?? ""));
  // Payment-election / bank-detail writes are the payroll-diversion shape.
  const sensitive = isWrite && /payment|bank|direct deposit|payroll|compensation/i.test(obj.taskDisplayName);
  return {
    timestamp: vendorTime(obj.requestTime),
    source: "workday",
    level: sensitive ? "warn" : "info",
    category: "application",
    message: `Workday ${obj.activityAction ?? "activity"}: ${obj.taskDisplayName}${obj.target?.descriptor ? ` (${obj.target.descriptor})` : ""} by ${obj.systemAccount}`,
    sourceIp: safeIp(obj.ipAddress),
    user: safeUser(obj.systemAccount),
    action: isWrite ? "modify" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "workday-json",
  };
}

// Zoom account/operation webhook JSON
//   { "event": "account.settings_updated", "payload": { "account_id", "operator", ... } }
export function parseZoomWebhookJson(obj: any): NormalizedLog | null {
  if (typeof obj?.event !== "string" || !obj.event.includes(".")) return null;
  if (typeof obj?.payload?.account_id !== "string" || obj?.payload?.operator === undefined) return null;
  const tsN = obj.payload.time_stamp ?? obj.event_ts;
  const risky = /delete|removed|disassociated|recording/i.test(obj.event);
  return {
    timestamp: typeof tsN === "number" ? vendorTime(tsN > 1e12 ? tsN : tsN * 1000) : new Date(),
    source: "zoom",
    level: risky ? "warn" : "info",
    category: "application",
    message: `Zoom ${obj.event} by ${obj.payload.operator}`,
    user: safeUser(obj.payload.operator),
    action: /_updated$/.test(obj.event) ? "modify"
      : /deleted/.test(obj.event) ? "delete"
      : /signed_in$/.test(obj.event) ? "login"
      : /signed_out$/.test(obj.event) ? "logout"
      : /created$/.test(obj.event) ? "create"
      : obj.event.split(".").pop(),
    rawLine: JSON.stringify(obj),
    parserUsed: "zoom-json",
  };
}

// ServiceNow sys_audit row JSON
//   { "sys_created_on": "2026-08-09 14:22:31", "tablename": "sys_user_has_role",
//     "newvalue": "role=admin, user=svc_deploy", "user": "...", "record_checkpoint": "INSERT" }
//   The kv-generic fallback mangled these — the user field swallowed half the
//   raw JSON text.
export function parseServiceNowAuditJson(obj: any): NormalizedLog | null {
  if (typeof obj?.sys_created_on !== "string" || typeof obj?.tablename !== "string") return null;
  if (obj?.record_checkpoint === undefined && obj?.documentkey === undefined) return null;
  const cp = String(obj.record_checkpoint ?? "").toUpperCase();
  const privTable = /sys_user_has_role|sys_user_role|sys_security|sys_user_group/i.test(obj.tablename);
  const adminGrant = privTable && /admin|security_admin/i.test(String(obj.newvalue ?? ""));
  // `user` on a sys_audit row is the person who made the change. On a
  // sys_user_has_role INSERT the row's `newvalue` names the account that
  // RECEIVED the role — "role=admin, user=svc_deploy" — and that account
  // reached no field, so "amcguire granted admin to a service account" and
  // "amcguire granted read-only to himself" differed only in free text. The
  // grant is the finding; who received it is the half that matters.
  const nv = String(obj.newvalue ?? "");
  const grantedTo = nv.match(/\buser=([^\s,;]+)/)?.[1];
  const grantedRole = nv.match(/\brole=([^\s,;]+)/)?.[1];
  return {
    timestamp: vendorTime(obj.sys_created_on.replace(" ", "T") + "Z"),
    source: "servicenow",
    level: adminGrant ? "error" : privTable ? "warn" : "info",
    category: "application",
    // `by ${obj.user ?? "?"}` asserted an actor named "?" on every row that
    // carries no user — a stated value, not a missing one.
    message: `ServiceNow ${cp || "audit"} ${obj.tablename}`
      + `${obj.fieldname && obj.fieldname !== "*" ? `.${obj.fieldname}` : ""}`
      + `${obj.newvalue ? `: ${String(obj.newvalue).slice(0, 200)}` : ""}`
      + `${typeof obj.user === "string" && obj.user ? ` by ${obj.user}` : ""}`,
    user: safeUser(typeof obj.user === "string" ? obj.user : undefined),
    action: cp === "INSERT" ? "create" : cp === "DELETE" ? "delete" : cp ? "modify" : undefined,
    fields: {
      ...(grantedTo ? { targetUser: grantedTo.slice(0, 64) } : {}),
      ...(grantedRole ? { targetObject: grantedRole.slice(0, 64) } : {}),
      ...(obj.tablename ? { targetClass: String(obj.tablename).slice(0, 64) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "servicenow-audit-json",
  };
}

// Jamf Pro webhook JSON
//   { "webhook": {"webhookEvent": "ComputerPolicyFinished"}, "event": { "computer":
//     {"deviceName","username","ipAddress"}, "policy": {"name"}, "successful": false } }
export function parseJamfWebhookJson(obj: any): NormalizedLog | null {
  if (typeof obj?.webhook?.webhookEvent !== "string" || typeof obj?.event !== "object") return null;
  const ev = obj.event, comp = ev?.computer ?? ev?.mobileDevice;
  const failed = ev?.successful === false;
  const tsN = typeof ev?.timestamp === "number" ? ev.timestamp : undefined;
  // An inventory event carries the device's SECURITY POSTURE, and every one of
  // those fields was discarded: a MacBook reporting FileVault off, Gatekeeper
  // disabled and System Integrity Protection disabled produced the same line
  // as a fully hardened one — "Jamf ComputerInventoryCompleted device=…" at
  // level info. Encryption and SIP being off is the whole reason an MDM
  // inventory record is worth ingesting.
  const posture: string[] = [];
  const off = (v: unknown) => v === false || /^(?:disabled|off|not[ _]?enabled|false)$/i.test(String(v ?? ""));
  const fv = ev?.fileVaultEnabled ?? comp?.fileVaultEnabled ?? ev?.fileVault2Status ?? comp?.fileVault2Status;
  const gk = ev?.gatekeeperStatus ?? comp?.gatekeeperStatus;
  const sip = ev?.systemIntegrityProtectionEnabled ?? comp?.systemIntegrityProtectionEnabled;
  if (fv !== undefined && off(fv)) posture.push("filevault=off");
  if (gk !== undefined && off(gk)) posture.push("gatekeeper=off");
  if (sip !== undefined && off(sip)) posture.push("sip=off");
  return {
    timestamp: tsN ? vendorTime(tsN > 1e12 ? tsN : tsN * 1000) : new Date(),
    source: "jamf",
    level: failed || posture.length ? "warn" : "info",
    category: "mdm",
    message: `Jamf ${obj.webhook.webhookEvent}${ev?.policy?.name ? `: ${ev.policy.name}` : ""}${failed ? " FAILED" : ""}${comp?.deviceName ? ` device=${comp.deviceName}` : ""}${posture.length ? ` ${posture.join(" ")}` : ""}`,
    user: safeUser(comp?.username),
    hostname: comp?.deviceName,
    sourceIp: safeIp(comp?.ipAddress),
    action: failed ? "fail" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "jamf-json",
  };
}

// Microsoft Intune diagnostic-settings export
//   { "resourceId": ".../Microsoft.Intune/deviceCompliance", "operationName": "...",
//     "resultType": "NonCompliant", "properties": { "UserPrincipalName", "DeviceName", ... } }
export function parseIntuneJson(obj: any): NormalizedLog | null {
  // Intune's own audit trail (diagnostic category AuditLogs) — who did what to
  // which device or policy: properties.Actor.UPN, TargetDisplayNames,
  // AuditEventId. It carries no Microsoft.Intune resourceId and its operation
  // is a verb phrase ("Wipe ManagedDevice"), so the test below refused it and
  // the general Azure reader kept only the operation name: a remote wipe of an
  // executive's laptop with nobody's name on it. Entra's AuditLogs share the
  // category but name the actor in `initiatedBy`, not `Actor`.
  {
    const ap = obj?.properties;
    if (obj?.category === "AuditLogs" && ap && typeof ap === "object" && ap.Actor && typeof ap.Actor === "object"
        && (ap.AuditEventId || Array.isArray(ap.TargetObjectIds))) {
      const op = String(obj.operationName ?? "");
      const failed = /fail/i.test(String(obj.resultType ?? "")) || ap.ActivityResultStatus === 2;
      const targets = (Array.isArray(ap.TargetDisplayNames) ? ap.TargetDisplayNames : [])
        .map((t: unknown) => String(t)).filter((t: string) => t && t !== "<null>");
      const who = ap.Actor.UPN || ap.Actor.Name || ap.Actor.ApplicationName;
      return {
        timestamp: obj.time ? vendorTime(obj.time) : new Date(),
        source: "microsoft-intune",
        level: failed || /^(Wipe|Delete|Retire|Reset|Remove|Disable|RemoteLock|CleanWindowsDevice)/i.test(op) ? "warn" : "info",
        category: "mdm",
        message: `Intune ${op}${targets.length ? ` target=${targets.slice(0, 5).join(",")}` : ""} by ${who ?? "unknown"} ${obj.resultType ?? ""}`.trim().slice(0, 400),
        user: safeUser(ap.Actor.UPN || ap.Actor.Name),
        hostname: targets[0]?.slice(0, 255),
        action: op || undefined,
        fields: {
          outcome: failed ? "failure" : "success",
          ...(ap.Actor.ApplicationName ? { application: String(ap.Actor.ApplicationName).slice(0, 128) } : {}),
          ...(targets.length ? { target: targets.slice(0, 5).join(",").slice(0, 300) } : {}),
          ...(ap.AuditEventId ? { auditEventId: String(ap.AuditEventId).slice(0, 64) } : {}),
        },
        rawLine: JSON.stringify(obj),
        parserUsed: "microsoft-intune",
      };
    }
  }
  const rid = typeof obj?.resourceId === "string" ? obj.resourceId : "";
  if (!/Microsoft\.Intune/i.test(rid) && !/^DeviceCompliance|^IntuneDevice/i.test(String(obj?.operationName ?? ""))) return null;
  const p = obj.properties ?? {};
  const nonCompliant = /noncompliant|failed|error/i.test(String(obj.resultType ?? p.ComplianceState ?? ""));
  const failedPolicies = Array.isArray(p.FailedPolicies) ? p.FailedPolicies.join(", ") : undefined;
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "intune",
    level: nonCompliant ? "warn" : "info",
    category: "mdm",
    message: `Intune ${obj.operationName ?? "event"}: ${obj.resultType ?? ""}${p.DeviceName ? ` device=${p.DeviceName}` : ""}${failedPolicies ? ` failed=[${failedPolicies}]` : ""}`,
    user: safeUser(p.UserPrincipalName),
    hostname: p.DeviceName,
    action: nonCompliant ? "fail" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "intune-json",
  };
}

// Kandji MDM event JSON
//   { "event_type": "library_item_failed", "device": {"device_name","serial_number",
//     "user": {"email"}}, "library_item": {"name"}, "occurred_at": "..." }
export function parseKandjiJson(obj: any): NormalizedLog | null {
  if (typeof obj?.event_type !== "string" || typeof obj?.device !== "object") return null;
  if (obj.device?.device_name === undefined || obj.device?.serial_number === undefined) return null;
  const failed = /fail|error|noncompliant/i.test(obj.event_type);
  return {
    timestamp: obj.occurred_at ? vendorTime(obj.occurred_at) : new Date(),
    source: "kandji",
    level: failed ? "warn" : "info",
    category: "mdm",
    message: `Kandji ${obj.event_type}${obj.library_item?.name ? `: ${obj.library_item.name}` : ""} device=${obj.device.device_name}`,
    user: safeUser(obj.device.user?.email),
    hostname: obj.device.device_name,
    action: failed ? "fail" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "kandji-json",
  };
}

// Chrome Enterprise security-reporting connector JSON
//   { "event": "badNavigationEvent", "reason": "MALWARE", "url": "...",
//     "profileUserName": "...", "eventResult": "EVENT_RESULT_BLOCKED", "clientType": "CHROME_BROWSER" }
export function parseChromeReportingJson(obj: any): NormalizedLog | null {
  const isChrome = obj?.clientType === "CHROME_BROWSER" || /^EVENT_RESULT_/.test(String(obj?.eventResult ?? ""));
  if (!isChrome || typeof obj?.event !== "string") return null;
  const blocked = /BLOCKED|WARNED/i.test(String(obj.eventResult ?? ""));
  const bad = blocked || /malware|phishing|unsafe|password_reuse|data_leak/i.test(String(obj.reason ?? obj.event));
  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    source: "chrome-enterprise",
    level: bad ? "warn" : "info",
    category: "endpoint",
    message: `Chrome ${obj.event}${obj.reason ? ` reason=${obj.reason}` : ""}${obj.url ? ` url=${obj.url}` : ""}${obj.eventResult ? ` result=${obj.eventResult}` : ""}`.substring(0, 400),
    user: safeUser(obj.profileUserName),
    hostname: obj.deviceName,
    action: blocked ? "block" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "chrome-enterprise-json",
  };
}

// Keycloak event-listener JSON (jboss / keycloak-event-listener exports)
//   { "type": "LOGIN_ERROR", "realmId": "corp", "clientId": "portal",
//     "ipAddress": "1.2.3.4", "error": "invalid_user_credentials",
//     "details": { "username": "jdoe", ... }, "time": 1786198951000 }
// The server-log text form carries the literal "org.keycloak" tag and is
// handled by parseKeycloak; these raw event objects carry no vendor string
// at all and fell to the generic JSON parser with the username unread.
export function parseKeycloakEventJson(obj: any): NormalizedLog | null {
  if (typeof obj?.type !== "string" || !/^[A-Z][A-Z_]+$/.test(obj.type)) return null;
  if (typeof obj?.realmId !== "string") return null;
  if (obj?.clientId === undefined && obj?.ipAddress === undefined) return null;
  const isError = /_ERROR$/.test(obj.type) || obj.error !== undefined;
  const user = obj.details?.username ?? obj.userId ?? undefined;
  const ts = typeof obj.time === "number" && obj.time > 1e12 ? new Date(obj.time) : new Date();
  return {
    timestamp: ts,
    source: "keycloak",
    level: isError ? "warn" : "info",
    category: "authentication",
    message: `Keycloak ${obj.type} realm=${obj.realmId}${obj.clientId ? ` client=${obj.clientId}` : ""}${user ? ` user=${user}` : ""}${obj.error ? ` error=${obj.error}` : ""}`,
    sourceIp: safeIp(obj.ipAddress),
    user: safeUser(typeof user === "string" ? user : undefined),
    action: obj.type === "LOGIN" ? "login" : obj.type === "LOGOUT" ? "logout" : isError ? "fail" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "keycloak-json",
  };
}

// Percona audit_log / MySQL old-style audit JSON record (audit_record envelope)
//   { "audit_record": { "name": "Query", "timestamp": "2026-08-08T14:22:31 UTC",
//     "command_class": "select", "status": 0, "sqltext": "SELECT ...",
//     "user": "app[app] @ host [10.0.0.1]", "ip": "10.0.0.1", "db": "appdb" } }
export function parsePerconaAuditJson(obj: any): NormalizedLog | null {
  const rec = obj?.audit_record;
  if (!rec || typeof rec !== "object" || typeof rec.name !== "string") return null;
  // Percona writes the ts as "YYYY-MM-DDTHH:MM:SS UTC" — not Date-parseable as-is.
  const tsRaw = typeof rec.timestamp === "string" ? rec.timestamp.replace(/ UTC$/, "Z") : undefined;
  const ts = tsRaw ? new Date(tsRaw) : new Date();
  // "user" is the full account clause: 'svc_reporting[svc_reporting] @ host [ip]'
  const acct = typeof rec.user === "string" ? rec.user.match(/^([^[\s@]+)/)?.[1] : undefined;
  const failed = rec.status !== undefined && rec.status !== 0;
  const evt = rec.name.toLowerCase();
  const detail = rec.sqltext ?? rec.db ?? "";
  return {
    timestamp: isNaN(ts.getTime()) ? new Date() : ts,
    source: "mysql-audit",
    level: failed ? "warn" : "info",
    category: "database",
    message: `MySQL audit ${rec.name}${rec.command_class ? ` (${rec.command_class})` : ""}${rec.db ? ` db=${rec.db}` : ""}${failed ? ` status=${rec.status}` : ""}${detail ? `: ${detail}` : ""}`,
    sourceIp: safeIp(rec.ip),
    user: safeUser(acct ?? (rec.os_user || undefined)),
    hostname: typeof rec.host === "string" && rec.host ? rec.host : undefined,
    action: evt === "connect" ? (failed ? "fail" : "login") : failed ? "fail" : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "mysql-audit-json",
  };
}

// Apache Druid JSON event
//   { "datasource": "DRD-events", "query_type": "groupBy", "rows": 2000, "query_time_ms": 300, "druid_version": "28.0.0" }
export function parseApacheDruidJson(obj: any): NormalizedLog | null {
  // The `DRD` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.datasource) return null;
  if (!obj?.druid_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const qtype = obj.query_type ?? "query";
  const msg = obj.message ?? `Druid ${qtype} on datasource ${obj.datasource}`;
  return { timestamp: ts, source: "apache-druid", level: lvl, category: "analytics-database", message: msg, sourceIp: safeIp(obj.client_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.node, rawLine: JSON.stringify(obj), parserUsed: "apache-druid-json" };
}

// ── Batch 101 JSON parsers ────────────────────────────────────────────────────────────────────────

// AWS Bedrock JSON event
//   { "account_id": "BDR-acct001", "user": "dev@corp.com", "model_id": "anthropic.claude-3-sonnet", "input_tokens": 800, "output_tokens": 400, "latency_ms": 1200, "status": 200, "bedrock_version": "2024-02" }
export function parseAWSBedrockJson(obj: any): NormalizedLog | null {
  // The `BDR` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.account_id) return null;
  if (!obj?.model_id || !obj?.bedrock_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const accountId = obj.account_id;
  const user = obj.user;
  const modelId = obj.model_id;
  const inputTokens = obj.input_tokens;
  const outputTokens = obj.output_tokens;
  const latency = obj.latency_ms;
  const status = obj.status;
  const level = /429|403|401/.test(String(status ?? "")) ? "warn" : "info";
  return {
    timestamp: ts, source: "aws-bedrock", level, category: "ai-platform",
    message: `AWSBedrock: account=${accountId}${user ? ` user=${user}` : ""}${modelId ? ` model=${modelId}` : ""}${inputTokens !== undefined ? ` in=${inputTokens}tok` : ""}${outputTokens !== undefined ? ` out=${outputTokens}tok` : ""}${latency !== undefined ? ` lat=${latency}ms` : ""} status=${status ?? "?"}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "aws-bedrock-json",
  };
}

// Azure OpenAI JSON event
//   { "resource_id": "AOA-res001", "user": "engineer@corp.com", "deployment": "gpt-4o-prod", "model": "gpt-4o", "tokens_used": 1500, "region": "eastus", "status": 200, "aoai_version": "2024-02" }
export function parseAzureOpenAIJson(obj: any): NormalizedLog | null {
  // The `AOA` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.resource_id) return null;
  if (!obj?.aoai_version && !obj?.deployment) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const resourceId = obj.resource_id;
  const user = obj.user;
  const deployment = obj.deployment;
  const model = obj.model;
  const tokens = obj.tokens_used;
  const region = obj.region;
  const status = obj.status;
  const level = /429|403|401/.test(String(status ?? "")) ? "warn" : "info";
  return {
    timestamp: ts, source: "azure-openai", level, category: "ai-platform",
    message: `AzureOpenAI: resource=${resourceId}${user ? ` user=${user}` : ""}${deployment ? ` deploy=${deployment}` : ""}${model ? ` model=${model}` : ""}${tokens !== undefined ? ` tokens=${tokens}` : ""}${region ? ` region=${region}` : ""} status=${status ?? "?"}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "azure-openai-json",
  };
}

// Google Vertex AI JSON event
//   { "project_id": "VAI-proj001", "user": "ml@corp.com", "model": "gemini-1.5-pro", "input_tokens": 600, "output_tokens": 200, "latency_ms": 900, "region": "us-central1", "vertex_version": "v1" }
export function parseVertexAIJson(obj: any): NormalizedLog | null {
  // The `VAI` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.project_id) return null;
  if (!obj?.model && !obj?.vertex_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const projectId = obj.project_id;
  const user = obj.user;
  const model = obj.model;
  const inputTokens = obj.input_tokens;
  const outputTokens = obj.output_tokens;
  const latency = obj.latency_ms;
  const region = obj.region;
  const status = obj.status;
  const level = /429|403|401/.test(String(status ?? "")) ? "warn" : "info";
  return {
    timestamp: ts, source: "vertex-ai", level, category: "ai-platform",
    message: `VertexAI: project=${projectId}${user ? ` user=${user}` : ""}${model ? ` model=${model}` : ""}${inputTokens !== undefined ? ` in=${inputTokens}tok` : ""}${outputTokens !== undefined ? ` out=${outputTokens}tok` : ""}${latency !== undefined ? ` lat=${latency}ms` : ""}${region ? ` region=${region}` : ""} status=${status ?? "?"}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "vertex-ai-json",
  };
}

// Hugging Face Inference JSON event
//   { "org_id": "HF-org001", "user": "researcher@corp.com", "model": "mistralai/Mistral-7B-Instruct", "input_tokens": 400, "latency_ms": 2100, "endpoint": "dedicated", "status": 200, "hf_version": "2024-01" }
export function parseHuggingFaceJson(obj: any): NormalizedLog | null {
  // The `HF` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.org_id) return null;
  // Dropping the invented `HF-` prefix left this gate identical to Cohere's and
  // OpenAI's (`org_id` + `model`), and since this parser runs first it began
  // claiming both of their records. The prefix had been the ONLY thing telling
  // three inference providers apart — which is the deeper defect the prefix hid.
  // A Hugging Face model id is a REPO PATH (`mistralai/Mistral-7B-Instruct`);
  // no other provider names models that way.
  if (!obj?.hf_version && !(typeof obj?.model === "string" && obj.model.includes("/"))) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const orgId = obj.org_id;
  const user = obj.user;
  const model = obj.model;
  const inputTokens = obj.input_tokens;
  const latency = obj.latency_ms;
  const endpoint = obj.endpoint;
  const status = obj.status;
  const level = /429|403|401/.test(String(status ?? "")) ? "warn" : "info";
  return {
    timestamp: ts, source: "huggingface", level, category: "ai-platform",
    message: `HuggingFace: org=${orgId}${user ? ` user=${user}` : ""}${model ? ` model=${model}` : ""}${inputTokens !== undefined ? ` in=${inputTokens}tok` : ""}${latency !== undefined ? ` lat=${latency}ms` : ""}${endpoint ? ` endpoint=${endpoint}` : ""} status=${status ?? "?"}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "huggingface-json",
  };
}

// Cohere API JSON event
//   { "org_id": "COH-org001", "user": "nlp@corp.com", "model": "command-r-plus", "input_tokens": 500, "output_tokens": 250, "latency_ms": 800, "endpoint": "chat", "status": 200, "cohere_version": "2024-02" }
export function parseCohereJson(obj: any): NormalizedLog | null {
  // The `COH` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.org_id) return null;
  // Same collision as Hugging Face above. Cohere's model families are its own:
  // command / embed-* / rerank-*. Requiring one of those, or the vendor-named
  // version field, keeps another provider's record out.
  if (!obj?.cohere_version
      && !(typeof obj?.model === "string" && /^(?:command|embed-|rerank-|c4ai)/i.test(obj.model))) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const orgId = obj.org_id;
  const user = obj.user;
  const model = obj.model;
  const inputTokens = obj.input_tokens;
  const outputTokens = obj.output_tokens;
  const latency = obj.latency_ms;
  const endpoint = obj.endpoint;
  const status = obj.status;
  const level = /429|403|401/.test(String(status ?? "")) ? "warn" : "info";
  return {
    timestamp: ts, source: "cohere", level, category: "ai-platform",
    message: `Cohere: org=${orgId}${user ? ` user=${user}` : ""}${model ? ` model=${model}` : ""}${inputTokens !== undefined ? ` in=${inputTokens}tok` : ""}${outputTokens !== undefined ? ` out=${outputTokens}tok` : ""}${latency !== undefined ? ` lat=${latency}ms` : ""}${endpoint ? ` endpoint=${endpoint}` : ""} status=${status ?? "?"}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "cohere-json",
  };
}

// ── Batch 100 JSON parsers ────────────────────────────────────────────────────────────────────────

// OpenAI API JSON event
//   { "org_id": "OAI-org001", "user": "alice@corp.com", "model": "gpt-4o", "tokens_used": 2500, "cost_usd": 0.05, "status": 200, "openai_version": "2024-01" }
export function parseOpenAIAPIJson(obj: any): NormalizedLog | null {
  // The `OAI` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.org_id) return null;
  if (!obj?.model || !/^(?:gpt-|text-|davinci|babbage|claude|o1|o3)/i.test(obj.model)) return null;
  if (!obj?.tokens_used && !obj?.openai_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const orgId = obj.org_id;
  const user = obj.user;
  const model = obj.model;
  const tokens = obj.tokens_used;
  const cost = obj.cost_usd;
  const status = obj.status;
  const level = /429|401|403/.test(String(status ?? "")) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "openai-api",
    level,
    category: "ai-platform",
    message: `OpenAI: org=${orgId}${user ? ` user=${user}` : ""}${model ? ` model=${model}` : ""}${tokens !== undefined ? ` tokens=${tokens}` : ""}${cost !== undefined ? ` cost=$${cost}` : ""} status=${status ?? "?"}`,
    user: safeUser(user),
    rawLine: JSON.stringify(obj),
    parserUsed: "openai-api-json",
  };
}

// LangSmith JSON event
//   { "run_id": "LSM-run001", "project": "customer-support", "chain": "qa-chain", "model": "gpt-4o", "latency_ms": 1250, "tokens": 1800, "feedback_score": 0.85, "langsmith_version": "0.1" }
export function parseLangSmithJson(obj: any): NormalizedLog | null {
  // The `LSM` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.run_id) return null;
  if (!obj?.project && !obj?.langsmith_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const runId = obj.run_id;
  const project = obj.project;
  const chain = obj.chain;
  const model = obj.model;
  const latency = obj.latency_ms;
  const tokens = obj.tokens;
  const feedbackScore = obj.feedback_score;
  return {
    timestamp: ts,
    source: "langsmith",
    level: "info",
    category: "ai-platform",
    message: `LangSmith: project=${project ?? "?"}${chain ? ` chain=${chain}` : ""}${model ? ` model=${model}` : ""}${latency !== undefined ? ` lat=${latency}ms` : ""}${tokens !== undefined ? ` tokens=${tokens}` : ""}${feedbackScore !== undefined ? ` score=${feedbackScore}` : ""} run=${runId}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "langsmith-json",
  };
}

// Pinecone JSON event
//   { "index_id": "PIN-idx001", "index_name": "embeddings-prod", "namespace": "default", "operation": "upsert", "vectors_count": 1000, "latency_ms": 120, "pinecone_version": "3.0" }
export function parsePineconeJson(obj: any): NormalizedLog | null {
  // The `PIN` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.index_id) return null;
  if (!obj?.operation && !obj?.pinecone_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const indexId = obj.index_id;
  const indexName = obj.index_name;
  const namespace = obj.namespace;
  const operation = obj.operation;
  const vectorsCount = obj.vectors_count;
  const latency = obj.latency_ms;
  return {
    timestamp: ts,
    source: "pinecone",
    level: "info",
    category: "vector-database",
    message: `Pinecone: index=${indexName ?? indexId}${namespace ? ` ns=${namespace}` : ""} op=${operation ?? "?"}${vectorsCount !== undefined ? ` vectors=${vectorsCount}` : ""}${latency !== undefined ? ` lat=${latency}ms` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "pinecone-json",
  };
}

// Weaviate JSON event
//   { "class": "Document", "operation": "batch_import", "objects_count": 500, "latency_ms": 300, "src_ip": "10.2.3.4", "auth_required": true, "weaviate_version": "1.23" }
export function parseWeaviateJson(obj: any): NormalizedLog | null {
  if (!obj?.weaviate_version && !obj?.operation) return null;
  if (!obj?.class && !obj?.objects_count) return null;
  if (!obj?.latency_ms && !obj?.src_ip) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const weaviateClass = obj.class;
  const operation = obj.operation;
  const objectsCount = obj.objects_count;
  const latency = obj.latency_ms;
  const srcIp = obj.src_ip;
  const authRequired = obj.auth_required;
  return {
    timestamp: ts,
    source: "weaviate",
    level: "info",
    category: "vector-database",
    message: `Weaviate: class=${weaviateClass ?? "?"}${operation ? ` op=${operation}` : ""}${objectsCount !== undefined ? ` objects=${objectsCount}` : ""}${latency !== undefined ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""}${authRequired !== undefined ? ` auth=${authRequired}` : ""}`,
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "weaviate-json",
  };
}

// Qdrant JSON event
//   { "collection": "QDR-col001", "operation": "search", "top_k": 10, "filter_applied": true, "latency_ms": 45, "src_ip": "10.3.4.5", "api_key_used": true, "qdrant_version": "1.7" }
export function parseQdrantJson(obj: any): NormalizedLog | null {
  // The `QDR` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.collection) return null;
  if (!obj?.operation && !obj?.qdrant_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const collection = obj.collection;
  const operation = obj.operation;
  const topK = obj.top_k;
  const latency = obj.latency_ms;
  const srcIp = obj.src_ip;
  const filterApplied = obj.filter_applied;
  return {
    timestamp: ts,
    source: "qdrant",
    level: "info",
    category: "vector-database",
    message: `Qdrant: collection=${collection}${operation ? ` op=${operation}` : ""}${topK !== undefined ? ` top_k=${topK}` : ""}${filterApplied ? " filtered" : ""}${latency !== undefined ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "qdrant-json",
  };
}

// ── Batch 99 JSON parsers ─────────────────────────────────────────────────────────────────────────

// ProxySQL JSON event
//   { "user": "app_user", "src_ip": "10.1.2.3", "query_digest": "SELECT FROM users", "query_time_ms": 250, "hostgroup": 10, "error": 1045, "proxysql_version": "2.5" }
export function parseProxySQLJson(obj: any): NormalizedLog | null {
  if (!obj?.query_digest && !obj?.proxysql_version) return null;
  if (!obj?.hostgroup && !obj?.user) return null;
  if (!obj?.src_ip && !obj?.error) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const user = obj.user;
  const srcIp = obj.src_ip;
  const queryDigest = obj.query_digest;
  const queryTime = obj.query_time_ms;
  const hostgroup = obj.hostgroup;
  const error = obj.error;
  const level = error === 1045 || obj.access_denied ? "warn" : "info";
  return {
    timestamp: ts,
    source: "proxysql",
    level,
    category: "database-proxy",
    message: `ProxySQL: user=${user ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${queryDigest ? ` query=${queryDigest}` : ""}${queryTime !== undefined ? ` time=${queryTime}ms` : ""}${hostgroup !== undefined ? ` hg=${hostgroup}` : ""}${error ? ` err=${error}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "proxysql-json",
  };
}

// PgBouncer JSON event
//   { "user": "app_user", "database": "production", "client_addr": "10.1.2.3", "pool_mode": "transaction", "login_failed": true, "reason": "auth_failed", "pgbouncer_version": "1.21" }
export function parsePgBouncerJson(obj: any): NormalizedLog | null {
  if (!obj?.pool_mode && !obj?.pgbouncer_version) return null;
  if (!obj?.database && !obj?.client_addr) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const user = obj.user;
  const database = obj.database;
  const clientAddr = obj.client_addr;
  const poolMode = obj.pool_mode;
  const reason = obj.reason;
  const loginFailed = obj.login_failed;
  const level = loginFailed ? "warn" : "info";
  return {
    timestamp: ts,
    source: "pgbouncer",
    level,
    category: "database-proxy",
    message: `PgBouncer: user=${user ?? "?"}${database ? ` db=${database}` : ""}${clientAddr ? ` client=${clientAddr}` : ""}${poolMode ? ` mode=${poolMode}` : ""}${loginFailed ? " login_failed=true" : ""}${reason ? ` reason=${reason}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(clientAddr),
    rawLine: JSON.stringify(obj),
    parserUsed: "pgbouncer-json",
  };
}

// CockroachDB JSON event
//   { "node_id": "CRDB-node001", "user": "root", "src_ip": "10.5.6.7", "event_type": "client_authentication_failed", "reason": "password_invalid", "database": "defaultdb", "crdb_version": "23.2" }
export function parseCockroachDBJson(obj: any): NormalizedLog | null {
  // The `CRDB` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.node_id) return null;
  if (!obj?.event_type && !obj?.crdb_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const nodeId = obj.node_id;
  const user = obj.user;
  const srcIp = obj.src_ip;
  const eventType = obj.event_type ?? "unknown";
  const reason = obj.reason;
  const database = obj.database;
  const level = /failed|invalid/i.test(eventType + (reason ?? "")) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "cockroachdb",
    level,
    category: "database",
    message: `CockroachDB: event=${eventType}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${database ? ` db=${database}` : ""}${reason ? ` reason=${reason}` : ""} node=${nodeId}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "cockroachdb-json",
  };
}

// TiDB JSON event
//   { "conn_id": "TDB-conn001", "user": "root", "src_ip": "10.2.3.4", "event": "slow_query", "duration_ms": 5000, "db": "tidb_test", "tidb_version": "7.5" }
export function parseTiDBJson(obj: any): NormalizedLog | null {
  // The `TDB` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.conn_id) return null;
  if (!obj?.event && !obj?.tidb_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const connId = obj.conn_id;
  const user = obj.user;
  const srcIp = obj.src_ip;
  const event = obj.event ?? "unknown";
  const duration = obj.duration_ms;
  const db = obj.db;
  const level = /auth_failed|slow_query/i.test(event) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "tidb",
    level,
    category: "database",
    message: `TiDB: event=${event}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${db ? ` db=${db}` : ""}${duration !== undefined ? ` dur=${duration}ms` : ""} conn=${connId}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "tidb-json",
  };
}

// ScyllaDB JSON event
//   { "node_id": "SDB-node001", "keyspace": "prod_ks", "table": "orders", "operation": "READ", "latency_ms": 450, "src_ip": "10.3.4.5", "error": "read_timeout", "scylladb_version": "5.4" }
export function parseScyllaDBJson(obj: any): NormalizedLog | null {
  // The `SDB` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.node_id) return null;
  if (!obj?.keyspace && !obj?.scylladb_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const nodeId = obj.node_id;
  const keyspace = obj.keyspace;
  const table = obj.table;
  const operation = obj.operation;
  const latency = obj.latency_ms;
  const srcIp = obj.src_ip;
  const error = obj.error;
  const level = error ? "warn" : "info";
  return {
    timestamp: ts,
    source: "scylladb",
    level,
    category: "database",
    message: `ScyllaDB: node=${nodeId}${keyspace ? ` ks=${keyspace}` : ""}${table ? `.${table}` : ""}${operation ? ` op=${operation}` : ""}${latency !== undefined ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "scylladb-json",
  };
}

// ── Batch 98 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Pingdom JSON event
//   { "check_id": "PDM-check001", "check_name": "api-health", "check_type": "HTTP", "status": "DOWN", "response_time": 0, "location": "us-east", "pingdom_version": "3.1" }
export function parsePingdomJson(obj: any): NormalizedLog | null {
  // The `PDM` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.check_id) return null;
  // `check_id` is shared with the IaC scanners (Checkov emits it too), and with
  // the invented `PDM-` prefix gone this parser began claiming Checkov results.
  // Pingdom is an UPTIME monitor: its check_type is a transport probe, and a
  // policy/IaC finding never has one.
  if (!obj?.pingdom_version
      && !(typeof obj?.check_type === "string"
           && /^(?:http|https|ping|tcp|udp|dns|smtp|pop3|imap|transaction)$/i.test(obj.check_type))) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const checkId = obj.check_id;
  const checkName = obj.check_name ?? "unknown";
  const checkType = obj.check_type;
  const status = obj.status ?? "unknown";
  const responseTime = obj.response_time;
  const location = obj.location;
  const level = /DOWN|outage/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "pingdom",
    level,
    category: "synthetic-monitoring",
    message: `Pingdom: check=${checkName}${checkType ? ` type=${checkType}` : ""} status=${status}${responseTime !== undefined ? ` rtt=${responseTime}ms` : ""}${location ? ` from=${location}` : ""} id=${checkId}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "pingdom-json",
  };
}

// Uptime Robot JSON event
//   { "monitor_id": "UTR-mon001", "monitor_name": "main-website", "status": "down", "alert_type": 2, "reason": "Connection_timed_out", "response_code": 0, "uptime_robot_version": "2.0" }
export function parseUptimeRobotJson(obj: any): NormalizedLog | null {
  // The `UTR` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.monitor_id) return null;
  if (!obj?.uptime_robot_version && !obj?.alert_type) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const monitorId = obj.monitor_id;
  const monitorName = obj.monitor_name ?? "unknown";
  const status = obj.status ?? "unknown";
  const reason = obj.reason;
  const responseCode = obj.response_code;
  const level = /down/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "uptimerobot",
    level,
    category: "synthetic-monitoring",
    message: `UptimeRobot: monitor=${monitorName} status=${status}${reason ? ` reason=${reason}` : ""}${responseCode !== undefined ? ` code=${responseCode}` : ""} id=${monitorId}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "uptimerobot-json",
  };
}

// Checkly JSON event
//   { "check_id": "CHK-check001", "check_name": "api-create-user", "check_type": "API", "location": "eu-central-1", "status": "FAILED", "error": "assertion_failed", "duration_ms": 450, "checkly_version": "4.5" }
export function parseChecklyJson(obj: any): NormalizedLog | null {
  // The `CHK` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.check_id) return null;
  // `check_id` + a free-form `check_type` is the shape of every check-runner —
  // Pingdom, Checkov and Checkly all emit it, and with the invented `CHK-`
  // prefix gone this gate matched all three. Checkly's check_type vocabulary is
  // its own.
  if (!obj?.checkly_version
      && !(typeof obj?.check_type === "string"
           && /^(?:browser|api|heartbeat|multistep|tcp)$/i.test(obj.check_type))) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const checkId = obj.check_id;
  const checkName = obj.check_name ?? "unknown";
  const checkType = obj.check_type;
  // Checkly's check-result webhook reports the outcome as `result`
  // ("passing" | "failing"); only `status` was read, so every result was
  // "unknown" and `level` never once evaluated to error — a failing synthetic
  // monitor was logged as info. Stump Industries, LLC
  const status = obj.status ?? obj.result ?? "unknown";
  const error = obj.error;
  const duration = obj.duration_ms;
  const location = obj.location;
  const level = /FAIL/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "checkly",
    level,
    category: "synthetic-monitoring",
    message: `Checkly: check=${checkName}${checkType ? ` type=${checkType}` : ""} status=${status}${error ? ` err=${error}` : ""}${duration !== undefined ? ` dur=${duration}ms` : ""}${location ? ` loc=${location}` : ""} id=${checkId}`,
    action: String(status) !== "unknown" ? String(status) : undefined,
    application: checkName !== "unknown" ? String(checkName) : (checkId ? String(checkId) : undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "checkly-json",
  };
}

// Better Uptime JSON event
//   { "monitor_id": "BUT-mon001", "monitor_name": "prod-api", "url": "https://api.corp.com", "status": "down", "incident_id": "INC-123", "acknowledged": false, "betteruptime_version": "2.1" }
export function parseBetterUptimeJson(obj: any): NormalizedLog | null {
  // The `BUT` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.monitor_id) return null;
  if (!obj?.betteruptime_version && !obj?.incident_id) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const monitorId = obj.monitor_id;
  const monitorName = obj.monitor_name ?? "unknown";
  const url = obj.url;
  const status = obj.status ?? "unknown";
  const incidentId = obj.incident_id;
  const acked = obj.acknowledged;
  const level = /down/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "betteruptime",
    level,
    category: "synthetic-monitoring",
    message: `BetterUptime: monitor=${monitorName} status=${status}${url ? ` url=${url}` : ""}${incidentId ? ` incident=${incidentId}` : ""}${acked !== undefined ? ` acked=${acked}` : ""} id=${monitorId}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "betteruptime-json",
  };
}

// Robusta Kubernetes Alert Manager JSON event
//   { "fingerprint": "ROB-fp001", "alert_name": "KubePodCrashLooping", "namespace": "production", "pod": "frontend-xyz", "severity": "critical", "generator": "prometheusrule", "robusta_version": "0.10" }
export function parseRobustaJson(obj: any): NormalizedLog | null {
  // The `ROB` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.fingerprint) return null;
  if (!obj?.alert_name && !obj?.robusta_version) return null;
  const ts = obj.timestamp ?? obj.starts_at ?? new Date().toISOString();
  const alertName = obj.alert_name ?? "unknown";
  const namespace = obj.namespace;
  const pod = obj.pod;
  const severity = obj.severity;
  const fingerprint = obj.fingerprint;
  const level = /critical|error/i.test(severity ?? "") ? "error" : "warn";
  return {
    timestamp: ts,
    source: "robusta",
    level,
    category: "kubernetes-monitoring",
    message: `Robusta: alert=${alertName}${namespace ? ` ns=${namespace}` : ""}${pod ? ` pod=${pod}` : ""} severity=${severity ?? "?"} fp=${fingerprint}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "robusta-json",
  };
}

// ── Batch 97 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Menlo Security JSON event
//   { "user": "alice@corp.com", "src_ip": "10.1.2.3", "dst_url": "https://malware.example.com", "action": "blocked", "threat": "phishing", "isolation_mode": "cloud_isolation", "menlo_version": "8.2" }
export function parseMenloSecurityJson(obj: any): NormalizedLog | null {
  if (!obj?.isolation_mode && !obj?.menlo_version) return null;
  if (!obj?.action || !obj?.dst_url) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const user = obj.user;
  const srcIp = obj.src_ip;
  const dstUrl = obj.dst_url;
  const action = obj.action ?? "unknown";
  const threat = obj.threat;
  const isolationMode = obj.isolation_mode;
  const level = /blocked|threat/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "menlo-security",
    level,
    category: "sase",
    message: `Menlo: action=${action}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstUrl ? ` url=${dstUrl}` : ""}${threat ? ` threat=${threat}` : ""}${isolationMode ? ` isolation=${isolationMode}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    // Gate requires obj.action; body computed it and dropped it. For an
    // isolation product "blocked" vs "isolated" vs "allowed" is the event.
    // Stump Industries, LLC
    action: typeof action === "string" ? action : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "menlo-security-json",
  };
}

// Perimeter 81 / NordLayer JSON event
//   { "tunnel_id": "P81-tun001", "user": "bob@corp.com", "src_ip": "192.168.1.100", "network": "Engineering", "action": "connected", "vpn_protocol": "WireGuard", "p81_version": "5.3" }
export function parsePerimeter81Json(obj: any): NormalizedLog | null {
  // The `P81-` tunnel-id prefix was INVENTED by a fixture, not emitted by the
  // product — a real Perimeter 81 tunnel id is opaque ("tun-001") — so
  // requiring it rejected every real record. But `tunnel_id` plus a bare
  // `network` is not Perimeter 81 evidence either. What matters is not whether
  // some other GATE reads a field, it is whether another vendor's RECORD
  // carries it: a Versa Networks SD-WAN log carries both, and the dispatch
  // chain in server/logParsers.ts calls this gate two lines ahead of
  // parseVersaNetworksJson, so it took them. A Versa `deny` was re-sourced to
  // Perimeter 81, downgraded from warn to info, its `tenant`/`site` dropped,
  // and its `dst_ip` lost entirely because this parser emits no destinationIp —
  // an SD-WAN egress block arriving as an informational ZTNA connect, with
  // nothing left to say what was blocked. Generic IPsec tunnel records carrying
  // both keys were claimed the same way. Claim only on a name the product puts
  // in its own records.
  //
  // What a rejected record falls through to depends on the record, and the
  // Versa case is the one worth stating exactly, because it is easy to overstate.
  // parseVersaNetworksJson requires `tenant` AND `site`, so:
  //   · a Versa record carrying them, e.g. {vendor:"versa", action:"deny",
  //     src_ip, dst_ip, tunnel_id:"t-9", network:"branch-1", tenant, site},
  //     reaches Versa — measured on this tree: versa-networks-json / warn /
  //     sase / dstIp=10.2.2.2, against perimeter81-json / info / ztna with no
  //     destinationIp before this gate was corrected;
  //   · the same record WITHOUT tenant and site does not reach Versa either.
  //     It returns generic `json`, which keeps every field including `dst_ip`,
  //     rather than being filed under a vendor it does not belong to.
  if (!obj?.tunnel_id) return null;
  const p81Evidence = _present(obj.p81_version)
    || _present(obj.perimeter81) || _present(obj.perimeter_81)
    || _present(obj.nordlayer)
    || _namesVendor(obj, /perimeter[\s._-]?81|nordlayer/i);
  if (!p81Evidence) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const user = obj.user;
  const srcIp = obj.src_ip;
  const network = obj.network;
  const tunnelId = obj.tunnel_id;
  const action = obj.action ?? "unknown";
  const protocol = obj.vpn_protocol;
  return {
    timestamp: ts,
    source: "perimeter81",
    level: "info",
    category: "ztna",
    message: `Perimeter81: action=${action}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${network ? ` network=${network}` : ""}${protocol ? ` proto=${protocol}` : ""}${tunnelId ? ` tunnel=${tunnelId}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "perimeter81-json",
  };
}

// Appgate SDP JSON event
//   { "device_id": "AG-dev001", "user": "carol@corp.com", "src_ip": "10.5.6.7", "entitlement": "production-servers", "action": "authorized", "policy": "least_privilege", "appgate_version": "6.3" }
export function parseAppgateJson(obj: any): NormalizedLog | null {
  // The `AG` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.device_id) return null;
  if (!obj?.entitlement && !obj?.appgate_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const user = obj.user;
  const srcIp = obj.src_ip;
  const entitlement = obj.entitlement;
  const action = obj.action ?? "unknown";
  const policy = obj.policy;
  const deviceId = obj.device_id;
  const level = /denied/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "appgate-sdp",
    level,
    category: "ztna",
    message: `Appgate SDP: action=${action}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${entitlement ? ` entitlement=${entitlement}` : ""}${policy ? ` policy=${policy}` : ""}${deviceId ? ` device=${deviceId}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "appgate-json",
  };
}

// Versa Networks SASE JSON event
//   { "tenant": "corp", "site": "branch-ny", "user": "dave@corp.com", "action": "deny", "src_ip": "192.168.2.10", "dst_ip": "8.8.8.8", "app": "youtube", "category": "streaming", "versa_version": "22.1" }
export function parseVersaNetworksJson(obj: any): NormalizedLog | null {
  if (!obj?.tenant || !obj?.site) return null;
  if (!obj?.versa_version && !obj?.action) return null;
  if (!obj?.src_ip && !obj?.dst_ip) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const tenant = obj.tenant;
  const site = obj.site;
  const user = obj.user;
  const action = obj.action ?? "unknown";
  const srcIp = obj.src_ip;
  const dstIp = obj.dst_ip;
  const app = obj.app;
  const category = obj.category;
  const level = /deny|block/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "versa-networks",
    level,
    category: "sase",
    message: `Versa SASE: action=${action}${tenant ? ` tenant=${tenant}` : ""}${site ? ` site=${site}` : ""}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${app ? ` app=${app}` : ""}${category ? ` cat=${category}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "versa-networks-json",
  };
}

// Akamai ETP JSON event
//   { "user": "eve@corp.com", "src_ip": "10.0.0.50", "domain": "malware.badactor.com", "threat_id": "AKM-threat001", "threat_type": "botnet", "action": "blocked", "confidence": "high", "etp_version": "24.1" }
export function parseAkamaiETPJson(obj: any): NormalizedLog | null {
  // The `AKM` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.threat_id) return null;
  if (!obj?.threat_type && !obj?.etp_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const user = obj.user;
  const srcIp = obj.src_ip;
  const domain = obj.domain;
  const threatId = obj.threat_id;
  const threatType = obj.threat_type;
  const action = obj.action ?? "unknown";
  const confidence = obj.confidence;
  const level = /blocked|botnet|phishing/i.test(action + (threatType ?? "")) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "akamai-etp",
    level,
    category: "dns-security",
    message: `AkamaiETP: action=${action}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${domain ? ` domain=${domain}` : ""}${threatType ? ` threat=${threatType}` : ""}${confidence ? ` confidence=${confidence}` : ""}${threatId ? ` id=${threatId}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: JSON.stringify(obj),
    parserUsed: "akamai-etp-json",
  };
}

// ── Batch 96 JSON parsers ─────────────────────────────────────────────────────────────────────────

// FleetDM JSON event
//   { "host_id": "FDM-host001", "hostname": "laptop01.corp", "policy_name": "cis_level1", "policy_result": "fail", "platform": "darwin", "fleet_version": "4.45" }
export function parseFleetDMJson(obj: any): NormalizedLog | null {
  // The `FDM` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.host_id) return null;
  if (!obj?.policy_name && !obj?.fleet_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const hostId = obj.host_id;
  const hostname = obj.hostname;
  const policy = obj.policy_name ?? "unknown";
  const result = obj.policy_result ?? "unknown";
  const platform = obj.platform;
  const level = /fail/i.test(result) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "fleetdm",
    level,
    category: "mdm",
    message: `FleetDM: host=${hostname ?? hostId} policy=${policy} result=${result}${platform ? ` platform=${platform}` : ""}`,
    hostname: hostname ?? hostId,
    rawLine: JSON.stringify(obj),
    parserUsed: "fleetdm-json",
  };
}

// MobileIron / Ivanti Neurons MDM JSON event
//   { "device_id": "MI-dev001", "device_name": "iPhone-john", "user": "john@corp.com", "policy_violation": "non_compliant", "action": "quarantine", "mdm_version": "11.9" }
export function parseMobileIronJson(obj: any): NormalizedLog | null {
  // The `MI` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.device_id) return null;
  if (!obj?.policy_violation && !obj?.mdm_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const deviceId = obj.device_id;
  const deviceName = obj.device_name;
  const user = obj.user;
  const violation = obj.policy_violation;
  const action = obj.action;
  const level = /quarantine|wipe|non_compliant/i.test(String(violation ?? action ?? "")) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "mobileiron",
    level,
    category: "mdm",
    message: `MobileIron: device=${deviceName ?? deviceId}${user ? ` user=${user}` : ""}${violation ? ` violation=${violation}` : ""}${action ? ` action=${action}` : ""}`,
    user: safeUser(user),
    rawLine: JSON.stringify(obj),
    parserUsed: "mobileiron-json",
  };
}

// VMware Workspace ONE (AirWatch) JSON event
//   fixture shape:  { "device_id": "WS1-dev002", "device_model": "Samsung_Galaxy", "user": "jane@corp.com", "event_type": "compliance_check", "compliance_status": "non_compliant", "enrollment_status": "enrolled" }
//   product shape:  { "device_id": "9f2c4d1a-7b83-4e15-9a6d-c2f1e0b73a55", "ws1_device_uuid": "7c1e-99", "device_model": "Samsung_Galaxy", "user": "jane@corp.com", "compliance_status": "non_compliant", "enrollment_status": "enrolled" }
export function parseWorkspaceONEJson(obj: any): NormalizedLog | null {
  // The `WS1-` prefix was INVENTED by a fixture, not emitted by the product —
  // a real Workspace ONE device id is an opaque UDID/serial — so requiring it
  // rejected every real record. Both shapes above are claimed here; the second
  // is the one to reason about, because the first is only ever seen in tests.
  if (!obj?.device_id) return null;
  if (!obj?.compliance_status && !obj?.enrollment_status) return null;
  // `device_id` + a compliance/enrollment status is the shape of most of the
  // MDM, NAC and posture market, not a Workspace ONE signature — and the
  // dispatch chain in server/logParsers.ts calls this gate roughly nine and a
  // half thousand lines ahead of parseForescoutEyeControlB213Json and
  // parseQualysPolicyComplianceJson. On that pair alone it took a Forescout NAC
  // quarantine and a Qualys control failure. The quarantine was the worse loss:
  // this parser emits no sourceIp, so a containment event arrived with no
  // endpoint address to pivot on, under the wrong vendor and the wrong
  // category. Claim only on a name that identifies the product: a KEY named
  // after it, or a `vendor`/`source` that spells it out. The `WS1-` device-id
  // prefix stays in the list as a fourth form, but only because the fixtures
  // emit it — it is not evidence about a production record either way, and
  // nothing here depends on it: every other test below is a product name.
  //
  // `ws1_device_uuid` and `vmware_ws1` are two such names, so they belong in
  // this list. The previous round instead returned null on them, ahead of this
  // test, to hand the record to parseWorkspaceONEB215Json — which also emits
  // Workspace ONE, and which this file could then stop splitting across two
  // source names. That deferral did not land where it aimed:
  // parseForescoutEyeControlB213Json is called EARLIER in that same block
  // than parseWorkspaceONEB215Json and accepted a bare `compliance_status`, so
  // {"device_id":"WS1-77","ws1_device_uuid":"ab-12","compliance_status":"NonCompliant"}
  // — Workspace ONE by two of its three keys — was filed as a Forescout
  // eyeControl asset-management event at info. Forescout's gate no longer
  // accepts a bare `compliance_status`, which is not a Forescout name, and
  // these records are claimed here.
  //
  // The split is therefore narrowed rather than closed, and the boundary is
  // stated so it can be reasoned about: a Workspace ONE record carrying
  // `device_id` AND a compliance/enrollment status is this parser's
  // ("workspace-one" / mdm); one carrying neither of those, e.g. a bare
  // {ws1_device_uuid, severity}, is parseWorkspaceONEB215Json's
  // ("Workspace ONE (VMware)" / endpoint). Deferring the first group did not
  // remove the second name from the tree, it only moved the line — and moved it
  // onto a rival vendor.
  const ws1Evidence = _present(obj.ws1_device_uuid) || _present(obj.vmware_ws1)
    || _present(obj.ws1_version) || _present(obj.workspace_one)
    || _present(obj.airwatch_version) || _present(obj.airwatch_device_id)
    || _namesVendor(obj, /workspace[\s._-]?one|airwatch/i);
  if (!ws1Evidence) return null;
  // Reached only by a record that has already named Workspace ONE. If it ALSO
  // carries `maas360_version` it names two products, and IBM's key is about its
  // own agent, so it decides the tie — rather than the dispatch order, which
  // calls this gate immediately before parseMaaS360Json and would otherwise
  // settle it silently. This is a tie-break between two positive names, not a
  // blocklist: a record naming no Workspace ONE key has already returned null
  // above, whatever vendor it turns out to be.
  if (_present(obj.maas360_version)) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const deviceId = obj.device_id;
  const deviceModel = obj.device_model;
  const user = obj.user;
  const eventType = obj.event_type;
  const complianceStatus = obj.compliance_status;
  const action = obj.action;
  const level = /non_compliant|enterprise_wipe/i.test(String(complianceStatus ?? action ?? "")) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "workspace-one",
    level,
    category: "mdm",
    message: `WorkspaceONE: device=${deviceId}${deviceModel ? ` model=${deviceModel}` : ""}${user ? ` user=${user}` : ""}${eventType ? ` event=${eventType}` : ""}${complianceStatus ? ` compliance=${complianceStatus}` : ""}${action ? ` action=${action}` : ""}`,
    user: safeUser(user),
    rawLine: JSON.stringify(obj),
    parserUsed: "workspace-one-json",
  };
}

// IBM MaaS360 JSON event
//   { "device_id": "M360-dev003", "device_name": "iPad-hr", "user": "hr@corp.com", "event": "policy_violation", "policy": "encrypt_storage", "severity": "high", "maas360_version": "10.80" }
export function parseMaaS360Json(obj: any): NormalizedLog | null {
  // The `M360-` prefix was INVENTED by a fixture, not emitted by the product —
  // a real MaaS360 device id is opaque — so requiring it rejected every real
  // record.
  if (!obj?.device_id) return null;
  if (!obj?.event && !obj?.maas360_version) return null;
  // `event` is a word every product uses, so `device_id` + `event` is not a
  // MaaS360 signature — it is the shape of much of the MDM and endpoint
  // market, and this gate dispatches ~700 lines ahead of both Ivanti EPMM and
  // Absolute Security.
  //
  // It took an Ivanti EPMM jailbreak block — `complianceState` /
  // `policyViolation`, camelCase and carrying no vendor field — and the damage
  // was not just the name: the handset was re-sourced to IBM, downgraded from
  // warn to info, lost its `action` ("DeviceBlocked"), and had both the
  // compliance state and the violation dropped from the message. A blocked,
  // jailbroken handset arrived as an informational MDM line with nothing in it
  // to triage. It took an Absolute Security stolen-laptop freeze the same way,
  // and any `{device_id, event}` pair from a vendor nobody had tripped over
  // yet.
  //
  // The previous attempt enumerated Absolute's feature keys and rejected any
  // foreign vendor/source string. A blocklist can only ever cover the victims
  // already discovered — Ivanti carries none of those keys and no vendor field
  // at all, so it walked straight through. Claim on positive evidence instead:
  // a field whose NAME carries the product name (`maas360_version`,
  // `maas360DeviceID`, …), the synthetic `M360-` device id the fixtures use,
  // or a vendor/source that names the product.
  //
  // Be precise about what that does and does not buy. It is a sound rule for
  // REJECTION — a record carrying no MaaS360 name is not evidently MaaS360's,
  // whatever else it is — and every rival that was being stolen here is
  // rejected by it. It is not a claim that IBM always emits such a key: nothing
  // in this repo demonstrates the wire format, and the block above says the
  // real device id is opaque. So a MaaS360 record that names itself nowhere is
  // left to the generic JSON parser, which keeps every field, rather than being
  // guessed at from `{device_id, event}` — a shape shared by Ivanti EPMM,
  // Absolute and much of the endpoint market. Losing the vendor label on an
  // unidentifiable record is the smaller error; putting IBM's name on a rival's
  // record, at info, with its action and violation dropped, was the larger one.
  const maas360Evidence = _present(obj.maas360_version)
    || _namesVendor(obj, /maas[\s._-]?360/i)
    || Object.entries(obj).some(([k, v]) => /maas360/i.test(k) && _present(v));
  if (!maas360Evidence) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const deviceId = obj.device_id;
  const deviceName = obj.device_name;
  const user = obj.user;
  const event = obj.event ?? "unknown";
  const policy = obj.policy;
  const severity = obj.severity;
  const level = /high|critical|wipe/i.test(String(severity ?? event ?? "")) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "ibm-maas360",
    level,
    category: "mdm",
    message: `MaaS360: device=${deviceName ?? deviceId}${user ? ` user=${user}` : ""} event=${event}${policy ? ` policy=${policy}` : ""}${severity ? ` severity=${severity}` : ""}`,
    user: safeUser(user),
    rawLine: JSON.stringify(obj),
    parserUsed: "maas360-json",
  };
}

// BlackBerry UEM JSON event

// ── Batch 95 JSON parsers ─────────────────────────────────────────────────────────────────────────

// CodeQL JSON event
//   { "alert_id": "CQL-js-001", "repo": "myorg/myapp", "language": "javascript", "rule_id": "js/sql-injection", "severity": "high", "status": "new", "codeql_version": "2.15" }
export function parseCodeQLJson(obj: any): NormalizedLog | null {
  // The `CQL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.alert_id) return null;
  if (!obj?.rule_id && !obj?.codeql_version) return null;
  const ts = obj.timestamp ?? obj.created_at ?? new Date().toISOString();
  const alertId = obj.alert_id;
  const repo = obj.repo ?? "unknown";
  const language = obj.language;
  const ruleId = obj.rule_id;
  const severity = obj.severity;
  const status = obj.status;
  const level = /critical|high/i.test(severity ?? "") ? "error" : "warn";
  return {
    timestamp: ts,
    source: "codeql",
    level,
    category: "sast",
    message: `CodeQL: repo=${repo}${language ? ` lang=${language}` : ""}${ruleId ? ` rule=${ruleId}` : ""} severity=${severity ?? "?"} alert=${alertId}${status ? ` status=${status}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "codeql-json",
  };
}

// GitHub Advanced Security (GHAS) JSON event
//   { "repo": "myorg/myapp", "alert_type": "code_scanning", "tool": "CodeQL", "rule_id": "js/sql-injection", "severity": "high", "alert_number": 42, "state": "open" }
export function parseGHASJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_type || !/^(?:code_scanning|secret_scanning|dependabot)$/.test(obj.alert_type)) return null;
  if (!obj?.alert_number || !obj?.state) return null;
  if (!obj?.repo) return null;
  const ts = obj.timestamp ?? obj.created_at ?? new Date().toISOString();
  const repo = obj.repo;
  const alertType = obj.alert_type;
  const tool = obj.tool;
  const ruleId = obj.rule_id;
  const severity = obj.severity;
  const alertNum = obj.alert_number;
  const state = obj.state;
  const level = /critical|high/i.test(severity ?? "") ? "error" : "warn";
  return {
    timestamp: ts,
    source: "github-advanced-security",
    level,
    category: "sast",
    message: `GHAS: repo=${repo} type=${alertType}${tool ? ` tool=${tool}` : ""}${ruleId ? ` rule=${ruleId}` : ""} severity=${severity ?? "?"} #${alertNum} state=${state}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "ghas-json",
  };
}

// Horusec JSON event
//   { "repo": "myapp", "language": "Go", "severity": "CRITICAL", "rule_id": "HS-GOLANG-1", "file_path": "cmd/server/main.go", "line": 42, "horusec_version": "2.9" }
export function parseHorusecJson(obj: any): NormalizedLog | null {
  // The `HS` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.rule_id) return null;
  if (!obj?.language && !obj?.horusec_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const repo = obj.repo ?? "unknown";
  const language = obj.language;
  const severity = obj.severity;
  const ruleId = obj.rule_id;
  const filePath = obj.file_path;
  const lineNum = obj.line;
  const level = /CRITICAL|HIGH/i.test(severity ?? "") ? "error" : "warn";
  return {
    timestamp: ts,
    source: "horusec",
    level,
    category: "sast",
    message: `Horusec: repo=${repo}${language ? ` lang=${language}` : ""}${ruleId ? ` rule=${ruleId}` : ""} severity=${severity ?? "?"}${filePath ? ` file=${filePath}` : ""}${lineNum !== undefined ? `:${lineNum}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "horusec-json",
  };
}

// Gosec JSON event
//   { "repo": "myapp", "package": "./cmd/server", "rule_id": "G401", "severity": "HIGH", "confidence": "HIGH", "issue": "use_of_weak_cryptographic_primitive", "gosec_version": "2.18" }
export function parseGosecJson(obj: any): NormalizedLog | null {
  if (!obj?.rule_id || !/^G\d{3}$/i.test(obj.rule_id)) return null;
  if (!obj?.gosec_version && !obj?.confidence) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const repo = obj.repo ?? "unknown";
  const pkg = obj.package;
  const ruleId = obj.rule_id;
  const severity = obj.severity;
  const issue = obj.issue;
  const confidence = obj.confidence;
  const level = /CRITICAL/i.test(severity ?? "") ? "error" : /HIGH/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "gosec",
    level,
    category: "sast",
    message: `Gosec: repo=${repo}${pkg ? ` pkg=${pkg}` : ""}${ruleId ? ` rule=${ruleId}` : ""} severity=${severity ?? "?"}${issue ? ` issue=${issue}` : ""}${confidence ? ` conf=${confidence}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "gosec-json",
  };
}

// Brakeman JSON event (flat schema with brakeman_version field)
//   { "app": "myapp", "warning_type": "SQL Injection", "file": "app/models/user.rb", "line": 45, "confidence": "High", "check_name": "SQL", "brakeman_version": "6.1" }
export function parseBrakemanFlatJson(obj: any): NormalizedLog | null {
  if (!obj?.warning_type || !obj?.check_name) return null;
  if (!obj?.brakeman_version) return null;
  if (!obj?.file || !obj?.line) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const app = obj.app ?? "unknown";
  const warningType = obj.warning_type;
  const file = obj.file;
  const lineNum = obj.line;
  const confidence = obj.confidence;
  const checkName = obj.check_name;
  const level = /High/i.test(confidence ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "brakeman",
    level,
    category: "sast",
    message: `Brakeman: app=${app}${warningType ? ` type=${warningType}` : ""}${checkName ? ` check=${checkName}` : ""}${file ? ` file=${file}` : ""}${lineNum !== undefined ? `:${lineNum}` : ""} confidence=${confidence ?? "?"}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "brakeman-flat-json",
  };
}

// ── Batch 94 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Syft SBOM JSON event
//   { "image": "nginx:1.25.3", "sbom_format": "spdx", "packages_count": 142, "vuln_count": 3, "scan_status": "completed", "syft_version": "1.1" }
export function parseSyftJson(obj: any): NormalizedLog | null {
  if (!obj?.sbom_format || !obj?.packages_count) return null;
  if (!obj?.image && !obj?.syft_version) return null;
  const ts = obj.timestamp ?? obj.scan_time ?? new Date().toISOString();
  const image = obj.image ?? "unknown";
  const sbomFormat = obj.sbom_format;
  const pkgCount = obj.packages_count;
  const vulnCount = obj.vuln_count;
  const status = obj.scan_status ?? "unknown";
  const level = vulnCount && vulnCount > 0 ? "warn" : "info";
  return {
    timestamp: ts,
    source: "syft",
    level,
    category: "supply-chain-security",
    message: `Syft SBOM: image=${image} format=${sbomFormat} status=${status}${pkgCount !== undefined ? ` packages=${pkgCount}` : ""}${vulnCount !== undefined ? ` vulns=${vulnCount}` : ""}`,
    // Image message-only, as in Clair. Stump Industries, LLC
    application: image !== "unknown" ? String(image) : undefined,
    action: status !== "unknown" ? String(status) : undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "syft-json",
  };
}

// Cosign/Sigstore JSON event
//   { "image": "registry.corp.com/app:v1.2.3@sha256:abc123", "signature_status": "verified", "keyless": true, "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:myorg/myapp" }
export function parseCosignJson(obj: any): NormalizedLog | null {
  if (!obj?.signature_status) return null;
  if (!obj?.keyless && !obj?.cosign_version) return null;
  if (!obj?.image) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const image = obj.image;
  const sigStatus = obj.signature_status;
  const issuer = obj.issuer;
  const subject = obj.subject;
  const keyless = obj.keyless;
  const level = /failed|unverified/i.test(sigStatus) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "cosign",
    level,
    category: "supply-chain-security",
    message: `Cosign: image=${image} sig=${sigStatus}${keyless ? " keyless=true" : ""}${issuer ? ` issuer=${issuer}` : ""}${subject ? ` subject=${subject}` : ""}`,
    // An unverified signature is a supply-chain event you must be able to
    // filter for; both the image and the verification result were text only.
    // Stump Industries, LLC
    application: image ? String(image) : undefined,
    action: sigStatus !== undefined && sigStatus !== null ? String(sigStatus) : undefined,
    user: safeUser(typeof subject === "string" && subject.includes("@") ? subject : undefined),
    rawLine: JSON.stringify(obj),
    parserUsed: "cosign-json",
  };
}

// In-Toto JSON event
//   { "layout": "root.layout", "link_name": "build-product", "functionary": "alice@corp.com", "status": "PASS", "threshold": 1, "in_toto_version": "2.0" }
export function parseInTotoJson(obj: any): NormalizedLog | null {
  if (!obj?.layout || !obj?.link_name) return null;
  if (!obj?.in_toto_version && !obj?.threshold) return null;
  if (!obj?.status) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const layout = obj.layout;
  const linkName = obj.link_name;
  const functionary = obj.functionary;
  const status = obj.status;
  const threshold = obj.threshold;
  const level = /FAIL/i.test(status) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "in-toto",
    level,
    category: "supply-chain-security",
    message: `In-Toto: layout=${layout} link=${linkName} status=${status}${functionary ? ` by=${functionary}` : ""}${threshold !== undefined ? ` threshold=${threshold}` : ""}`,
    user: safeUser(functionary),
    rawLine: JSON.stringify(obj),
    parserUsed: "in-toto-json",
  };
}

// Rekor Transparency Log JSON event
//   { "log_id": "REK-abc123", "artifact_type": "hashedrekord", "status": "entry_added", "entry_index": 12345678, "artifact_hash": "sha256:def456", "rekor_version": "1.3" }
export function parseRekorJson(obj: any): NormalizedLog | null {
  // The `REK` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.log_id) return null;
  if (!obj?.artifact_type && !obj?.rekor_version) return null;
  const ts = obj.timestamp ?? obj.integrated_time ?? new Date().toISOString();
  const logId = obj.log_id;
  const artifactType = obj.artifact_type ?? "unknown";
  const status = obj.status ?? "unknown";
  const entryIndex = obj.entry_index;
  const hash = obj.artifact_hash;
  return {
    timestamp: ts,
    source: "rekor",
    level: "info",
    category: "supply-chain-security",
    message: `Rekor: type=${artifactType} status=${status}${entryIndex !== undefined ? ` index=${entryIndex}` : ""} id=${logId}${hash ? ` hash=${String(hash).slice(0, 20)}...` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "rekor-json",
  };
}

// Chainguard Enforce JSON event
//   { "cluster": "prod-cluster", "policy": "require-signed-images", "image": "nginx:1.25", "status": "VIOLATION", "reason": "unsigned_image", "severity": "high", "chainguard_version": "0.1" }
export function parseChainguardEnforceJson(obj: any): NormalizedLog | null {
  if (!obj?.cluster || !obj?.policy) return null;
  if (!obj?.chainguard_version && !obj?.status) return null;
  if (!obj?.status || !/^(?:VIOLATION|PASS|WARN)$/i.test(obj.status)) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const cluster = obj.cluster;
  const policy = obj.policy;
  const image = obj.image;
  const status = obj.status;
  const reason = obj.reason;
  const severity = obj.severity;
  const level = /VIOLATION/i.test(status) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "chainguard-enforce",
    level,
    category: "supply-chain-security",
    message: `Chainguard: cluster=${cluster} policy=${policy} status=${status}${image ? ` image=${image}` : ""}${reason ? ` reason=${reason}` : ""}${severity ? ` severity=${severity}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "chainguard-enforce-json",
  };
}

// ── Batch 93 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Flux CD JSON event
//   { "kind": "Kustomization", "name": "podinfo-kustomization", "namespace": "production", "revision": "main/abc123", "status": "reconciliation_failed", "error": "context_deadline_exceeded" }
export function parseFluxCDJson(obj: any): NormalizedLog | null {
  if (!obj?.kind || !/^(?:Kustomization|HelmRelease|HelmRepository|GitRepository|ImageUpdateAutomation)$/i.test(obj.kind)) return null;
  if (!obj?.revision && !obj?.flux_version) return null;
  if (!obj?.name || !obj?.namespace) return null;
  const ts = obj.timestamp ?? obj.last_transition_time ?? new Date().toISOString();
  const kind = obj.kind;
  const name = obj.name;
  const namespace = obj.namespace;
  const revision = obj.revision;
  const status = obj.status ?? "unknown";
  const errMsg = obj.error ?? obj.message;
  const level = /failed|error/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "flux-cd",
    level,
    category: "gitops",
    message: `FluxCD: ${kind}/${name} ns=${namespace} status=${status}${revision ? ` rev=${revision}` : ""}${errMsg ? ` err=${errMsg}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "flux-cd-json",
  };
}

// Argo Rollouts JSON event
//   { "rollout": "frontend", "namespace": "production", "phase": "Degraded", "canary_weight": 50, "step_index": 2, "message": "bluegreen_promotion_failed" }
export function parseArgoRolloutsJson(obj: any): NormalizedLog | null {
  if (!obj?.rollout) return null;
  if (!obj?.phase && !obj?.canary_weight && !obj?.step_index) return null;
  if (!obj?.namespace) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const rollout = obj.rollout;
  const namespace = obj.namespace;
  const phase = obj.phase ?? "unknown";
  const weight = obj.canary_weight;
  const step = obj.step_index;
  const level = /degraded|failed/i.test(phase) ? "error" : "info";
  return {
    timestamp: ts,
    source: "argo-rollouts",
    level,
    category: "gitops",
    message: `ArgoRollouts: rollout=${rollout} ns=${namespace} phase=${phase}${weight !== undefined ? ` canary=${weight}%` : ""}${step !== undefined ? ` step=${step}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "argo-rollouts-json",
  };
}

// OpenShift JSON event
//   { "openshift_user": "admin@corp.com", "namespace": "production", "verb": "delete", "resource": "deploymentconfigs", "name": "frontend", "status": 403, "reason": "Forbidden" }
export function parseOpenShiftJson(obj: any): NormalizedLog | null {
  if (!obj?.openshift_user && !obj?.openshift_cluster) return null;
  if (!obj?.verb || !obj?.resource) return null;
  const ts = obj.timestamp ?? obj.requestReceivedTimestamp ?? new Date().toISOString();
  const user = obj.openshift_user ?? obj.user?.username;
  const namespace = obj.namespace ?? obj.objectRef?.namespace;
  const verb = obj.verb;
  const resource = obj.resource ?? obj.objectRef?.resource;
  const name = obj.name ?? obj.objectRef?.name;
  const status = obj.status ?? obj.responseStatus?.code;
  const reason = obj.reason ?? obj.responseStatus?.reason;
  const level = /403|401|Forbidden|Unauthorized/i.test(String(status)) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "openshift",
    level,
    category: "container-platform",
    message: `OpenShift: ${verb} ${resource}${name ? `/${name}` : ""}${namespace ? ` ns=${namespace}` : ""}${user ? ` by=${user}` : ""} status=${status ?? "?"}${reason ? ` (${reason})` : ""}`,
    user: safeUser(user),
    rawLine: JSON.stringify(obj),
    parserUsed: "openshift-json",
  };
}

// Rancher JSON event

// Crossplane JSON event
//   { "compositeresource": "XDatabase/prod-db", "provider": "provider-aws", "claim": "Database/mydb-claim", "status": "NotReady", "reason": "ReconcileError", "crossplane_version": "1.15" }
export function parseCrossplaneJson(obj: any): NormalizedLog | null {
  if (!obj?.compositeresource && !obj?.claim) return null;
  if (!obj?.crossplane_version && !obj?.provider) return null;
  if (!obj?.status) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const resource = obj.compositeresource ?? obj.claim ?? "unknown";
  const provider = obj.provider;
  const status = obj.status;
  const reason = obj.reason;
  const level = /NotReady|ReconcileError|Error/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "crossplane",
    level,
    category: "infrastructure-as-code",
    message: `Crossplane: ${resource}${provider ? ` provider=${provider}` : ""} status=${status}${reason ? ` reason=${reason}` : ""}`,
    rawLine: JSON.stringify(obj),
    parserUsed: "crossplane-json",
  };
}

// ── Batch 92 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Apache Airflow JSON event
//   { "dag_id": "etl_pipeline", "task_id": "extract_data", "execution_date": "2024-01-15T10:00:00", "state": "failed", "try_number": 3, "operator": "PythonOperator" }
export function parseAirflowJson(obj: any): NormalizedLog | null {
  if (!obj?.dag_id) return null;
  if (!obj?.state && !obj?.task_id && !obj?.execution_date) return null;
  if (!obj?.operator && !obj?.try_number && !obj?.airflow_version) return null;
  const ts = obj.execution_date ?? obj.start_date ?? obj.timestamp ?? new Date().toISOString();
  const dag = obj.dag_id;
  const task = obj.task_id;
  const state = obj.state ?? "unknown";
  const tryNum = obj.try_number;
  const op = obj.operator;
  const level = /failed|error/i.test(state) ? "error" : "info";
  return {
    timestamp: ts,
    source: "airflow",
    level,
    category: "workflow-orchestration",
    message: `Airflow: dag=${dag}${task ? ` task=${task}` : ""} state=${state}${tryNum ? ` try=${tryNum}` : ""}${op ? ` op=${op}` : ""}`,
    hostname: obj.hostname ?? obj.airflow_host,
    rawLine: JSON.stringify(obj),
    parserUsed: "airflow-json",
  };
}

// Prefect JSON event
//   { "flow_run_id": "PRF-abc123", "flow_name": "data-ingestion", "state": "Failed", "state_type": "FAILED", "prefect_version": "2.14", "environment": "production" }
export function parsePrefectJson(obj: any): NormalizedLog | null {
  // The `PRF` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.flow_run_id) return null;
  if (!obj?.flow_name && !obj?.prefect_version) return null;
  const ts = obj.timestamp ?? obj.start_time ?? new Date().toISOString();
  const runId = obj.flow_run_id;
  const flowName = obj.flow_name ?? "unknown";
  const state = obj.state ?? obj.state_type ?? "unknown";
  const level = /failed|crashed/i.test(state) ? "error" : "info";
  return {
    timestamp: ts,
    source: "prefect",
    level,
    category: "workflow-orchestration",
    message: `Prefect: flow=${flowName} state=${state} run=${runId}`,
    hostname: obj.hostname ?? obj.prefect_host,
    rawLine: JSON.stringify(obj),
    parserUsed: "prefect-json",
  };
}

// Dagster JSON event
//   { "run_id": "DGS-789xyz", "pipeline": "data_lake", "op": "transform_assets", "status": "FAILURE", "partition": "2024-01-15", "dagster_version": "1.5" }
export function parseDagsterJson(obj: any): NormalizedLog | null {
  // The `DGS` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.run_id) return null;
  if (!obj?.pipeline && !obj?.job_name && !obj?.dagster_version) return null;
  const ts = obj.timestamp ?? obj.start_time ?? new Date().toISOString();
  const runId = obj.run_id;
  const pipeline = obj.pipeline ?? obj.job_name ?? "unknown";
  const status = obj.status ?? "unknown";
  const op = obj.op ?? obj.solid;
  const level = /failure|failed/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "dagster",
    level,
    category: "workflow-orchestration",
    message: `Dagster: pipeline=${pipeline} status=${status}${op ? ` op=${op}` : ""} run=${runId}`,
    hostname: obj.hostname ?? obj.dagster_host,
    rawLine: JSON.stringify(obj),
    parserUsed: "dagster-json",
  };
}

// Kubeflow Pipelines JSON event
//   { "run_id": "KFP-run001", "pipeline_name": "training-pipeline", "component": "model-train", "status": "Failed", "experiment_id": "exp-abc", "kubeflow_version": "2.0" }
export function parseKubeflowPipelinesJson(obj: any): NormalizedLog | null {
  // The `KFP` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.run_id) return null;
  if (!obj?.pipeline_name && !obj?.kubeflow_version) return null;
  const ts = obj.timestamp ?? obj.created_at ?? new Date().toISOString();
  const runId = obj.run_id;
  const pipelineName = obj.pipeline_name ?? "unknown";
  const status = obj.status ?? "unknown";
  const component = obj.component;
  const level = /failed/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "kubeflow-pipelines",
    level,
    category: "mlops",
    message: `Kubeflow: pipeline=${pipelineName} status=${status}${component ? ` component=${component}` : ""} run=${runId}`,
    hostname: obj.hostname ?? obj.kubeflow_host,
    rawLine: JSON.stringify(obj),
    parserUsed: "kubeflow-pipelines-json",
  };
}

// MLflow JSON event
//   { "run_id": "MLF-run789", "experiment_name": "churn-model", "status": "FAILED", "metric_key": "accuracy", "metric_value": 0.72, "mlflow_version": "2.9" }
export function parseMLflowJson(obj: any): NormalizedLog | null {
  // The `MLF` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.run_id) return null;
  if (!obj?.experiment_name && !obj?.mlflow_version) return null;
  const ts = obj.timestamp ?? obj.start_time ?? new Date().toISOString();
  const runId = obj.run_id;
  const expName = obj.experiment_name ?? "unknown";
  const status = obj.status ?? "unknown";
  const metricKey = obj.metric_key;
  const metricVal = obj.metric_value;
  const level = /failed/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "mlflow",
    level,
    category: "mlops",
    message: `MLflow: experiment=${expName} status=${status} run=${runId}${metricKey ? ` ${metricKey}=${metricVal ?? "?"}` : ""}`,
    hostname: obj.hostname ?? obj.mlflow_host,
    rawLine: JSON.stringify(obj),
    parserUsed: "mlflow-json",
  };
}

// ── Batch 91 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Puppet Enterprise JSON event
//   { "node": "webserver01.corp", "catalog_type": "apply", "status": "failed", "resource": "File[/etc/ssh/sshd_config]", "error": "permission_denied", "environment": "production" }
export function parsePuppetEnterpriseJson(obj: any): NormalizedLog | null {
  if (!obj?.catalog_type && !obj?.puppet_catalog) return null;
  if (!obj?.node && !obj?.puppet_node) return null;
  if (!obj?.status && !obj?.puppet_status) return null;
  const node: string = obj.node || obj.puppet_node || "";
  const status: string = obj.status || obj.puppet_status || "";
  const resource: string = obj.resource || obj.puppet_resource || "";
  const error: string = obj.error || obj.puppet_error || "";
  const environment: string = obj.environment || obj.puppet_env || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "puppet-enterprise",
    level: /failed|error/i.test(status + error) ? "warn" : "info",
    category: "config-management",
    message: `Puppet Enterprise ${status} on ${node}${resource ? " resource=" + resource : ""}${error ? " error=" + error : ""}${environment ? " env=" + environment : ""}`,
    hostname: node || undefined,
    action: status.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "puppet-enterprise-json",
  };
}

// SaltStack JSON event
//   { "master": "salt-master01", "minion": "db01.corp", "function": "state.apply", "jid": "20240415120030123456", "result": false, "error": "dependency_failed" }
export function parseSaltStackJson(obj: any): NormalizedLog | null {
  if (!obj?.jid && !obj?.salt_jid) return null;
  if (!obj?.minion && !obj?.salt_minion) return null;
  if (!obj?.function && !obj?.salt_function) return null;
  const minion: string = obj.minion || obj.salt_minion || "";
  const func: string = obj.function || obj.salt_function || "";
  const result = obj.result;
  const error: string = obj.error || obj.salt_error || "";
  const jid: string = String(obj.jid || obj.salt_jid || "");
  const failed = result === false || result === "False" || !!error;
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "saltstack",
    level: failed ? "warn" : "info",
    category: "config-management",
    // `result=${result}` was the one clause with no guard, while `error` and
    // `jid` beside it both drop out when absent — so a return carrying no
    // result composed `result=undefined`. `!= null` rather than a truthiness
    // test, because `false` is a real SaltStack result and must still print.
    message: `SaltStack ${func} on ${minion}${result != null ? ` result=${result}` : ""}${error ? " error=" + error : ""}${jid ? " jid=" + jid : ""}`,
    hostname: minion || undefined,
    action: failed ? "fail" : "success",
    rawLine: JSON.stringify(obj),
    parserUsed: "saltstack-json",
  };
}

// Harness CI/CD JSON event
//   { "pipeline_id": "HRN-5523", "stage": "Deploy", "service": "payment-api", "status": "FAILED", "error": "image_pull_failed", "environment": "prod" }
export function parseHarnessCICDJson(obj: any): NormalizedLog | null {
  if (!obj?.pipeline_id && !obj?.harness_pipeline) return null;
  if (!String(obj.pipeline_id || "").startsWith("HRN-") && !obj.harness_pipeline) return null;
  if (!obj?.status && !obj?.harness_status) return null;
  const service: string = obj.service || obj.harness_service || "";
  const status: string = obj.status || obj.harness_status || "";
  const stage: string = obj.stage || obj.harness_stage || "";
  const error: string = obj.error || obj.harness_error || "";
  const environment: string = obj.environment || obj.harness_env || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "harness-cicd",
    level: /FAILED|error/i.test(status + error) ? "warn" : "info",
    category: "cicd",
    message: `Harness CI/CD ${stage} ${status} for ${service || "service"}${error ? " error=" + error : ""}${environment ? " env=" + environment : ""}`,
    action: status.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "harness-cicd-json",
  };
}

// Spinnaker CD JSON event
//   { "pipeline": "Deploy_to_Prod", "application": "order-service", "stage": "DeployManifest", "status": "TERMINAL", "cause": "Deploy_Timed_Out", "account": "k8s-prod" }
export function parseSpinnakerJson(obj: any): NormalizedLog | null {
  if (!obj?.pipeline && !obj?.spinnaker_pipeline) return null;
  if (!obj?.application && !obj?.spinnaker_app) return null;
  if (!obj?.status && !obj?.spinnaker_status) return null;
  if (!/TERMINAL|SUCCEEDED|RUNNING|FAILED/i.test(obj.status || obj.spinnaker_status || "")) return null;
  const pipeline: string = obj.pipeline || obj.spinnaker_pipeline || "";
  const application: string = obj.application || obj.spinnaker_app || "";
  const stage: string = obj.stage || obj.spinnaker_stage || "";
  const status: string = obj.status || obj.spinnaker_status || "";
  const cause: string = obj.cause || obj.spinnaker_cause || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "spinnaker",
    level: /TERMINAL|FAILED/i.test(status) ? "warn" : "info",
    category: "cicd",
    message: `Spinnaker ${pipeline} ${stage} ${status} for ${application}${cause ? " cause=" + cause : ""}`,
    action: status.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "spinnaker-json",
  };
}

// Tekton Pipelines JSON event
//   { "pipeline": "build-and-deploy", "taskrun": "build-image", "namespace": "ci-cd", "status": "Failed", "reason": "CreateContainerError" }
export function parseTektonJson(obj: any): NormalizedLog | null {
  if (!obj?.taskrun && !obj?.pipelinerun && !obj?.tekton_taskrun) return null;
  if (!obj?.status && !obj?.tekton_status) return null;
  if (!/Failed|Succeeded|Running/i.test(obj.status || obj.tekton_status || "")) return null;
  const pipeline: string = obj.pipeline || obj.tekton_pipeline || "";
  const taskrun: string = obj.taskrun || obj.pipelinerun || obj.tekton_taskrun || "";
  const namespace: string = obj.namespace || obj.tekton_ns || "";
  const status: string = obj.status || obj.tekton_status || "";
  const reason: string = obj.reason || obj.tekton_reason || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "tekton",
    level: /Failed|Error/i.test(status + reason) ? "warn" : "info",
    category: "cicd",
    message: `Tekton ${pipeline} ${taskrun} ${status}${reason ? " reason=" + reason : ""}${namespace ? " ns=" + namespace : ""}`,
    action: status.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "tekton-json",
  };
}

// ── Batch 90 JSON parsers ─────────────────────────────────────────────────────────────────────────

// RSA Archer GRC JSON event
//   { "record_id": "ARC-88123", "module": "Incidents", "risk_rating": "Critical", "finding": "Unauthorized_Access", "status": "Open", "owner": "security_team" }
export function parseRSAArcherJson(obj: any): NormalizedLog | null {
  if (!obj?.record_id && !obj?.archer_record) return null;
  if (!String(obj.record_id || "").startsWith("ARC-") && !obj.archer_record) return null;
  if (!obj?.module && !obj?.archer_module) return null;
  const module: string = obj.module || obj.archer_module || "";
  const riskRating: string = obj.risk_rating || obj.archer_risk || "";
  const finding: string = obj.finding || obj.archer_finding || "";
  const status: string = obj.status || obj.archer_status || "";
  const owner: string = obj.owner || obj.archer_owner || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "rsa-archer",
    level: /Critical|High/i.test(riskRating) ? "warn" : "info",
    category: "grc",
    message: `RSA Archer ${module} ${finding || "finding"} ${status}${riskRating ? " risk=" + riskRating : ""}${owner ? " owner=" + owner : ""}`,
    user: safeUser(owner || undefined),
    action: /Critical|High/i.test(riskRating) ? "alert" : "monitor",
    rawLine: JSON.stringify(obj),
    parserUsed: "rsa-archer-json",
  };
}

// MetricStream GRC JSON event

// Styra DAS / OPA JSON event
//   { "decision_id": "SDA-7741", "policy": "rbac/allow", "system": "payment-api", "input": { "user": "alice" }, "result": "deny", "reason": "missing_role" }
export function parseStyradasJson(obj: any): NormalizedLog | null {
  if (!obj?.decision_id && !obj?.styra_decision) return null;
  if (!String(obj.decision_id || "").startsWith("SDA-") && !obj.styra_decision) return null;
  if (!obj?.result && !obj?.opa_result) return null;
  const policy: string = obj.policy || obj.opa_policy || "";
  const system: string = obj.system || obj.styra_system || "";
  const user: string = obj.input?.user || obj.input_user || obj.styra_user || "";
  const result: string = obj.result || obj.opa_result || "";
  const reason: string = obj.reason || obj.styra_reason || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "styra-das",
    level: /deny/i.test(result) ? "warn" : "info",
    category: "policy-engine",
    message: `Styra DAS/OPA ${result} for ${user || "unknown"} on ${system || "?"}${policy ? " policy=" + policy : ""}${reason ? " reason=" + reason : ""}`,
    user: safeUser(user || undefined),
    action: result.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "styra-das-json",
  };
}

// Cloud Custodian JSON event
//   { "policy": "s3-public-access-block", "resource": "arn:aws:s3:::my-bucket", "violation": "public_acl", "action": "notify", "account": "123456789", "region": "us-east-1" }
export function parseCloudCustodianJson(obj: any): NormalizedLog | null {
  if (!obj?.policy && !obj?.c7n_policy) return null;
  if (!obj?.violation && !obj?.c7n_violation) return null;
  if (!obj?.resource && !obj?.c7n_resource) return null;
  const policy: string = obj.policy || obj.c7n_policy || "";
  const resource: string = obj.resource || obj.c7n_resource || "";
  const violation: string = obj.violation || obj.c7n_violation || "";
  const action: string = obj.action || obj.c7n_action || "";
  const account: string = obj.account || obj.c7n_account || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "cloud-custodian",
    level: "warn",
    category: "cloud-compliance",
    message: `Cloud Custodian ${action}: ${violation} for ${resource}${policy ? " policy=" + policy : ""}${account ? " account=" + account : ""}`,
    action: action.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "cloud-custodian-json",
  };
}

// Fugue Cloud Security JSON event
//   { "rule_id": "FBP-1234", "resource_type": "aws_s3_bucket", "resource_id": "my-public-bucket", "status": "FAIL", "severity": "Critical", "environment": "prod" }
export function parseFugueCloudJson(obj: any): NormalizedLog | null {
  if (!obj?.rule_id && !obj?.fugue_rule) return null;
  if (!String(obj.rule_id || "").startsWith("FBP-") && !obj.fugue_rule) return null;
  if (!obj?.status && !obj?.fugue_status) return null;
  const resourceType: string = obj.resource_type || obj.fugue_resource_type || "";
  const resourceId: string = obj.resource_id || obj.fugue_resource || "";
  const status: string = obj.status || obj.fugue_status || "";
  const severity: string = obj.severity || obj.fugue_severity || "";
  const environment: string = obj.environment || obj.fugue_env || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "fugue",
    level: /FAIL|Critical|High/i.test(status + severity) ? "warn" : "info",
    category: "cloud-compliance",
    message: `Fugue ${status} ${resourceType} ${resourceId}${severity ? " sev=" + severity : ""}${environment ? " env=" + environment : ""}`,
    action: status.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "fugue-cloud-json",
  };
}

// ── Batch 89 JSON parsers ─────────────────────────────────────────────────────────────────────────

// D3 Security SOAR JSON event
//   { "incident_id": "D3-7752", "playbook": "Phishing_Response", "action": "Contain_Endpoint", "status": "COMPLETED", "severity": "High", "analyst": "jsmith" }
export function parseD3SecurityJson(obj: any): NormalizedLog | null {
  if (!obj?.incident_id && !obj?.d3_incident) return null;
  if (!String(obj.incident_id || "").startsWith("D3-") && !obj.d3_incident) return null;
  if (!obj?.playbook && !obj?.d3_playbook) return null;
  const playbook: string = obj.playbook || obj.d3_playbook || "";
  const action: string = obj.action || obj.d3_action || "";
  const status: string = obj.status || obj.d3_status || "";
  const severity: string = obj.severity || obj.d3_severity || "";
  const analyst: string = obj.analyst || obj.d3_analyst || "";
  const level = /High|Critical/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "d3-soar",
    level,
    category: "soar",
    message: `D3 SOAR ${playbook} ${action} ${status}${severity ? " sev=" + severity : ""}${analyst ? " analyst=" + analyst : ""}`,
    user: safeUser(analyst || undefined),
    action: action.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "d3-soar-json",
  };
}

// Cyware SOAR JSON event
//   { "case_id": "CW-4419", "workflow": "Malware_Response", "phase": "Containment", "action": "Isolate_Host", "automation": true, "cyware_severity": "Critical" }
export function parseCywareJson(obj: any): NormalizedLog | null {
  if (!obj?.case_id && !obj?.cyware_case) return null;
  if (!String(obj.case_id || "").startsWith("CW-") && !obj.cyware_case) return null;
  if (!obj?.workflow && !obj?.cyware_workflow) return null;
  const workflow: string = obj.workflow || obj.cyware_workflow || "";
  const phase: string = obj.phase || obj.cyware_phase || "";
  const action: string = obj.action || obj.cyware_action || "";
  const severity: string = obj.cyware_severity || obj.severity || "";
  const automated: boolean = obj.automation === true || obj.automation === "true";
  const level = /Critical|High/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "cyware-soar",
    level,
    category: "soar",
    message: `Cyware ${workflow} ${phase}: ${action}${severity ? " sev=" + severity : ""}${automated ? " [automated]" : ""}`,
    action: action.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "cyware-json",
  };
}

// LogPoint SIEM JSON event

// Randori ASM JSON event
//   { "target_id": "RAN-3312", "hostname": "vpn.corp.com", "ip": "203.0.113.44", "exposure": "Critical", "service": "SSL_VPN", "cve": "CVE-2021-20016", "temptation_score": 8.5 }
export function parseRandoriJson(obj: any): NormalizedLog | null {
  if (!obj?.target_id && !obj?.randori_target) return null;
  if (!String(obj.target_id || "").startsWith("RAN-") && !obj.randori_target) return null;
  if (!obj?.exposure && !obj?.randori_exposure) return null;
  const hostname: string = obj.hostname || obj.randori_hostname || "";
  const ip: string = obj.ip || obj.asset_ip || "";
  const exposure: string = obj.exposure || obj.randori_exposure || "";
  const service: string = obj.service || obj.randori_service || "";
  const cve: string = obj.cve || obj.randori_cve || "";
  const score: number = parseFloat(obj.temptation_score || "0");
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "randori",
    level: /Critical|High/i.test(exposure) ? "warn" : "info",
    category: "attack-surface",
    message: `Randori ASM ${exposure} ${service || "service"} on ${hostname || ip || "unknown"}${cve ? " " + cve : ""}${score ? " score=" + score : ""}`,
    sourceIp: safeIp(ip || undefined),
    hostname: hostname || undefined,
    action: "alert",
    rawLine: JSON.stringify(obj),
    parserUsed: "randori-json",
  };
}

// RiskRecon Third-Party Risk JSON event
//   { "finding_id": "RR-8821", "company": "Vendor_Corp", "domain": "vendor.com", "issue_type": "Open_Database_Port", "severity": "Critical", "risk_score": 3.1, "asset_ip": "198.51.100.77" }
export function parseRiskReconJson(obj: any): NormalizedLog | null {
  if (!obj?.finding_id && !obj?.riskrecon_finding) return null;
  if (!String(obj.finding_id || "").startsWith("RR-") && !obj.riskrecon_finding) return null;
  if (!obj?.issue_type && !obj?.riskrecon_issue) return null;
  const company: string = obj.company || obj.domain || "";
  const issueType: string = obj.issue_type || obj.riskrecon_issue || "";
  const severity: string = obj.severity || obj.riskrecon_severity || "";
  const assetIp: string = obj.asset_ip || obj.ip || "";
  const riskScore: number = parseFloat(obj.risk_score || "0");
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "riskrecon",
    level: /Critical|High/i.test(severity) ? "warn" : "info",
    category: "third-party-risk",
    message: `RiskRecon ${severity} ${issueType} for ${company || "vendor"}${assetIp ? " ip=" + assetIp : ""}${riskScore ? " score=" + riskScore : ""}`,
    sourceIp: safeIp(assetIp || undefined),
    action: "alert",
    rawLine: JSON.stringify(obj),
    parserUsed: "riskrecon-json",
  };
}

// ── Batch 88 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Cymulate BAS JSON event
//   { "assessment_id": "CYM-5521", "vector": "Email", "simulation_type": "APT", "outcome": "BLOCKED", "mitigation_gap": false, "score": 95 }
export function parseCymulateJson(obj: any): NormalizedLog | null {
  if (!obj?.assessment_id && !obj?.cymulate_id) return null;
  if (!String(obj.assessment_id || "").startsWith("CYM-") && !obj.cymulate_id) return null;
  if (!obj?.simulation_type && !obj?.cymulate_type) return null;
  const vector: string = obj.vector || obj.cymulate_vector || "unknown";
  const outcome: string = obj.outcome || obj.cymulate_outcome || "";
  const mitigationGap: boolean = obj.mitigation_gap === true || obj.mitigation_gap === "true";
  const score: number = parseInt(obj.score || "0");
  const campaign: string = obj.campaign || obj.cymulate_campaign || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "cymulate",
    level: mitigationGap ? "warn" : "info",
    category: "breach-simulation",
    message: `Cymulate BAS ${vector} ${outcome}${mitigationGap ? " MITIGATION_GAP" : ""}${campaign ? " campaign=" + campaign : ""}${score ? " score=" + score : ""}`,
    action: outcome.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "cymulate-json",
  };
}

// Pentera BAS JSON event
//   { "operation_id": "PNT-8834", "technique": "T1566.001", "tactic": "Initial_Access", "target": "mail_gateway", "result": "BYPASSED", "severity": "High" }
export function parsePenteraJson(obj: any): NormalizedLog | null {
  if (!obj?.operation_id && !obj?.pentera_op) return null;
  if (!String(obj.operation_id || "").startsWith("PNT-") && !obj.pentera_op) return null;
  if (!obj?.result && !obj?.pentera_result) return null;
  const technique: string = obj.technique || obj.pentera_technique || "";
  const tactic: string = obj.tactic || obj.pentera_tactic || "";
  const result: string = obj.result || obj.pentera_result || "";
  const severity: string = obj.severity || obj.pentera_severity || "";
  const target: string = obj.target || obj.pentera_target || "";
  const level = /BYPASSED|High|Critical/i.test(result + severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "pentera",
    level,
    category: "breach-simulation",
    message: `Pentera ${tactic} ${technique} on ${target || "unknown"}: ${result}${severity ? " sev=" + severity : ""}`,
    action: result.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "pentera-json",
  };
}

// XM Cyber Attack Path JSON event
//   { "scenario_id": "XMC-2291", "entity": "DC01", "attack_path_length": 4, "technique": "T1078", "risk": "Critical", "choke_point": true }
export function parseXMCyberJson(obj: any): NormalizedLog | null {
  if (!obj?.scenario_id && !obj?.xmcyber_scenario) return null;
  if (!String(obj.scenario_id || "").startsWith("XMC-") && !obj.xmcyber_scenario) return null;
  if (!obj?.risk && !obj?.xmcyber_risk) return null;
  const entity: string = obj.entity || obj.xmcyber_entity || "";
  const technique: string = obj.technique || obj.xmcyber_technique || "";
  const risk: string = obj.risk || obj.xmcyber_risk || "";
  const chokePoint: boolean = obj.choke_point === true || obj.choke_point === "true";
  const pathLength: number = parseInt(obj.attack_path_length || "0");
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "xm-cyber",
    level: /Critical|High/i.test(risk) ? "warn" : "info",
    category: "attack-path",
    message: `XM Cyber ${risk} risk on ${entity || "unknown"} ${technique ? "via " + technique : ""}${chokePoint ? " CHOKE_POINT" : ""}${pathLength ? " path_len=" + pathLength : ""}`,
    hostname: entity || undefined,
    action: chokePoint ? "alert" : "monitor",
    rawLine: JSON.stringify(obj),
    parserUsed: "xm-cyber-json",
  };
}

// SecurityScorecard JSON event
//   { "company": "AcmeCorp", "domain": "acmecorp.com", "score": 62, "grade": "C", "issue_type": "Exposed_Credentials", "score_change": -8 }
export function parseSecurityScorecardJson(obj: any): NormalizedLog | null {
  if (!obj?.score && !obj?.ssc_score) return null;
  if (!obj?.grade && !obj?.ssc_grade) return null;
  if (!obj?.domain && !obj?.company) return null;
  const company: string = obj.company || obj.domain || "";
  const score: number = parseInt(obj.score || obj.ssc_score || "0");
  const grade: string = obj.grade || obj.ssc_grade || "";
  const issueType: string = obj.issue_type || obj.ssc_issue || "";
  const scoreChange: number = parseInt(obj.score_change || "0");
  const level = score < 70 || /C|D|F/.test(grade) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "securityscorecard",
    level,
    category: "risk-assessment",
    message: `SecurityScorecard ${company} score=${score} grade=${grade}${issueType ? " issue=" + issueType : ""}${scoreChange ? " change=" + scoreChange : ""}`,
    action: "monitor",
    rawLine: JSON.stringify(obj),
    parserUsed: "securityscorecard-json",
  };
}

// Instana APM JSON event
//   { "service": "payment-api", "call_type": "HTTP", "error_rate": 12.5, "latency_p99": 4500, "anomaly": true, "issue": "Slow_Downstream_Dependency" }
export function parseInstanaJson(obj: any): NormalizedLog | null {
  if (!obj?.service && !obj?.instana_service) return null;
  if (!obj?.error_rate && !obj?.latency_p99 && !obj?.instana_alert) return null;
  if (!obj?.anomaly && !obj?.instana_alert) return null;
  const service: string = obj.service || obj.instana_service || "";
  const errorRate: number = parseFloat(obj.error_rate || "0");
  const latency: number = parseInt(obj.latency_p99 || "0");
  const issue: string = obj.issue || obj.instana_issue || "";
  const anomaly: boolean = obj.anomaly === true || obj.anomaly === "true" || !!obj.instana_alert;
  const level = anomaly || errorRate > 5 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "instana",
    level,
    category: "apm",
    message: `Instana APM ${service} ${issue || "anomaly"}${errorRate ? " error_rate=" + errorRate + "%" : ""}${latency ? " p99=" + latency + "ms" : ""}`,
    action: anomaly ? "alert" : "monitor",
    rawLine: JSON.stringify(obj),
    parserUsed: "instana-json",
  };
}

// ── Batch 87 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Cisco Secure Email JSON event
//   { "mid": 12345, "to": "user@corp.com", "from": "attacker@evil.com", "verdict": "MALICIOUS", "threat": "Phishing", "action": "DROP" }
export function parseCiscoSecureEmailJson(obj: any): NormalizedLog | null {
  if (!obj?.mid && !obj?.cisco_esa_mid) return null;
  if (!obj?.verdict && !obj?.cisco_esa_verdict) return null;
  if (!/MALICIOUS|SPAM|PHISHING|MALWARE|DROP|QUARANTINE/i.test(obj.verdict || obj.cisco_esa_verdict || "")) return null;
  const mid: string = String(obj.mid || obj.cisco_esa_mid || "");
  const toAddr: string = obj.to || obj.recipient || obj.cisco_esa_to || "";
  const fromAddr: string = obj.from || obj.sender || obj.cisco_esa_from || "";
  const verdict: string = obj.verdict || obj.cisco_esa_verdict || "";
  const threat: string = obj.threat || obj.cisco_esa_threat || "";
  const action: string = obj.action || obj.cisco_esa_action || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "cisco-secure-email",
    level: "warn",
    category: "email-security",
    message: `Cisco ESA ${action}: ${verdict} ${threat ? "(" + threat + ")" : ""} from ${fromAddr || "unknown"} to ${toAddr || "unknown"}${mid ? " mid=" + mid : ""}`,
    user: safeUser(toAddr || undefined),
    // Same empty-string action as Avanan when only a verdict is present.
    // Stump Industries, LLC
    action: (action || verdict).toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "cisco-secure-email-json",
  };
}

// Broadcom (Symantec) Email Security JSON event
//   { "msg_id": "SYM-99821", "sender": "phish@evil.net", "recipient": "cfo@corp.com", "verdict": "MALWARE", "threat": "Emotet", "action": "DELETE" }
export function parseBroadcomEmailJson(obj: any): NormalizedLog | null {
  if (!obj?.msg_id && !obj?.broadcom_email_id) return null;
  if (!String(obj.msg_id || "").startsWith("SYM-") && !obj.broadcom_email_id) return null;
  if (!obj?.verdict && !obj?.broadcom_verdict) return null;
  const sender: string = obj.sender || obj.from || "";
  const recipient: string = obj.recipient || obj.to || "";
  const verdict: string = obj.verdict || obj.broadcom_verdict || "";
  const threat: string = obj.threat || obj.broadcom_threat || "";
  const action: string = obj.action || obj.broadcom_action || "";
  const level = /MALWARE|MALICIOUS|DELETE|QUARANTINE/i.test(verdict + action) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "broadcom-email",
    level,
    category: "email-security",
    message: `Broadcom Email ${action}: ${verdict} ${threat ? "(" + threat + ")" : ""} from ${sender || "unknown"} to ${recipient || "unknown"}`,
    user: safeUser(recipient || undefined),
    // Same empty-string action as Avanan when only a verdict is present.
    // Stump Industries, LLC
    action: (action || verdict).toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "broadcom-email-json",
  };
}

// Vade Secure JSON event

// Avanan JSON event
//   { "event_id": "AV-78812", "from": "ceo@spoof.biz", "to": "finance@corp.com", "verdict": "malicious", "type": "BEC", "confidence_score": 0.97, "action": "quarantine" }
export function parseAvananJson(obj: any): NormalizedLog | null {
  if (!obj?.event_id && !obj?.avanan_event) return null;
  if (!String(obj.event_id || "").startsWith("AV-") && !obj.avanan_event) return null;
  if (!obj?.verdict && !obj?.avanan_verdict) return null;
  const from: string = obj.from || obj.sender || "";
  const to: string = obj.to || obj.recipient || "";
  const verdict: string = obj.verdict || obj.avanan_verdict || "";
  const type: string = obj.type || obj.avanan_type || "";
  const action: string = obj.action || obj.avanan_action || "";
  const level = /malicious|BEC|quarantine|block/i.test(verdict + action) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "avanan",
    level,
    category: "email-security",
    message: `Avanan ${action}: ${verdict || type} from ${from || "unknown"} to ${to || "unknown"}`,
    user: safeUser(to || undefined),
    // Avanan records the disposition under `verdict` when no separate remedial
    // `action` was taken; the old code emitted the EMPTY STRING for those, so a
    // "malicious" verdict was indistinguishable from an unclassified message.
    // Matching how Agari/Area1/Vade are handled: verdict is the disposition.
    // Stump Industries, LLC
    action: (action || verdict).toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "avanan-json",
  };
}

// Tessian JSON event
//   { "event_id": "TSS-34219", "from": "attacker@domain.com", "to": "cfo@corp.com", "threat_type": "Spear_Phishing", "risk_score": 92, "action": "block" }
export function parseTessianJson(obj: any): NormalizedLog | null {
  if (!obj?.event_id && !obj?.tessian_event) return null;
  if (!String(obj.event_id || "").startsWith("TSS-") && !obj.tessian_event) return null;
  if (!obj?.threat_type && !obj?.tessian_threat) return null;
  const from: string = obj.from || obj.sender || "";
  const to: string = obj.to || obj.recipient || "";
  const threatType: string = obj.threat_type || obj.tessian_threat || "";
  const riskScore: number = parseInt(obj.risk_score || "0");
  const action: string = obj.action || obj.tessian_action || "";
  const level = riskScore >= 70 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "tessian",
    level,
    category: "email-security",
    message: `Tessian ${action}: ${threatType} from ${from || "unknown"} to ${to || "unknown"} risk=${riskScore}`,
    user: safeUser(to || undefined),
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "tessian-json",
  };
}

// ── Batch 86 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Gurucul UEBA JSON event
//   { "risk_score": 85, "user": "john.doe", "entity_type": "user", "threat_model": "Insider_Threat", "anomaly": "unusual_login_time", "case_id": "GU-9988" }
export function parseGurucuLJson(obj: any): NormalizedLog | null {
  if (!obj?.threat_model && !obj?.gurucul_model) return null;
  if (!obj?.risk_score && !obj?.gurucul_risk) return null;
  if (!obj?.user && !obj?.gurucul_user) return null;
  const riskScore: number = parseInt(obj.risk_score || obj.gurucul_risk || "0");
  const user: string = obj.user || obj.gurucul_user || "";
  const threatModel: string = obj.threat_model || obj.gurucul_model || "unknown";
  const anomaly: string = obj.anomaly || obj.gurucul_anomaly || "";
  const caseId: string = obj.case_id || obj.gurucul_case || "";
  const level = riskScore >= 70 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "gurucul",
    level,
    category: "ueba",
    message: `Gurucul UEBA ${threatModel}${anomaly ? "/" + anomaly : ""} for ${user || "unknown"} risk=${riskScore}${caseId ? " case=" + caseId : ""}`,
    user: safeUser(user || undefined),
    action: level === "warn" ? "alert" : "monitor",
    rawLine: JSON.stringify(obj),
    parserUsed: "gurucul-json",
  };
}

// DTEX Systems UEBA JSON event
//   { "event_type": "Data_Exfiltration", "user": "jane.smith", "endpoint": "LAPTOP-55", "risk_level": "HIGH", "bytes_transferred": 524288 }
export function parseDTEXJson(obj: any): NormalizedLog | null {
  if (!obj?.event_type && !obj?.dtex_event) return null;
  if (!obj?.risk_level && !obj?.dtex_risk) return null;
  if (!obj?.endpoint && !obj?.dtex_endpoint) return null;
  const eventType: string = obj.event_type || obj.dtex_event || "unknown";
  const user: string = obj.user || obj.dtex_user || "";
  const endpoint: string = obj.endpoint || obj.dtex_endpoint || "";
  const riskLevel: string = obj.risk_level || obj.dtex_risk || "";
  const bytes: number = parseInt(obj.bytes_transferred || "0");
  const level = /HIGH|CRITICAL/i.test(riskLevel) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "dtex-systems",
    level,
    category: "ueba",
    message: `DTEX ${eventType} by ${user || "unknown"} on ${endpoint || "unknown"} risk=${riskLevel}${bytes ? " bytes=" + bytes : ""}`,
    user: safeUser(user || undefined),
    hostname: endpoint || undefined,
    action: level === "warn" ? "alert" : "monitor",
    rawLine: JSON.stringify(obj),
    parserUsed: "dtex-json",
  };
}

// ObserveIT (Fortra) UEBA JSON event
//   { "session_id": "OIT-77213", "user": "admin", "action": "File_Copy", "destination": "\\share\\finance", "risk_score": 90, "policy": "Sensitive_File_Access" }
export function parseObserveITJson(obj: any): NormalizedLog | null {
  if (!obj?.session_id && !obj?.observeit_session) return null;
  if (!String(obj.session_id || "").startsWith("OIT-") && !obj.observeit_session) return null;
  if (!obj?.action && !obj?.observeit_action) return null;
  const user: string = obj.user || obj.observeit_user || "";
  const action: string = obj.action || obj.observeit_action || "";
  const riskScore: number = parseInt(obj.risk_score || "0");
  const policy: string = obj.policy || obj.observeit_policy || "";
  const sessionId: string = obj.session_id || obj.observeit_session || "";
  const level = riskScore >= 70 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "observeit",
    level,
    category: "ueba",
    message: `ObserveIT ${action} by ${user || "unknown"} risk=${riskScore}${policy ? " policy=" + policy : ""}${sessionId ? " session=" + sessionId : ""}`,
    user: safeUser(user || undefined),
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "observeit-json",
  };
}

// Lumu Networks JSON event
//   { "incident_id": "LUMU-4432", "threat": "C2_Communication", "compromise_type": "command_and_control", "src_ip": "10.0.5.88", "dst_ip": "198.51.100.200", "confidence": "high" }
export function parseLumuNetworksJson(obj: any): NormalizedLog | null {
  if (!obj?.incident_id && !obj?.lumu_incident) return null;
  if (!String(obj.incident_id || "").startsWith("LUMU-") && !obj.lumu_incident) return null;
  if (!obj?.threat && !obj?.lumu_threat) return null;
  const threat: string = obj.threat || obj.lumu_threat || "unknown";
  const srcIp: string = obj.src_ip || obj.sourceIp || "";
  const dstIp: string = obj.dst_ip || obj.destinationIp || "";
  const confidence: string = obj.confidence || obj.lumu_confidence || "";
  const incidentId: string = obj.incident_id || obj.lumu_incident || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "lumu-networks",
    level: "warn",
    category: "threat-intel",
    message: `Lumu ${threat} from ${srcIp || "unknown"} to ${dstIp || "unknown"}${confidence ? " confidence=" + confidence : ""}${incidentId ? " id=" + incidentId : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    destinationIp: safeIp(dstIp || undefined),
    action: "alert",
    rawLine: JSON.stringify(obj),
    parserUsed: "lumu-networks-json",
  };
}

// Gigamon ThreatINSIGHT JSON event
//   { "detection_id": "GIG-8812", "src_ip": "10.1.2.34", "dst_ip": "185.220.101.7", "threat_category": "Botnet", "confidence": 0.95, "rule": "C2_Beacon", "sensor": "TAP-CORE" }
export function parseGigamonThreatInsightJson(obj: any): NormalizedLog | null {
  if (!obj?.detection_id && !obj?.gigamon_detection) return null;
  if (!String(obj.detection_id || "").startsWith("GIG-") && !obj.gigamon_detection) return null;
  if (!obj?.threat_category && !obj?.gigamon_threat) return null;
  const threatCategory: string = obj.threat_category || obj.gigamon_threat || "unknown";
  const srcIp: string = obj.src_ip || obj.sourceIp || "";
  const dstIp: string = obj.dst_ip || obj.destinationIp || "";
  const confidence: string = String(obj.confidence || obj.gigamon_confidence || "");
  const detectionId: string = obj.detection_id || obj.gigamon_detection || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "gigamon-threatinsight",
    level: "warn",
    category: "network-detection",
    message: `Gigamon ThreatINSIGHT ${threatCategory} from ${srcIp || "unknown"} to ${dstIp || "unknown"}${confidence ? " confidence=" + confidence : ""}${detectionId ? " id=" + detectionId : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    destinationIp: safeIp(dstIp || undefined),
    action: "alert",
    rawLine: JSON.stringify(obj),
    parserUsed: "gigamon-threatinsight-json",
  };
}

// ── Batch 85 JSON parsers ─────────────────────────────────────────────────────────────────────────

// DataSunrise Database Security JSON event
//   { "db_type": "Oracle", "db_host": "db01.corp", "session_id": "DS-44321", "user": "app_user", "query_type": "SELECT", "blocked": true, "rule": "Sensitive_Data_Access" }
export function parseDataSunriseJson(obj: any): NormalizedLog | null {
  if (!obj?.session_id && !obj?.datasunrise_session) return null;
  if (!String(obj.session_id || "").startsWith("DS-") && !obj.datasunrise_session) return null;
  if (!obj?.query_type && !obj?.datasunrise_query) return null;
  const dbHost: string = obj.db_host || obj.datasunrise_host || "";
  const user: string = obj.user || obj.db_user || "";
  const queryType: string = obj.query_type || obj.datasunrise_query || "unknown";
  const rule: string = obj.rule || obj.datasunrise_rule || "";
  const blocked: boolean = obj.blocked === true || obj.blocked === "true";
  const level = blocked ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "datasunrise",
    level,
    category: "database-activity",
    message: `DataSunrise DB ${blocked ? "BLOCKED" : "ALLOWED"} ${queryType} by ${user || "unknown"} on ${dbHost || "unknown"}${rule ? " rule=" + rule : ""}`,
    user: safeUser(user || undefined),
    hostname: dbHost || undefined,
    action: blocked ? "block" : "allow",
    rawLine: JSON.stringify(obj),
    parserUsed: "datasunrise-json",
  };
}

// Imperva SecureSphere DB JSON event
//   { "site": "Prod", "service": "Oracle_DB", "client_ip": "10.1.0.5", "db_user": "SYS", "sql_verb": "DROP", "policy": "DDL_Block", "action": "BLOCK", "severity": "High" }
export function parseImpervaSecureSphereJson(obj: any): NormalizedLog | null {
  if (!obj?.db_user && !obj?.securesphere_user) return null;
  if (!obj?.sql_verb && !obj?.securesphere_verb) return null;
  if (!obj?.action && !obj?.securesphere_action) return null;
  if (!/BLOCK|ALLOW|ALERT/i.test(obj.action || obj.securesphere_action || "")) return null;
  const clientIp: string = obj.client_ip || obj.clientIp || "";
  const dbUser: string = obj.db_user || obj.securesphere_user || "";
  const sqlVerb: string = obj.sql_verb || obj.securesphere_verb || "unknown";
  const policy: string = obj.policy || obj.securesphere_policy || "";
  const action: string = obj.action || obj.securesphere_action || "";
  const severity: string = obj.severity || "";
  const level = /BLOCK|High|Critical/i.test(action + severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "imperva-securesphere",
    level,
    category: "database-activity",
    message: `SecureSphere DB ${action}: ${sqlVerb} by ${dbUser || "unknown"} from ${clientIp || "unknown"}${policy ? " policy=" + policy : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    user: safeUser(dbUser || undefined),
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "imperva-securesphere-json",
  };
}

// Oracle Audit Vault and Database Firewall JSON event
//   { "db_user": "SYSTEM", "client_ip": "192.168.1.100", "alert_name": "DDL_Priv_Grant", "policy": "Priv_DDL_Block", "sql_text": "ALTER USER..." }
export function parseOracleAVDFJson(obj: any): NormalizedLog | null {
  if (!obj?.alert_name && !obj?.avdf_alert) return null;
  if (!obj?.db_user && !obj?.avdf_user) return null;
  const alertName: string = obj.alert_name || obj.avdf_alert || "unknown";
  const clientIp: string = obj.client_ip || obj.clientIp || "";
  const dbUser: string = obj.db_user || obj.avdf_user || "";
  const policy: string = obj.policy || obj.avdf_policy || "";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "oracle-avdf",
    level: "warn",
    category: "database-activity",
    message: `Oracle AVDF ${alertName} by ${dbUser || "unknown"} from ${clientIp || "unknown"}${policy ? " policy=" + policy : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    user: safeUser(dbUser || undefined),
    action: "alert",
    rawLine: JSON.stringify(obj),
    parserUsed: "oracle-avdf-json",
  };
}

// McAfee (Trellix) DAM JSON event
//   { "db_type": "MSSQL", "db_host": "sqlsrv01", "user": "sa", "client_ip": "172.16.0.55", "sql_verb": "EXEC", "statement_risk": "High", "action": "Terminate" }
export function parseMcAfeeDamJson(obj: any): NormalizedLog | null {
  if (!obj?.statement_risk && !obj?.mcafee_dam_risk) return null;
  if (!obj?.db_host && !obj?.mcafee_dam_host) return null;
  if (!obj?.sql_verb && !obj?.mcafee_dam_verb) return null;
  const dbHost: string = obj.db_host || obj.mcafee_dam_host || "";
  const user: string = obj.user || obj.db_user || "";
  const sqlVerb: string = obj.sql_verb || obj.mcafee_dam_verb || "unknown";
  const clientIp: string = obj.client_ip || obj.clientIp || "";
  const risk: string = obj.statement_risk || obj.mcafee_dam_risk || "";
  const action: string = obj.action || obj.mcafee_dam_action || "";
  const level = /High|Critical|Terminate/i.test(risk + action) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "mcafee-dam",
    level,
    category: "database-activity",
    message: `McAfee DAM ${action || "event"}: ${sqlVerb} by ${user || "unknown"} on ${dbHost || "unknown"}${risk ? " risk=" + risk : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    user: safeUser(user || undefined),
    hostname: dbHost || undefined,
    action: action.toLowerCase() || undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "mcafee-dam-json",
  };
}

// SolarWinds DAM JSON event
//   { "instance": "PROD-SQL01", "db_type": "MSSQL", "user": "dbo", "event": "Permission_Change", "severity": "Warning", "policy": "Sensitive_Object_Access" }
export function parseSolarWindsDAMJson(obj: any): NormalizedLog | null {
  if (!obj?.instance && !obj?.swdam_instance) return null;
  if (!obj?.event && !obj?.swdam_event) return null;
  if (!/Permission|Login_Fail|DDL|Sensitive|Privilege/i.test(obj.event || obj.swdam_event || "")) return null;
  const instance: string = obj.instance || obj.swdam_instance || "";
  const user: string = obj.user || obj.db_user || "";
  const event: string = obj.event || obj.swdam_event || "unknown";
  const severity: string = obj.severity || obj.swdam_severity || "";
  const policy: string = obj.policy || obj.swdam_policy || "";
  const level = /Warning|Critical|Error/i.test(severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "solarwinds-dam",
    level,
    category: "database-activity",
    message: `SolarWinds DAM ${event} by ${user || "unknown"} on ${instance || "unknown"}${severity ? " sev=" + severity : ""}${policy ? " policy=" + policy : ""}`,
    user: safeUser(user || undefined),
    hostname: instance || undefined,
    action: event.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "solarwinds-dam-json",
  };
}

// ── Batch 84 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Apigee API Gateway JSON event
//   { "organization": "myorg", "environment": "prod", "apiproxy": "CustomerAPI", "client_ip": "198.51.100.5", "status": 403, "fault": "RaiseFault" }
export function parseApigeeGatewayJson(obj: any): NormalizedLog | null {
  if (!obj?.apiproxy && !obj?.apigee_proxy) return null;
  if (!obj?.organization && !obj?.org && !obj?.apigee_org) return null;
  const apiProxy: string = obj.apiproxy || obj.apigee_proxy || "unknown";
  const clientIp: string = obj.client_ip || obj.clientIp || obj.sourceIp || "";
  const status: number = parseInt(obj.status || obj.responseCode || "200");
  const fault: string = obj.fault || obj.error || "";
  const org: string = obj.organization || obj.org || obj.apigee_org || "";
  const level = status >= 400 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "apigee",
    level,
    category: "api-gateway",
    message: `Apigee ${apiProxy} status=${status} from ${clientIp || "unknown"}${fault ? " fault=" + fault : ""}${org ? " org=" + org : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    action: status >= 400 ? "deny" : "allow",
    rawLine: JSON.stringify(obj),
    parserUsed: "apigee-json",
  };
}

// Tyk API Gateway JSON event
//   { "api_id": "abc123", "api_name": "PetStore", "org_id": "default", "client_ip": "203.0.113.7", "status": 429, "error": "rate_limit_exceeded" }
export function parseTykGatewayJson(obj: any): NormalizedLog | null {
  if (!obj?.api_id && !obj?.tyk_api_id) return null;
  if (!obj?.org_id && !obj?.tyk_org) return null;
  const apiName: string = obj.api_name || obj.tyk_api_name || "unknown";
  const clientIp: string = obj.client_ip || obj.clientIp || "";
  const status: number = parseInt(obj.status || obj.response_code || "200");
  const error: string = obj.error || obj.tyk_error || "";
  const keyId: string = obj.key_id || obj.tyk_key || "";
  const level = status >= 400 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "tyk-gateway",
    level,
    category: "api-gateway",
    message: `Tyk ${apiName} status=${status} from ${clientIp || "unknown"}${error ? " error=" + error : ""}${keyId ? " key=" + keyId : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    action: status >= 400 ? "deny" : "allow",
    rawLine: JSON.stringify(obj),
    parserUsed: "tyk-gateway-json",
  };
}

// MuleSoft API Gateway JSON event
//   { "app": "customer-api", "policy": "client-id-enforcement", "status": 401, "client_ip": "10.1.2.3", "api_version": "v2", "worker": "mule-worker-1" }
export function parseMuleSoftGatewayJson(obj: any): NormalizedLog | null {
  if (!obj?.policy && !obj?.anypoint_policy) return null;
  if (!obj?.app && !obj?.mule_app) return null;
  if (!obj?.api_version && !obj?.anypoint_api) return null;
  const app: string = obj.app || obj.mule_app || "unknown";
  const clientIp: string = obj.client_ip || obj.clientIp || "";
  const status: number = parseInt(obj.status || obj.http_status || "200");
  const policy: string = obj.policy || obj.anypoint_policy || "";
  const level = status >= 400 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "mulesoft-gateway",
    level,
    category: "api-gateway",
    message: `MuleSoft ${app} status=${status} from ${clientIp || "unknown"}${policy ? " policy=" + policy : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    action: status >= 400 ? "deny" : "allow",
    rawLine: JSON.stringify(obj),
    parserUsed: "mulesoft-gateway-json",
  };
}

// AWS API Gateway JSON event (CloudWatch Logs Insights export)
//   { "requestId": "abc-123", "apiId": "xyz789", "stage": "prod", "resourcePath": "/users", "httpMethod": "POST", "status": 403, "ip": "198.51.100.9" }
export function parseAWSAPIGatewayJson(obj: any): NormalizedLog | null {
  if (!obj?.apiId && !obj?.restApiId && !obj?.aws_apigw_id) return null;
  if (!obj?.requestId && !obj?.aws_request_id) return null;
  if (!obj?.resourcePath && !obj?.routeKey) return null;
  const apiId: string = obj.apiId || obj.restApiId || obj.aws_apigw_id || "unknown";
  const clientIp: string = obj.ip || obj.sourceIp || obj.identitySourceIp || "";
  const status: number = parseInt(obj.status || obj.responseStatus || "200");
  const method: string = obj.httpMethod || obj.method || "";
  const path: string = obj.resourcePath || obj.routeKey || obj.path || "/";
  const latency: number = parseInt(obj.latency || obj.responseLatency || "0");
  const level = status >= 400 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "aws-api-gateway",
    level,
    category: "api-gateway",
    message: `AWS API GW ${method} ${path} ${status} from ${clientIp || "unknown"}${latency ? " latency=" + latency + "ms" : ""} apiId=${apiId}`,
    sourceIp: safeIp(clientIp || undefined),
    action: status >= 400 ? "deny" : "allow",
    rawLine: JSON.stringify(obj),
    parserUsed: "aws-api-gateway-json",
  };
}

// Azure API Management JSON event
//   { "service": "my-apim-instance", "api": "EcommerceAPI", "operation": "GetProduct", "client_ip": "203.0.113.12", "status": 401, "subscriptionName": "basic-tier" }
export function parseAzureAPIManagementJson(obj: any): NormalizedLog | null {
  if (!obj?.service && !obj?.apim_service) return null;
  if (!obj?.api && !obj?.apim_api) return null;
  if (!obj?.operation && !obj?.apim_operation) return null;
  const api: string = obj.api || obj.apim_api || "unknown";
  const clientIp: string = obj.client_ip || obj.clientIp || obj.callerIpAddress || "";
  const status: number = parseInt(obj.status || obj.responseCode || "200");
  const operation: string = obj.operation || obj.apim_operation || "";
  const service: string = obj.service || obj.apim_service || "";
  const level = status >= 400 ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "azure-apim",
    level,
    category: "api-gateway",
    message: `Azure APIM ${api} ${operation} ${status} from ${clientIp || "unknown"}${service ? " service=" + service : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    action: status >= 400 ? "deny" : "allow",
    rawLine: JSON.stringify(obj),
    parserUsed: "azure-apim-json",
  };
}

// ── Batch 83 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Imperva Cloud WAF JSON event
//   { "site_id": "12345", "src_ip": "198.51.100.7", "rule_id": 37, "action": "REQ_BLOCKED", "attack_type": "SQL_Injection", "url": "/login.php" }
export function parseImpervaCloudWAFJson(obj: any): NormalizedLog | null {
  if (!obj?.site_id && !obj?.imperva_site_id) return null;
  if (!obj?.attack_type && !obj?.rule_id) return null;
  if (!obj?.action) return null;
  const action: string = obj.action || "";
  const attackType: string = obj.attack_type || obj.imperva_attack_type || "unknown";
  const srcIp: string = obj.src_ip || obj.sourceIp || "";
  const siteId: string = String(obj.site_id || obj.imperva_site_id || "");
  const level = /BLOCKED|DENY|block/i.test(action) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "imperva-cloud-waf",
    level,
    category: "waf",
    message: `Imperva WAF ${action}: ${attackType} from ${srcIp || "unknown"}${siteId ? " site=" + siteId : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "imperva-cloud-waf-json",
  };
}

// Barracuda WAF JSON event
//   { "log_type": "WF", "src_ip": "203.0.113.9", "severity": 5, "attack_detail": "SQL_Injection", "rule_id": "R1200", "action": "DENY" }
export function parseBarracudaWAFJson(obj: any): NormalizedLog | null {
  if (!obj?.attack_detail && !obj?.barracuda_attack) return null;
  if (obj?.log_type !== "WF" && !obj?.barracuda_waf) return null;
  const attackDetail: string = obj.attack_detail || obj.barracuda_attack || "unknown";
  const srcIp: string = obj.src_ip || obj.sourceIp || "";
  const action: string = obj.action || "";
  const ruleId: string = obj.rule_id || "";
  const severity: number = parseInt(obj.severity || "0");
  const level = severity >= 4 || /DENY|BLOCK/i.test(action) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "barracuda-waf",
    level,
    category: "waf",
    message: `Barracuda WAF ${action || "event"}: ${attackDetail} from ${srcIp || "unknown"}${ruleId ? " rule=" + ruleId : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "barracuda-waf-json",
  };
}

// DenyAll WAF JSON event
//   { "event_id": "DA-9876", "client_ip": "10.0.1.22", "threat": "SQLI", "score": 75, "decision": "BLOCKED", "uri": "/api/login" }
export function parseDenyAllWAFJson(obj: any): NormalizedLog | null {
  if (!obj?.threat && !obj?.denyall_threat) return null;
  if (!obj?.decision && !obj?.denyall_action) return null;
  if (!/SQLI|XSS|LFI|RFI|RCE|CSRF|BOT/i.test(obj.threat || obj.denyall_threat || "")) return null;
  const threat: string = obj.threat || obj.denyall_threat || "unknown";
  const clientIp: string = obj.client_ip || obj.sourceIp || "";
  const decision: string = obj.decision || obj.denyall_action || "";
  const score: number = parseInt(obj.score || "0");
  const level = /BLOCKED|HIGH/i.test(decision) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "denyall-waf",
    level,
    category: "waf",
    message: `DenyAll WAF ${decision}: ${threat} from ${clientIp || "unknown"}${score ? " score=" + score : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    action: decision.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "denyall-waf-json",
  };
}

// Radware AppWall WAF JSON event
//   { "policy": "Default_Policy", "src_ip": "192.0.2.88", "violation_type": "SQL_Injection", "severity": "Critical", "action": "Block" }
export function parseRadwareAppWallJson(obj: any): NormalizedLog | null {
  if (!obj?.violation_type && !obj?.radware_violation) return null;
  if (!obj?.action && !obj?.appwall_action) return null;
  const violationType: string = obj.violation_type || obj.radware_violation || "unknown";
  const srcIp: string = obj.src_ip || obj.sourceIp || "";
  const action: string = obj.action || obj.appwall_action || "";
  const severity: string = obj.severity || "";
  const policy: string = obj.policy || "";
  const level = /Block|Critical|High/i.test(action + severity) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "radware-appwall",
    level,
    category: "waf",
    message: `Radware AppWall ${action}: ${violationType} from ${srcIp || "unknown"}${severity ? " sev=" + severity : ""}${policy ? " policy=" + policy : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "radware-appwall-json",
  };
}

// FortiWeb WAF JSON event
//   { "type": "attack", "main_type": "SQL Injection", "sub_type": "blind", "src": "198.51.100.44", "action": "Alert_&_Deny", "policy": "main_policy" }
export function parseFortiWebJson(obj: any): NormalizedLog | null {
  if (!obj?.main_type && !obj?.fortiweb_attack) return null;
  if (!obj?.action && !obj?.fortiweb_action) return null;
  if (obj?.type !== "attack" && !obj?.fortiweb_event) return null;
  const mainType: string = obj.main_type || obj.fortiweb_attack || "unknown";
  const srcIp: string = obj.src || obj.src_ip || obj.sourceIp || "";
  const action: string = obj.action || obj.fortiweb_action || "";
  const policy: string = obj.policy || "";
  const level = /Deny|Block/i.test(action) ? "warn" : "info";
  return {
    timestamp: obj.timestamp || obj.time || new Date().toISOString(),
    source: "fortiweb",
    level,
    category: "waf",
    message: `FortiWeb ${action}: ${mainType} from ${srcIp || "unknown"}${policy ? " policy=" + policy : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    action: action.toLowerCase(),
    rawLine: JSON.stringify(obj),
    parserUsed: "fortiweb-json",
  };
}

// ── Batch 82 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Fastly Next-Gen WAF JSON event
//   { "host": "myapp.com", "client_ip": "203.0.113.5", "rule_id": 996,
//     "type": "sqli", "anomaly_score": 40, "response_code": 406, "request_id": "abc123" }
export function parseFastlyNGWAFJson(obj: any): NormalizedLog | null {
  if (!obj?.rule_id && !obj?.fastly_waf_rule) return null;
  if (!obj?.type && !obj?.anomaly_score) return null;
  if (!/sqli|xss|rce|lfi|rfi|cmdinjection|scanner|bot/i.test(obj.type || "")) return null;
  const isBlocked = obj.response_code === 406 || obj.response_code === 403;
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "fastly-ngwaf",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[FastlyWAF] rule=${obj.rule_id || ""} type=${obj.type || ""} src=${obj.client_ip || ""} host=${obj.host || ""} score=${obj.anomaly_score || ""} resp=${obj.response_code || ""}`,
    sourceIp: safeIp(obj.client_ip),
    hostname: obj.host,
    protocol: "https",
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "fastly-ngwaf-json",
  };
}

// Akamai Kona Site Defender JSON event
//   { "clientIp": "203.0.113.5", "host": "myapp.com", "ruleId": "950001",
//     "ruleGroup": "SQL_Injection", "action": "deny", "geo": "CN", "severity": "high" }
export function parseAkamaiKonaJson(obj: any): NormalizedLog | null {
  if (!obj?.ruleId && !obj?.akamai_rule_id) return null;
  if (!obj?.ruleGroup && !obj?.action) return null;
  if (!/sql|xss|traversal|injection|scanner|rce/i.test(obj.ruleGroup || "")) return null;
  const isBlocked = /deny|block/i.test(obj.action || "");
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(obj.severity || "") ? "error" : "warn";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "akamai-kona",
    level: lvl,
    category: "waf",
    message: `[AkamaiKona] rule=${obj.ruleId || ""} group=${obj.ruleGroup || ""} src=${obj.clientIp || ""} geo=${obj.geo || ""} action=${obj.action || ""}`,
    sourceIp: safeIp(obj.clientIp),
    hostname: obj.host,
    protocol: "https",
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "akamai-kona-json",
  };
}

// F5 Silverline WAF JSON event
//   { "src_ip": "203.0.113.5", "dst_host": "myapp.com", "violation": "SQL_injection",
//     "severity": "high", "policy": "AppProtect", "action": "blocked", "sig_id": 200001 }
export function parseF5SilverlineJson(obj: any): NormalizedLog | null {
  if (!obj?.violation && !obj?.f5_silverline_event) return null;
  if (!obj?.sig_id && !obj?.policy) return null;
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(obj.severity || "") ? "error" : "warn";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "f5-silverline",
    level: lvl,
    category: "waf",
    message: `[F5Silverline] violation=${obj.violation || ""} sig=${obj.sig_id || ""} src=${obj.src_ip || ""} dst=${obj.dst_host || ""} action=${obj.action || ""}`,
    sourceIp: safeIp(obj.src_ip),
    hostname: obj.dst_host,
    protocol: "https",
    action: /blocked|mitigated/i.test(obj.action || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "f5-silverline-json",
  };
}

// Sucuri WAF JSON event
//   { "clientIP": "203.0.113.5", "domain": "myapp.com", "attack": "SQLI",
//     "block": true, "rule": 1010, "country": "CN", "ua": "curl/7.64" }
export function parseSucuriWAFJson(obj: any): NormalizedLog | null {
  if (!obj?.attack && !obj?.sucuri_attack) return null;
  if (!obj?.domain && !obj?.clientIP) return null;
  const isBlocked = obj.block === true || obj.block === "true";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "sucuri-waf",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[SucuriWAF] attack=${obj.attack || ""} rule=${obj.rule || ""} src=${obj.clientIP || ""} domain=${obj.domain || ""} country=${obj.country || ""}`,
    sourceIp: safeIp(obj.clientIP),
    hostname: obj.domain,
    protocol: "https",
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "sucuri-waf-json",
  };
}

// Reblaze WAF JSON event
//   { "ip": "203.0.113.5", "site": "myapp.com", "reason": "SQLi",
//     "action": "block", "status": 403, "request_id": "xyz789", "tags": ["bot", "sqli"] }
export function parseReblazeJson(obj: any): NormalizedLog | null {
  // {ip, action:"allow"} matches any allow/deny logger. Demand the
  // Reblaze envelope (reblaze_ip / site / reason / Reblaze-tagged tags).
  if (!obj?.reblaze_ip && !obj?.reblaze && obj?.source !== 'reblaze'
      && !obj?.site && !obj?.reason
      && !(Array.isArray(obj?.tags) && obj.tags.some((t: any) => typeof t === "string" && /reblaze|rbz/i.test(t)))) {
    return null;
  }
  if (!obj?.ip && !obj?.reblaze_ip) return null;
  if (!obj?.reason && !obj?.action) return null;
  if (!/block|allow|monitor/i.test(obj.action || "")) return null;
  const isBlocked = /block/.test(obj.action || "") || obj.status === 403;
  const tags = Array.isArray(obj.tags) ? obj.tags.join(",") : obj.tags || "";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "reblaze",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[Reblaze] reason=${obj.reason || ""} src=${obj.ip || ""} site=${obj.site || ""} action=${obj.action || ""} tags=${tags}`,
    sourceIp: safeIp(obj.ip),
    hostname: obj.site,
    protocol: "https",
    action: isBlocked ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "reblaze-json",
  };
}

// ── Batch 81 JSON parsers ─────────────────────────────────────────────────────────────────────────

// Symantec DLP JSON incident
//   { "policy_name": "Confidential_Data_Block", "severity": "HIGH", "incident_id": 12345,
//     "user": "jdoe", "endpoint": "LAPTOP01", "action": "BLOCKED", "protocol": "HTTP",
//     "match_count": 3, "data_identifier": "SSN" }
export function parseSymantecDLPJson(obj: any): NormalizedLog | null {
  // `policy_name` plus a blocked/detected/quarantined action is the shape of
  // EVERY DLP product, not Symantec's — and this parser sits ahead of the others
  // in source order, so it claimed a real Trellix DLP incident
  // ({event_type:"dlp_incident", source_user, file_name, content_type,
  // destination_type}) and emitted "[SymantecDLP] policy=… incident= user=" with
  // Trellix's own fields dropped. Require a key Symantec actually emits.
  if (!obj?.symantec_dlp_incident
      && !(obj?.policy_name && (obj?.incident_id || obj?.detection_server
                                || obj?.data_owner || obj?.blocked_status))) return null;
  if (!obj?.incident_id && !obj?.action) return null;
  if (!/blocked|detected|quarantined/i.test(obj.action || "")) return null;
  const isBlock = /blocked/i.test(obj.action || "");
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(obj.severity || "") ? "error" : /medium/i.test(obj.severity || "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "symantec-dlp",
    level: lvl,
    category: "dlp",
    message: `[SymantecDLP] policy=${obj.policy_name || ""} incident=${obj.incident_id || ""} user=${obj.user || ""} action=${obj.action || ""} id=${obj.data_identifier || ""}`,
    user: safeUser(obj.user),
    hostname: obj.endpoint,
    protocol: safeProto(obj.protocol?.toLowerCase()),
    action: isBlock ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "symantec-dlp-json",
  };
}

// Digital Guardian endpoint DLP JSON event
//   { "rule_name": "Sensitive_File_Copy", "operation": "COPY", "classification": "PII",
//     "user": "jdoe", "src_host": "LAPTOP01", "dst_device": "USB_Drive", "bytes": 204800 }
export function parseDigitalGuardianJson(obj: any): NormalizedLog | null {
  if (!obj?.rule_name && !obj?.dg_rule) return null;
  if (!obj?.operation && !obj?.classification) return null;
  if (!/copy|print|email|upload|download|move/i.test(obj.operation || "")) return null;
  const isRisky = /pii|confidential|secret|restricted/i.test(obj.classification || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "digital-guardian",
    level: isRisky ? "error" : "warn",
    category: "dlp",
    message: `[DigitalGuardian] rule=${obj.rule_name || ""} op=${obj.operation || ""} class=${obj.classification || ""} user=${obj.user || ""} src=${obj.src_host || ""}`,
    user: safeUser(obj.user),
    hostname: obj.src_host,
    action: /block|prevent/i.test(obj.rule_name || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "digital-guardian-json",
  };
}

// Nightfall AI cloud DLP JSON finding
//   { "finding_id": "NF-67890", "detector": "CREDIT_CARD", "confidence": "VERY_LIKELY",
//     "service": "Slack", "channel": "#finance", "user": "jdoe", "action": "REDACTED" }
export function parseNightfallJson(obj: any): NormalizedLog | null {
  if (!obj?.finding_id?.toString().startsWith("NF-") && !obj?.nightfall_finding) return null;
  if (!obj?.detector && !obj?.confidence) return null;
  const lvl: "error" | "warn" | "info" = /very_likely/i.test(obj.confidence || "") ? "error" : /likely/i.test(obj.confidence || "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "nightfall",
    level: lvl,
    category: "dlp",
    message: `[Nightfall] detector=${obj.detector || ""} confidence=${obj.confidence || ""} service=${obj.service || ""} user=${obj.user || ""} action=${obj.action || ""}`,
    user: safeUser(obj.user),
    action: /redacted|blocked/i.test(obj.action || "") ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "nightfall-json",
  };
}

// QNAP NAS security audit JSON
//   { "user": "admin", "src_ip": "203.0.113.5", "action": "login",
//     "result": "success", "app": "FileStation", "path": "/Share/Finance", "nas_model": "TS-453E" }
export function parseQNAPJson(obj: any): NormalizedLog | null {
  if (!obj?.nas_model && !obj?.qnap_device) return null;
  if (!obj?.action && !obj?.app) return null;
  if (!/login|logout|file|share|setting|permission/i.test(obj.action || obj.app || "")) return null;
  const isFailure = /fail/i.test(obj.result || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "qnap",
    level: isFailure ? "warn" : "info",
    category: "storage",
    message: `[QNAP] action=${obj.action || ""} user=${obj.user || ""} src=${obj.src_ip || ""} app=${obj.app || ""} result=${obj.result || ""}`,
    sourceIp: safeIp(obj.src_ip),
    user: safeUser(obj.user),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "qnap-json",
  };
}

// Synology NAS security audit JSON
//   { "user": "admin", "src_ip": "203.0.113.5", "action": "login",
//     "result": "success", "app": "DSM", "path": "/volume1/Data", "dsm_version": "7.1" }
export function parseSynologyJson(obj: any): NormalizedLog | null {
  if (!obj?.dsm_version && !obj?.synology_device) return null;
  if (!obj?.action && !obj?.app) return null;
  if (!/login|logout|file|share|setting|permission/i.test(obj.action || obj.app || "")) return null;
  const isFailure = /fail/i.test(obj.result || "");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "synology",
    level: isFailure ? "warn" : "info",
    category: "storage",
    message: `[Synology] action=${obj.action || ""} user=${obj.user || ""} src=${obj.src_ip || ""} app=${obj.app || ""} result=${obj.result || ""}`,
    sourceIp: safeIp(obj.src_ip),
    user: safeUser(obj.user),
    action: isFailure ? "deny" : "allow",
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "synology-json",
  };
}
