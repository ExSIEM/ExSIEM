/**
 * Azure Event Hub + Azure Monitor (Storage-blob) ingestion.
 *
 * Before this module ExSIEM could only PULL from Azure (the Graph sign-in poller
 * and the ARM-based Sentinel incident poller). That leaves out the path virtually
 * every real Azure tenant actually uses: **diagnostic settings**. Activity Log,
 * resource logs, AAD AuditLogs/SignInLogs, AzureFirewall, NSG flow events and
 * kube-audit are not exposed as pollable REST collections — they are *pushed* by
 * the platform to one of two sinks, and a SIEM that cannot read those sinks simply
 * does not receive them:
 *
 *   Mode A — **Event Hub** (the standard streaming egress).
 *   Mode B — **Storage account blob container** (the standard archive egress).
 *
 * Mode A is implemented over Event Hubs' **Kafka-compatible endpoint** rather than
 * the AMQP `@azure/event-hubs` SDK. That is deliberate and load-bearing for this
 * project's licensing stance (see the hand-rolled gRPC/OTLP decoders): `kafkajs`
 * is ALREADY a dependency, so Event Hub support costs zero new packages. Event Hubs
 * speaks Kafka 1.0+ on port 9093 with SASL/PLAIN where the username is the literal
 * string `$ConnectionString` and the password is the whole connection string; the
 * Event Hub name is the Kafka topic and the Event Hub consumer group is the Kafka
 * consumer group. Offsets are committed to the broker-side consumer group, so the
 * cursor survives a restart without any local state.
 *
 * Mode B reads the diagnostic-settings archive layout — a container per category
 * (`insights-logs-auditlogs`, `insights-logs-networksecuritygroupflowevent`, …)
 * holding append blobs at `resourceId=/SUBSCRIPTIONS/…/y=2026/m=08/d=01/h=13/m=00/PT1H.json`
 * — with a per-blob **byte offset + ETag** watermark, so a blob that is still being
 * appended to is re-read from the tail only, never re-ingested whole. Auth is either
 * a SAS token (query-string, nothing to sign) or Shared Key (HMAC-SHA256 over the
 * canonicalized headers + resource, hand-rolled below).
 *
 * Normalization note (IMPORTANT — read before "improving" the mapping): the record
 * handed to `processIngestedLogs` carries the **raw Azure JSON as its message**, so
 * the platform's existing `azure` parser (logParsers.parseAzureLog, reached through
 * logGate → parseLogLine) claims it and produces exactly the same normalized row an
 * Azure record gets when it arrives over syslog or /api/logs/ingest. This module
 * deliberately does NOT fork a second Azure normalization; the sourceIp and user it
 * derives itself are the record's own and win their columns, the parser fills what
 * they leave empty (Ingest D4), and its level/category are what the gate starts from. Both paths agree on the rule fixed in release 2.739.0: `source` is a short
 * vendor token, and the **short resource name** — not the full ~120-char ARM path —
 * goes on `hostname`. Putting the ARM path on `source` made every VM/vault/tenant its
 * own group on the `?groupBy=source` analytics endpoints, so "azure produced N events"
 * was unreachable. Do not reintroduce it.
 *
 * #StumpIndustriesLLC;)
 */

import { createHmac, randomUUID } from "crypto";
import { Kafka, logLevel, type Consumer } from "kafkajs";
import { sql } from "drizzle-orm";
import { db, pool } from "./db";
import { createChildLogger } from "./logger";
import { encryptField, decryptField, isEncrypted } from "./security";
import { guardedFetch, isPublicFetchUrlSafe } from "./lib/ssrfGuard";
import { batchLogWriter } from "./batchLogWriter";
import { processIngestedLogs, type IngestableLog } from "./routes";
import { credentialMustBeReentered, movedDestination } from "./lib/credentialDestination";
import { ValidationError } from "./lib/validationError";

const log = createChildLogger("azure-ingest");

// ── Types ─────────────────────────────────────────────────────────────────────

export type AzureCollectorMode = "eventhub" | "blob";

export interface AzureCollector {
  id: string;
  tenantId: string;
  name: string;
  mode: AzureCollectorMode;
  /** Event Hubs namespace, bare (`contoso`) or FQDN (`contoso.servicebus.windows.net`). */
  namespace: string | null;
  /** Event Hub name === Kafka topic. */
  eventHubName: string | null;
  /** Event Hub consumer group === Kafka consumer group. `$Default` when unset. */
  consumerGroup: string | null;
  /** Full Event Hub connection string (SECRET — encrypted at rest, masked on read). */
  connectionString: string | null;
  storageAccount: string | null;
  container: string | null;
  /** Optional blob prefix filter, e.g. `insights-logs-auditlogs/`. */
  blobPrefix: string | null;
  /** Storage SAS token (SECRET). */
  sasToken: string | null;
  /** Storage account shared key, base64 (SECRET). */
  accountKey: string | null;
  enabled: boolean;
  /** Blob-mode poll cadence in seconds (ignored in eventhub mode — it is a stream). */
  pollInterval: number;
  lastCursor: string | null;
  lastError: string | null;
  eventsCollected: number;
  lastPolledAt: Date | null;
  createdAt: Date;
}

export type AzureCollectorInput = Omit<
  AzureCollector,
  "id" | "createdAt" | "lastCursor" | "lastError" | "eventsCollected" | "lastPolledAt"
>;

/** Shape accepted by testAzureConnectivity — a NOT-yet-persisted config is fine. */
export interface AzureConnectivityConfig {
  mode: AzureCollectorMode;
  namespace?: string | null;
  eventHubName?: string | null;
  consumerGroup?: string | null;
  connectionString?: string | null;
  storageAccount?: string | null;
  container?: string | null;
  blobPrefix?: string | null;
  sasToken?: string | null;
  accountKey?: string | null;
}

export interface AzureConnectivityResult {
  success: boolean;
  mode: AzureCollectorMode;
  message: string;
  latencyMs: number;
  detail?: Record<string, unknown>;
}

// ── Tunables ──────────────────────────────────────────────────────────────────

/**
 * Hard ceiling on how many normalized logs are handed to processIngestedLogs in a
 * single call. An Event Hub batch can legitimately carry thousands of messages and
 * a single Azure message can expand into hundreds of records (the `{"records":[…]}`
 * wrapper), so an unbounded hand-off would build a multi-hundred-MB array and fan
 * out that many concurrent gate calls (processIngestedLogs Promise.all's over the
 * array) before a single row is written. Chunking keeps peak memory and gate
 * concurrency flat regardless of upstream batch size.
 */
const MAX_LOGS_PER_FLUSH = 500;

/** Blobs examined per blob-mode poll — bounds a single poll's wall time. */
const MAX_BLOBS_PER_POLL = 50;

/** Bytes read from one blob per poll. A blob with more pending simply continues next cycle. */
const MAX_BYTES_PER_BLOB_READ = 32 * 1024 * 1024;

/** Container listing pages fetched per poll (1000 blobs/page). */
const MAX_LIST_PAGES = 20;

/** Only consider blobs modified within this window — the archive layout is unbounded in age. */
const BLOB_LOOKBACK_MS = 24 * 60 * 60 * 1000;

/** Watermark entries retained in last_cursor. Bounds the JSON we round-trip through Postgres. */
const MAX_TRACKED_BLOBS = 2000;

/**
 * A blob untouched for this long is treated as CLOSED, which lets us consume a
 * final record that has no trailing newline. While a blob is still hot we consume
 * only up to the last newline, because the tail may be a half-written record.
 */
const BLOB_SETTLED_MS = 15 * 60 * 1000;

/**
 * Above this, the compact JSON is too large to be a useful `message` (and would be
 * truncated into invalid JSON, which would push it off the Azure parser onto the AI
 * gate lane). Oversized records fall back to a composed one-line summary; the FULL
 * record is still preserved verbatim in rawPayload either way, so nothing is lost.
 */
const MAX_JSON_MESSAGE_CHARS = 32_000;

const MAX_BACKOFF_MS = 30 * 60_000;

const STORAGE_API_VERSION = "2021-12-02";

// ── Host / name validation ────────────────────────────────────────────────────
//
// These are not cosmetic. kafkajs opens a raw TLS socket to whatever `brokers`
// string it is given, which is OUTSIDE the ssrfGuard fetch path entirely — there is
// no guardedLookup on that socket. Constraining the broker host to the Event Hubs
// service suffixes (and the storage host to the blob-service suffixes) is therefore
// the actual guard: a tenant-supplied namespace can only ever resolve to a public
// Microsoft-operated endpoint, never to 169.254.169.254 or an internal host.

/** Event Hubs namespace: 6–50 chars, starts with a letter, alphanumerics + hyphens. */
const EVENTHUB_NAMESPACE_RE = /^[a-z][a-z0-9-]{4,48}[a-z0-9]$/i;
const EVENTHUB_SUFFIXES = [
  "servicebus.windows.net",       // global / public cloud
  "servicebus.chinacloudapi.cn",  // Azure China
  "servicebus.usgovcloudapi.net", // Azure Government
];
/** Storage account: 3–24 lowercase alphanumerics (Azure's own rule). */
const STORAGE_ACCOUNT_RE = /^[a-z0-9]{3,24}$/;
const BLOB_SUFFIXES = [
  "blob.core.windows.net",
  "blob.core.chinacloudapi.cn",
  "blob.core.usgovcloudapi.net",
];
/**
 * Container: 3–63 chars, lowercase alphanumerics + single (non-doubled, non-trailing)
 * hyphens — plus Azure's three reserved system containers, since `$logs` is where
 * Storage Analytics writes and operators do point a collector at it.
 */
const CONTAINER_RE = /^(?:\$root|\$logs|\$web|[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){1,61}[a-z0-9])$/;
/** Event Hub / Kafka topic name. */
const EVENTHUB_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$/;
/** Consumer group — `$Default` is Event Hubs' built-in group, so `$` must be allowed. */
const CONSUMER_GROUP_RE = /^[$A-Za-z0-9][A-Za-z0-9._-]{0,255}$/;

/**
 * Resolve a namespace (bare or FQDN) to the broker host, rejecting anything that is
 * not an Event Hubs endpoint. Returns null — never a "best effort" host — so a
 * malformed value fails loudly at start/test time instead of producing a consumer
 * that silently connects nowhere.
 */
export function eventHubBrokerHost(namespace: string | null | undefined): string | null {
  const raw = String(namespace ?? "").trim().toLowerCase().replace(/^sb:\/\//, "").replace(/\/+$/, "");
  if (!raw) return null;
  if (raw.includes(".")) {
    const suffix = EVENTHUB_SUFFIXES.find((s) => raw.endsWith("." + s));
    if (!suffix) return null;
    const ns = raw.slice(0, raw.length - suffix.length - 1);
    return EVENTHUB_NAMESPACE_RE.test(ns) ? raw : null;
  }
  return EVENTHUB_NAMESPACE_RE.test(raw) ? `${raw}.${EVENTHUB_SUFFIXES[0]}` : null;
}

/** Resolve a storage account (bare or FQDN) to the blob-service host, or null. */
export function blobServiceHost(account: string | null | undefined): string | null {
  const raw = String(account ?? "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  if (!raw) return null;
  if (raw.includes(".")) {
    const suffix = BLOB_SUFFIXES.find((s) => raw.endsWith("." + s));
    if (!suffix) return null;
    const acct = raw.slice(0, raw.length - suffix.length - 1);
    return STORAGE_ACCOUNT_RE.test(acct) ? raw : null;
  }
  return STORAGE_ACCOUNT_RE.test(raw) ? `${raw}.${BLOB_SUFFIXES[0]}` : null;
}

/** The bare account name, needed for the Shared Key canonicalized resource. */
function storageAccountName(account: string | null | undefined): string | null {
  const host = blobServiceHost(account);
  if (!host) return null;
  const acct = host.split(".")[0];
  return STORAGE_ACCOUNT_RE.test(acct) ? acct : null;
}

export interface ParsedEventHubConnectionString {
  host: string;
  keyName: string;
  key: string;
  entityPath?: string;
}

/**
 * Parse `Endpoint=sb://<ns>.servicebus.windows.net/;SharedAccessKeyName=…;SharedAccessKey=…[;EntityPath=…]`.
 *
 * Returns null on anything that is not a well-formed Event Hubs connection string
 * pointing at an Event Hubs endpoint. We validate the Endpoint host here as well as
 * the configured namespace because SASL/PLAIN sends this string verbatim as the
 * password — a connection string whose Endpoint disagrees with the broker we dial is
 * a misconfiguration that would otherwise surface only as an opaque auth failure.
 */
export function parseEventHubConnectionString(cs: string | null | undefined): ParsedEventHubConnectionString | null {
  const raw = String(cs ?? "").trim();
  if (!raw) return null;
  const parts: Record<string, string> = {};
  for (const seg of raw.split(";")) {
    const eq = seg.indexOf("=");
    if (eq <= 0) continue;
    // Only split on the FIRST '=' — SharedAccessKey is base64 and routinely ends in '='.
    parts[seg.slice(0, eq).trim().toLowerCase()] = seg.slice(eq + 1).trim();
  }
  const endpoint = parts["endpoint"];
  const keyName = parts["sharedaccesskeyname"];
  const key = parts["sharedaccesskey"];
  if (!endpoint || !keyName || !key) return null;
  const host = eventHubBrokerHost(endpoint.replace(/^sb:\/\//i, "").replace(/\/+$/, ""));
  if (!host) return null;
  const entityPath = parts["entitypath"] || undefined;
  if (entityPath && !EVENTHUB_NAME_RE.test(entityPath)) return null;
  return { host, keyName, key, entityPath };
}

// ── Database setup ────────────────────────────────────────────────────────────

const CREATE_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS azure_collectors (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         TEXT NOT NULL,
    name              TEXT NOT NULL,
    mode              TEXT NOT NULL DEFAULT 'eventhub',
    namespace         TEXT,
    event_hub_name    TEXT,
    consumer_group    TEXT DEFAULT '$Default',
    connection_string TEXT,
    storage_account   TEXT,
    container         TEXT,
    blob_prefix       TEXT,
    sas_token         TEXT,
    account_key       TEXT,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    poll_interval     INT NOT NULL DEFAULT 300,
    last_cursor       TEXT,
    last_error        TEXT,
    events_collected  BIGINT NOT NULL DEFAULT 0,
    last_polled_at    TIMESTAMPTZ,
    created_at        TIMESTAMPTZ DEFAULT now()
  );
`;

// Idempotent adds so an install created by an earlier build of this module picks up
// later columns without a migration step (same runtime-ensure stance as edrCollectors).
const ALTER_SQL = [
  `ALTER TABLE azure_collectors ADD COLUMN IF NOT EXISTS blob_prefix TEXT`,
  `ALTER TABLE azure_collectors ADD COLUMN IF NOT EXISTS last_polled_at TIMESTAMPTZ`,
  `ALTER TABLE azure_collectors ADD COLUMN IF NOT EXISTS poll_interval INT NOT NULL DEFAULT 300`,
  `CREATE INDEX IF NOT EXISTS azure_collectors_tenant_idx ON azure_collectors (tenant_id)`,
];

let _schemaPromise: Promise<void> | null = null;

/** Lazily create the table. Memoized so concurrent CRUD calls issue it once. */
export function ensureAzureSchema(): Promise<void> {
  if (!_schemaPromise) {
    _schemaPromise = (async () => {
      await db.execute(sql.raw(CREATE_TABLE_SQL));
      for (const stmt of ALTER_SQL) {
        try { await db.execute(sql.raw(stmt)); } catch (err: any) {
          log.warn(`azure_collectors alter warning: ${err?.message ?? String(err)}`);
        }
      }
    })().catch((err: any) => {
      // Reset so a transient DB outage at boot doesn't permanently poison the memo
      // (every later CRUD call would otherwise reject against a table that exists).
      _schemaPromise = null;
      log.warn(`azure_collectors table setup failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      throw err;
    });
  }
  return _schemaPromise;
}

// ── Credential handling ───────────────────────────────────────────────────────

function safeDecrypt(value: string | null | undefined): string | null {
  if (!value) return null;
  try {
    return isEncrypted(value) ? decryptField(value) : value;
  } catch {
    // Key rotation: return the stored value rather than throwing, so the row is
    // still listable/editable. The consumer will fail auth loudly, which is the
    // honest signal that the credential needs re-entering.
    return value;
  }
}

function encOrNull(value: string | null | undefined): string | null {
  if (value == null || value === "") return null;
  return isEncrypted(value) ? value : encryptField(value);
}

/** Fields that are credentials and must never leave the process in cleartext. */
export const AZURE_SECRET_FIELDS = ["connectionString", "sasToken", "accountKey"] as const;

/** The placeholder a redacted secret is replaced with in every API response. */
export const AZURE_SECRET_MASK = "***";

/**
 * Mask secrets for API responses. Exported so the route layer and this module share
 * ONE definition — a field masked in responses but not encrypted at rest (or vice
 * versa) is exactly the drift that made EDR extraConfig cleartext-but-masked.
 */
export function redactAzureCollector<T extends Record<string, any>>(c: T): T {
  const out: Record<string, any> = { ...c };
  for (const f of AZURE_SECRET_FIELDS) {
    if (out[f]) out[f] = AZURE_SECRET_MASK;
    else out[f] = null;
  }
  return out as T;
}

/**
 * Drop secret fields whose value is the MASK, so they read as "not supplied".
 *
 * Every read of a collector comes back redacted — that is the point — so a client
 * that GETs one, changes the name and PUTs the whole object back is sending
 * `sasToken: "***"`. Without this that string was encrypted and stored AS the SAS
 * token: validation accepted it (it only asks that a token be present, not that it
 * be a real one), Azure then answered 403 on every poll, and the operator was
 * looking at a collector that appeared fully configured and silently collected
 * nothing. Renaming a blob collector destroyed its credential.
 *
 * The eventhub side failed differently and just as unhelpfully: `"***"` is not a
 * parseable connection string, so the same round-trip was REJECTED with
 * "connectionString is not a valid Event Hubs connection string" — telling someone
 * who only renamed the collector that their connection string is malformed.
 *
 * Same fix the integration-webhook routes already carry (`unmaskWebhookInto`):
 * the mask means "unchanged", never a literal value. Applied ONLY on update —
 * on create there is nothing to preserve, so the mask is refused outright by
 * validateAzureCollector rather than silently stored.
 */
export function stripRedactedSecrets<T extends Record<string, any>>(patch: T): T {
  const out: Record<string, any> = { ...patch };
  for (const f of AZURE_SECRET_FIELDS) {
    if (out[f] === AZURE_SECRET_MASK) delete out[f];
  }
  return out as T;
}

function rowToCollector(row: Record<string, unknown>): AzureCollector {
  return {
    id: row.id as string,
    tenantId: row.tenant_id as string,
    name: row.name as string,
    mode: ((row.mode as string) === "blob" ? "blob" : "eventhub") as AzureCollectorMode,
    namespace: (row.namespace as string | null) ?? null,
    eventHubName: (row.event_hub_name as string | null) ?? null,
    consumerGroup: (row.consumer_group as string | null) ?? null,
    connectionString: safeDecrypt(row.connection_string as string | null),
    storageAccount: (row.storage_account as string | null) ?? null,
    container: (row.container as string | null) ?? null,
    blobPrefix: (row.blob_prefix as string | null) ?? null,
    sasToken: safeDecrypt(row.sas_token as string | null),
    accountKey: safeDecrypt(row.account_key as string | null),
    enabled: Boolean(row.enabled),
    pollInterval: Number(row.poll_interval ?? 300),
    lastCursor: (row.last_cursor as string | null) ?? null,
    lastError: (row.last_error as string | null) ?? null,
    eventsCollected: Number(row.events_collected ?? 0),
    lastPolledAt: row.last_polled_at ? new Date(row.last_polled_at as string) : null,
    createdAt: row.created_at ? new Date(row.created_at as string) : new Date(),
  };
}

function rowsOf(result: unknown): Record<string, unknown>[] {
  if (Array.isArray(result)) return result as Record<string, unknown>[];
  return ((result as any)?.rows ?? []) as Record<string, unknown>[];
}

// ── CRUD ──────────────────────────────────────────────────────────────────────

/**
 * Reject a config that cannot possibly work, with the specific missing field named.
 * A collector row that is enabled but unusable is worse than a rejected create: the
 * operator sees it in the UI, believes Azure ingestion is on, and receives nothing.
 */
export function validateAzureCollector(input: Partial<AzureCollectorInput>): string | null {
  // The redaction placeholder is never a credential. On update it is stripped
  // before we get here (it means "unchanged"); reaching validation with it set
  // means a create, where there is no previous value to keep — so say so rather
  // than storing "***" and letting Azure answer 403 forever.
  for (const f of AZURE_SECRET_FIELDS) {
    if ((input as any)[f] === AZURE_SECRET_MASK) {
      return `${f} is the redaction placeholder, not a credential — supply the real value (on an update, omit the field to keep the stored one)`;
    }
  }
  if (!input.tenantId) return "tenantId is required";
  if (!input.name || !String(input.name).trim()) return "name is required";
  const mode = input.mode;
  if (mode !== "eventhub" && mode !== "blob") return `mode must be "eventhub" or "blob"`;

  if (mode === "eventhub") {
    if (!input.connectionString) return "connectionString is required for mode=eventhub";
    const parsed = parseEventHubConnectionString(input.connectionString);
    if (!parsed) {
      return "connectionString is not a valid Event Hubs connection string "
        + "(expected Endpoint=sb://<namespace>.servicebus.windows.net/;SharedAccessKeyName=…;SharedAccessKey=…)";
    }
    // Namespace may be omitted — the connection string's Endpoint carries it.
    if (input.namespace && !eventHubBrokerHost(input.namespace)) {
      return "namespace must be an Event Hubs namespace (e.g. contoso or contoso.servicebus.windows.net)";
    }
    const host = eventHubBrokerHost(input.namespace) ?? parsed.host;
    if (input.namespace && host !== parsed.host) {
      return `namespace (${host}) does not match the connection string Endpoint (${parsed.host})`;
    }
    const hub = input.eventHubName || parsed.entityPath;
    if (!hub) return "eventHubName is required (or an EntityPath= in the connection string)";
    if (!EVENTHUB_NAME_RE.test(hub)) return "eventHubName contains characters Event Hubs does not allow";
    if (input.consumerGroup && !CONSUMER_GROUP_RE.test(input.consumerGroup)) {
      return "consumerGroup contains characters Event Hubs does not allow";
    }
    return null;
  }

  if (!input.storageAccount) return "storageAccount is required for mode=blob";
  if (!blobServiceHost(input.storageAccount)) {
    return "storageAccount must be a storage account name (3-24 lowercase alphanumerics) or its blob-service FQDN";
  }
  if (!input.container) return "container is required for mode=blob";
  if (!CONTAINER_RE.test(String(input.container))) return "container is not a valid Azure blob container name";
  if (!input.sasToken && !input.accountKey) return "mode=blob requires either sasToken or accountKey";
  if (input.accountKey && !input.sasToken) {
    // A Shared Key that is not valid base64 produces a signature that is silently
    // wrong; every request 403s with no hint at the cause. Catch it at config time.
    try {
      const buf = Buffer.from(String(input.accountKey), "base64");
      if (buf.length === 0) return "accountKey must be the base64 storage account key";
    } catch { return "accountKey must be the base64 storage account key"; }
  }
  return null;
}

export async function loadAzureCollectors(tenantId: string): Promise<AzureCollector[]> {
  await ensureAzureSchema();
  const rows = await db.execute(
    sql`SELECT * FROM azure_collectors WHERE tenant_id = ${tenantId} ORDER BY created_at DESC`,
  );
  return rowsOf(rows).map(rowToCollector);
}

/**
 * Load one collector. `tenantId` is optional ONLY for the internal scheduler paths
 * (which already hold a tenant-scoped row); every route-facing call must pass it —
 * a bare id lookup across tenants is a cross-tenant read.
 */
export async function loadAzureCollectorById(id: string, tenantId?: string): Promise<AzureCollector | null> {
  await ensureAzureSchema();
  const rows = await db.execute(
    tenantId
      ? sql`SELECT * FROM azure_collectors WHERE id = ${id} AND tenant_id = ${tenantId}`
      : sql`SELECT * FROM azure_collectors WHERE id = ${id}`,
  );
  const list = rowsOf(rows);
  return list.length ? rowToCollector(list[0]) : null;
}

async function loadEnabledAzureCollectors(): Promise<AzureCollector[]> {
  const rows = await db.execute(sql.raw("SELECT * FROM azure_collectors WHERE enabled = true"));
  return rowsOf(rows).map(rowToCollector);
}

export async function createAzureCollector(input: AzureCollectorInput): Promise<AzureCollector> {
  await ensureAzureSchema();
  const err = validateAzureCollector(input);
  if (err) throw new Error(err);

  const parsed = input.mode === "eventhub" ? parseEventHubConnectionString(input.connectionString) : null;
  const rows = await db.execute(sql`
    INSERT INTO azure_collectors
      (tenant_id, name, mode, namespace, event_hub_name, consumer_group, connection_string,
       storage_account, container, blob_prefix, sas_token, account_key, enabled, poll_interval)
    VALUES
      (${input.tenantId}, ${String(input.name).trim()}, ${input.mode},
       ${eventHubBrokerHost(input.namespace) ?? parsed?.host ?? null},
       ${input.eventHubName ?? parsed?.entityPath ?? null},
       ${input.consumerGroup || "$Default"},
       ${encOrNull(input.connectionString)},
       ${input.storageAccount ? storageAccountName(input.storageAccount) : null},
       ${input.container ?? null}, ${input.blobPrefix ?? null},
       ${encOrNull(input.sasToken)}, ${encOrNull(input.accountKey)},
       ${input.enabled !== false}, ${Math.max(60, Number(input.pollInterval ?? 300))})
    RETURNING *
  `);
  const created = rowToCollector(rowsOf(rows)[0]);
  if (_running && created.enabled) startOne(created).catch((e: any) => {
    log.warn(`[azure] failed to start new collector ${created.id}: ${e?.message ?? String(e)}`);
  });
  return created;
}

export async function updateAzureCollector(
  id: string,
  data: Partial<AzureCollectorInput>,
  tenantId?: string,
): Promise<AzureCollector | null> {
  await ensureAzureSchema();
  const existing = await loadAzureCollectorById(id, tenantId);
  if (!existing) return null;

  // A redacted secret means "leave it alone", not "set it to ***". Done BEFORE
  // the merge below so `data.sasToken !== undefined` reads false for a masked
  // field and the existing value survives untouched.
  data = stripRedactedSecrets(data);
  // A new storage account / Event Hubs namespace (or mode) with the stored SAS
  // token, account key or connection string kept would hand that credential to
  // the new host: it must be entered again (server/lib/credentialDestination.ts).
  const moved = credentialMustBeReentered(
    movedDestination([["storageAccount", data.storageAccount, existing.storageAccount], ["namespace", data.namespace, existing.namespace], ["mode", data.mode, existing.mode]]),
    (["sasToken", "accountKey", "connectionString"] as const).map((f) => ({ field: f, stored: (existing as any)[f], incoming: (data as any)[f] })));
  if (moved) throw new ValidationError(moved);

  // Validate the MERGED config, not the patch: a PUT that flips mode from blob to
  // eventhub without supplying a connection string must be rejected, and validating
  // the patch alone would not see the missing field.
  const merged: AzureCollectorInput = {
    tenantId: existing.tenantId,
    name: data.name ?? existing.name,
    mode: data.mode ?? existing.mode,
    namespace: data.namespace !== undefined ? data.namespace : existing.namespace,
    eventHubName: data.eventHubName !== undefined ? data.eventHubName : existing.eventHubName,
    consumerGroup: data.consumerGroup !== undefined ? data.consumerGroup : existing.consumerGroup,
    connectionString: data.connectionString !== undefined ? data.connectionString : existing.connectionString,
    storageAccount: data.storageAccount !== undefined ? data.storageAccount : existing.storageAccount,
    container: data.container !== undefined ? data.container : existing.container,
    blobPrefix: data.blobPrefix !== undefined ? data.blobPrefix : existing.blobPrefix,
    sasToken: data.sasToken !== undefined ? data.sasToken : existing.sasToken,
    accountKey: data.accountKey !== undefined ? data.accountKey : existing.accountKey,
    enabled: data.enabled !== undefined ? data.enabled : existing.enabled,
    pollInterval: data.pollInterval !== undefined ? data.pollInterval : existing.pollInterval,
  };
  const err = validateAzureCollector(merged);
  if (err) throw new Error(err);

  const parsed = merged.mode === "eventhub" ? parseEventHubConnectionString(merged.connectionString) : null;
  const sets: string[] = [];
  const vals: unknown[] = [];
  const set = (col: string, v: unknown) => { sets.push(`${col} = $${vals.push(v)}`); };

  if (data.name !== undefined) set("name", String(merged.name).trim());
  if (data.mode !== undefined) set("mode", merged.mode);
  if (data.namespace !== undefined || data.connectionString !== undefined) {
    set("namespace", eventHubBrokerHost(merged.namespace) ?? parsed?.host ?? null);
  }
  if (data.eventHubName !== undefined) set("event_hub_name", merged.eventHubName ?? parsed?.entityPath ?? null);
  if (data.consumerGroup !== undefined) set("consumer_group", merged.consumerGroup || "$Default");
  if (data.connectionString !== undefined) set("connection_string", encOrNull(merged.connectionString));
  if (data.storageAccount !== undefined) set("storage_account", merged.storageAccount ? storageAccountName(merged.storageAccount) : null);
  if (data.container !== undefined) set("container", merged.container ?? null);
  if (data.blobPrefix !== undefined) set("blob_prefix", merged.blobPrefix ?? null);
  if (data.sasToken !== undefined) set("sas_token", encOrNull(merged.sasToken));
  if (data.accountKey !== undefined) set("account_key", encOrNull(merged.accountKey));
  if (data.enabled !== undefined) set("enabled", merged.enabled);
  if (data.pollInterval !== undefined) set("poll_interval", Math.max(60, Number(merged.pollInterval ?? 300)));

  // Any change to WHERE we read from invalidates the per-blob byte watermarks —
  // keeping them would make the new container's blobs resume at an offset derived
  // from a completely different blob, silently skipping their head.
  const targetChanged =
    (data.mode !== undefined && data.mode !== existing.mode) ||
    (data.storageAccount !== undefined && merged.storageAccount !== existing.storageAccount) ||
    (data.container !== undefined && merged.container !== existing.container) ||
    (data.blobPrefix !== undefined && merged.blobPrefix !== existing.blobPrefix);
  if (targetChanged) set("last_cursor", null);

  if (sets.length === 0) return existing;

  vals.push(id);
  let where = `WHERE id = $${vals.length}`;
  if (tenantId) where += ` AND tenant_id = $${vals.push(tenantId)}`;
  const result = await pool.query(`UPDATE azure_collectors SET ${sets.join(", ")} ${where} RETURNING *`, vals);
  const list: Record<string, unknown>[] = result.rows ?? [];
  if (list.length === 0) return null;
  const updated = rowToCollector(list[0]);

  if (_running) {
    // Always tear the old runtime down first: a consumer already connected with the
    // previous connection string/topic keeps running otherwise, so an operator who
    // "fixed" a bad config would keep seeing the old failure.
    await stopOne(id);
    if (updated.enabled) {
      startOne(updated).catch((e: any) => log.warn(`[azure] restart after update failed for ${id}: ${e?.message ?? String(e)}`));
    }
  }
  return updated;
}

export async function deleteAzureCollector(id: string, tenantId?: string): Promise<boolean> {
  await ensureAzureSchema();
  // Delete FIRST, stop only on a row that was actually ours. Stopping before the
  // tenant-scoped DELETE made the id alone sufficient to halt ingestion: an admin of
  // tenant A calling DELETE with tenant B's collector id got an honest 404 back while
  // B's Event Hub consumer / blob poller was already torn down in-process — a
  // cross-tenant ingest kill that no audit log would attribute to A.
  const rows = await db.execute(
    tenantId
      ? sql`DELETE FROM azure_collectors WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id`
      : sql`DELETE FROM azure_collectors WHERE id = ${id} RETURNING id`,
  );
  if (rowsOf(rows).length === 0) return false;
  await stopOne(id);
  return true;
}

// ── Stats / error persistence ─────────────────────────────────────────────────

/**
 * events_collected is bumped through a coalescing buffer rather than one UPDATE per
 * flush. A busy Event Hub partition flushes several times a second per collector;
 * writing a row per flush turns a read-mostly config table into a write-hot one and
 * puts a Postgres round-trip on the ingest path for no operational benefit.
 */
const _pendingStats = new Map<string, number>();
let _statsTimer: NodeJS.Timeout | null = null;

function bumpEvents(id: string, n: number): void {
  if (n <= 0) return;
  _pendingStats.set(id, (_pendingStats.get(id) ?? 0) + n);
}

async function flushStats(): Promise<void> {
  if (_pendingStats.size === 0) return;
  const snapshot = Array.from(_pendingStats.entries());
  _pendingStats.clear();
  for (const [id, n] of snapshot) {
    try {
      // last_polled_at is stamped here ONLY for eventhub rows, where it is the sole
      // liveness signal a streaming consumer has. For blob rows it is written solely
      // by the cross-node claim, at poll START — re-stamping it at poll END would push
      // the next due-time out by the poll's own duration every cycle, the same
      // cadence-drift defect documented on edrCollectors.updateCursorAndStats.
      await db.execute(sql`
        UPDATE azure_collectors
           SET events_collected = events_collected + ${n},
               last_polled_at   = CASE WHEN mode = 'eventhub' THEN NOW() ELSE last_polled_at END
         WHERE id = ${id}
      `);
    } catch (err: any) {
      // Put the count back so a transient DB blip doesn't lose the tally.
      _pendingStats.set(id, (_pendingStats.get(id) ?? 0) + n);
      log.warn(`[azure] stats flush failed for ${id}: ${err?.message ?? String(err)}`);
    }
  }
}

/** Strip anything credential-shaped out of an error before it lands in a DB column an operator reads. */
function scrubError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return raw
    .replace(/SharedAccessKey=[^;\s]+/gi, "SharedAccessKey=[REDACTED]")
    .replace(/(sig=)[^&\s]+/gi, "$1[REDACTED]")
    .replace(/([Bb]earer|[Tt]oken|[Aa]uth(?:orization)?)\s+\S+/g, "$1 [REDACTED]")
    .replace(/([Aa]pi[_-]?[Kk]ey|[Ss]ecret|[Pp]assword|[Aa]ccount[_-]?[Kk]ey)\s*[:=]\s*\S+/g, "$1=[REDACTED]")
    .slice(0, 2000);
}

/**
 * Deliberately does NOT touch last_polled_at: for blob mode that column is the
 * cross-node claim's lease and is owned by the claim UPDATE alone (see flushStats).
 */
async function setLastError(id: string, message: string | null): Promise<void> {
  try {
    await db.execute(sql`UPDATE azure_collectors SET last_error = ${message} WHERE id = ${id}`);
  } catch (err: any) {
    log.warn(`[azure] failed to persist last_error for ${id}: ${err?.message ?? String(err)}`);
  }
}

async function setCursor(id: string, cursor: string | null): Promise<void> {
  await db.execute(sql`UPDATE azure_collectors SET last_cursor = ${cursor} WHERE id = ${id}`);
}

// ── Azure Monitor record → IngestableLog ──────────────────────────────────────

export interface AzureResourceRef {
  subscriptionId?: string;
  resourceGroup?: string;
  provider?: string;
  resourceType?: string;
  /** SHORT resource name — this is what goes on `hostname`. */
  resourceName?: string;
}

/**
 * Split an ARM resource id into its parts.
 *
 * Azure emits these UPPERCASED in diagnostic exports
 * (`/SUBSCRIPTIONS/<guid>/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/WEB01`)
 * so every match here is case-insensitive. `resourceName` is deliberately the SHORT
 * trailing segment and is left undefined when the id ends at a provider namespace
 * (`/tenants/<guid>/providers/Microsoft.aadiam`), which names a service rather than a
 * resource — the same rule logParsers.parseAzureLog applies, so an Azure record
 * normalizes identically whichever transport delivered it.
 */
export function parseAzureResourceId(resourceId: unknown): AzureResourceRef {
  const id = typeof resourceId === "string" ? resourceId : "";
  if (!id) return {};
  const segs = id.split("/").filter(Boolean);
  const ref: AzureResourceRef = {};
  for (let i = 0; i < segs.length - 1; i++) {
    const k = segs[i].toLowerCase();
    if (k === "subscriptions" && !ref.subscriptionId) ref.subscriptionId = segs[i + 1];
    else if (k === "resourcegroups" && !ref.resourceGroup) ref.resourceGroup = segs[i + 1];
    else if (k === "providers" && !ref.provider) {
      ref.provider = segs[i + 1];
      if (segs[i + 2]) ref.resourceType = segs[i + 2];
    }
  }
  const last = segs[segs.length - 1];
  if (last && segs.length >= 2 && !/^microsoft\./i.test(last) && segs[segs.length - 2]?.toLowerCase() !== "providers") {
    ref.resourceName = last;
  }
  return ref;
}

/** Accept only genuinely IP-shaped values, and strip Azure's occasional `ip:port`. */
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]{2,45}$/;
function coerceIp(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  let s = v.trim();
  if (!s) return undefined;
  // Bound the input before any pattern work — callerIpAddress is producer-supplied.
  if (s.length > 256) return undefined;
  // Multi-value forwarded chains ("1.2.3.4, 5.6.7.8") — take the client. This runs
  // BEFORE the port strip: Front Door/App Gateway emit "1.2.3.4:52341, 5.6.7.8", and
  // stripping the port first fails to match (the regex is anchored to end-of-string),
  // so the whole chain fell through and the event was stored with NO source IP.
  if (s.includes(",")) s = s.split(",")[0].trim();
  // callerIpAddress on some categories (Key Vault, Front Door) is "1.2.3.4:52341".
  const m = /^((?:\d{1,3}\.){3}\d{1,3}):\d{1,5}$/.exec(s);
  if (m) s = m[1];
  if (s.length > 45) return undefined;
  if (IPV4_RE.test(s)) return s.split(".").every((o) => Number(o) <= 255) ? s : undefined;
  if (s.includes(":") && IPV6_RE.test(s)) return s;
  return undefined;
}

function firstString(...vals: unknown[]): string | undefined {
  for (const v of vals) {
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return undefined;
}

function azureTimestamp(rec: Record<string, any>): Date {
  const raw = firstString(
    rec.time, rec.timeStamp, rec.TimeGenerated, rec.timestamp, rec.eventTime,
    rec.EventTime, rec.createdDateTime, rec.Time, rec.TimeStamp,
  );
  const t = raw ? Date.parse(raw) : NaN;
  return Number.isFinite(t) ? new Date(t) : new Date();
}

/**
 * Level from Azure's own severity, with result fields only as a fallback.
 *
 * The precedence matters: Azure Monitor records carry an explicit
 * `level` ("Critical"/"Error"/"Warning"/"Informational"/"Verbose"), and treating it
 * as a mere truthiness gate — deriving the level from resultType instead — is the
 * exact defect that was fixed in the Azure parser: a Critical Key-Vault delete with
 * resultType "Success" scored `info` and dropped out of the high lane, while a
 * benign Informational failure was inflated to warn.
 */
function azureLevel(rec: Record<string, any>): "error" | "warn" | "info" | "debug" {
  const lvl = String(firstString(rec.level, rec.Level, rec.severity, rec.Severity) ?? "").toLowerCase();
  if (lvl) {
    if (["critical", "error", "err", "fatal", "alert", "emergency", "high"].includes(lvl)) return "error";
    if (["warning", "warn", "medium"].includes(lvl)) return "warn";
    if (["verbose", "debug", "trace"].includes(lvl)) return "debug";
    if (["informational", "information", "info", "notice", "low"].includes(lvl)) return "info";
  }
  const result = String(
    firstString(rec.resultType, rec.ResultType, rec.properties?.result, rec.properties?.resultType, rec.resultDescription) ?? "",
  ).toLowerCase();
  if (/fail|denied|deny|error|unauthorized|forbidden/.test(result)) return "warn";
  // resultSignature is the HTTP status for the ARM/data-plane categories.
  const sig = Number(String(firstString(rec.resultSignature, rec.ResultSignature) ?? "").replace(/[^\d]/g, ""));
  if (Number.isFinite(sig) && sig >= 500) return "error";
  if (Number.isFinite(sig) && sig >= 400) return "warn";
  return "info";
}

function azureUser(rec: Record<string, any>): string | undefined {
  const claims = rec.identity?.claims;
  const claimUser = claims && typeof claims === "object"
    ? (claims.upn ?? (Object.entries(claims).find(([k]) => /\/upn$/i.test(k))?.[1] as string | undefined) ?? claims.name
        ?? (Object.entries(claims).find(([k]) => /\/(?:upn|name|email)$/i.test(k))?.[1] as string | undefined))
    : undefined;
  return firstString(
    rec.properties?.userPrincipalName,
    rec.properties?.initiatedBy?.user?.userPrincipalName,
    rec.properties?.initiatedBy?.app?.displayName,
    rec.identity?.authorization?.evidence?.principalId,
    typeof rec.identity === "string" ? rec.identity : undefined,
    claimUser,
    rec.caller,
    rec.Caller,
    rec.properties?.userDisplayName,
    rec.properties?.identity,
  );
}

function azureSourceIp(rec: Record<string, any>): string | undefined {
  return coerceIp(rec.callerIpAddress)
    ?? coerceIp(rec.CallerIPAddress)
    ?? coerceIp(rec.properties?.clientIpAddress)
    ?? coerceIp(rec.properties?.callerIpAddress)
    ?? coerceIp(rec.properties?.clientIp)
    ?? coerceIp(rec.properties?.ipAddress)
    ?? coerceIp(rec.properties?.initiatedBy?.user?.ipAddress)
    ?? coerceIp(rec.properties?.sourceIp)
    ?? coerceIp(rec.properties?.SourceIp);
}

/** One-line summary used when the compact JSON is too large to be the message. */
function composeAzureSummary(rec: Record<string, any>, ref: AzureResourceRef): string {
  const bits = [
    `azure ${firstString(rec.category, rec.Category) ?? "AzureMonitor"}`,
    firstString(rec.operationName, rec.OperationName, rec.properties?.activityDisplayName),
    firstString(rec.resultType, rec.ResultType, rec.properties?.result) ? `result=${firstString(rec.resultType, rec.ResultType, rec.properties?.result)}` : undefined,
    firstString(rec.properties?.msg, rec.properties?.message, rec.properties?.description),
    ref.resourceName ? `resource=${ref.resourceName}` : undefined,
    ref.resourceGroup ? `rg=${ref.resourceGroup}` : undefined,
  ].filter(Boolean) as string[];
  return bits.join(" ").replace(/\s+/g, " ").trim().slice(0, 4000);
}

/**
 * Map one Azure Monitor record to an IngestableLog.
 *
 * `message` is the record's own compact JSON on purpose: logGate feeds the message
 * to parseLogLine, whose JSON branch hands Azure-shaped objects to the platform's
 * `azure` parser — so a record delivered over Event Hub is normalized by the SAME
 * code, into the SAME fields, as one delivered over syslog or /api/logs/ingest.
 * The sourceIp and user computed here are the record's own: processIngestedLogs lets
 * them win their columns and the parser fill what they leave empty (receivedRowColumns,
 * Ingest D4); level/category are what the gate starts from. That is also what covers
 * the categories with no ARM envelope — AKS kube-audit inner payloads, custom
 * AppInsights streams.
 */
export function azureRecordToLog(
  rec: Record<string, any>,
  sourceToken: string,
): IngestableLog {
  const ref = parseAzureResourceId(rec.resourceId ?? rec.ResourceId ?? rec.resourceUri);
  let message: string;
  try {
    const json = JSON.stringify(rec);
    message = json.length <= MAX_JSON_MESSAGE_CHARS ? json : composeAzureSummary(rec, ref);
  } catch {
    // Circular / non-serializable (can't come off the wire, but a caller could pass one).
    message = composeAzureSummary(rec, ref);
  }
  if (!message) message = `azure ${firstString(rec.category, rec.Category) ?? "record"}`;

  return {
    timestamp: azureTimestamp(rec),
    // Short, low-cardinality vendor token. NEVER the ARM resource path (2.739.0).
    source: sourceToken,
    level: azureLevel(rec),
    category: firstString(rec.category, rec.Category) ?? "AzureMonitor",
    message,
    rawPayload: {
      ...rec,
      // processIngestedLogs has no first-class `hostname` on IngestableLog; it reads
      // `rawPayload.hostname` as the last fallback after the parser's own extraction.
      // The SHORT resource name goes here — the full ARM path stays in the record.
      hostname: ref.resourceName,
      azure: {
        subscriptionId: ref.subscriptionId,
        resourceGroup: ref.resourceGroup,
        provider: ref.provider,
        resourceType: ref.resourceType,
        resourceName: ref.resourceName,
        operationName: firstString(rec.operationName, rec.OperationName, rec.properties?.activityDisplayName),
        resultType: firstString(rec.resultType, rec.ResultType, rec.properties?.result),
        resultSignature: firstString(rec.resultSignature, rec.ResultSignature),
        tenantId: firstString(rec.tenantId, rec.TenantId),
        correlationId: firstString(rec.correlationId, rec.CorrelationId),
      },
    },
    sourceIp: azureSourceIp(rec),
    user: azureUser(rec),
  };
}

/**
 * Decode a payload into Azure Monitor records.
 *
 * Handles all three shapes that actually arrive:
 *   1. `{"records":[…]}`  — the Event Hub / blob envelope Azure Monitor emits.
 *   2. a bare JSON object or array — some diagnostic settings and custom producers.
 *   3. NDJSON — the append-blob layout, and Event Hub bodies from generic producers.
 *
 * A line that is not JSON is NOT discarded: it is returned as a raw text record so
 * it lands in the SIEM as a log rather than vanishing. Silently dropping data an
 * operator believes is being ingested is the failure mode this project refuses.
 */
export type AzureDecoded =
  | { kind: "record"; rec: Record<string, any> }
  | { kind: "raw"; text: string };

/**
 * Nesting budget for the envelope/array unwrap. Azure's real shape is at most
 * `{"records":[…]}` (depth 2), but the payload is producer-controlled — anyone with
 * send rights on the hub can post `[[[[…]]]]` or a self-similar `{"records":[{"records":…`.
 * An unbounded recursive unwrap on that overflows the call stack, and the resulting
 * RangeError escapes `decodeAzurePayload` — which in blob mode is called outside the
 * per-record try, so one hostile blob would fail its poll on every cycle forever.
 */
const MAX_DECODE_DEPTH = 32;

export function decodeAzurePayload(text: string): AzureDecoded[] {
  const s = text.trim();
  if (!s) return [];
  const out: AzureDecoded[] = [];

  const push = (v: any, depth: number) => {
    if (v == null) return;
    if (depth > MAX_DECODE_DEPTH) {
      // Keep the data rather than dropping it: stringify what is left and store it
      // as a raw line so the operator can still see (and alert on) the payload.
      let t: string;
      try { t = JSON.stringify(v); } catch { t = String(v); }
      out.push({ kind: "raw", text: t.slice(0, MAX_JSON_MESSAGE_CHARS) });
      return;
    }
    if (Array.isArray(v)) { for (const item of v) push(item, depth + 1); return; }
    if (typeof v === "object") {
      // The Azure Monitor envelope. `records` is always an array when present.
      if (Array.isArray((v as any).records)) { for (const r of (v as any).records) push(r, depth + 1); return; }
      out.push({ kind: "record", rec: v as Record<string, any> });
      return;
    }
    out.push({ kind: "raw", text: String(v) });
  };

  try {
    push(JSON.parse(s), 0);
    return out;
  } catch { /* not one JSON document — fall through to NDJSON */ }

  for (const line of s.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    try { push(JSON.parse(t), 0); }
    catch { out.push({ kind: "raw", text: t }); }
  }
  return out;
}

function recordsToLogs(
  records: AzureDecoded[],
  sourceToken: string,
): IngestableLog[] {
  const logs: IngestableLog[] = [];
  for (const item of records) {
    try {
      // The raw/record distinction is carried by an OUT-OF-BAND wrapper, never by a
      // key on the parsed object. An earlier shape tagged raw lines with an in-band
      // `__raw` property, which any producer with send rights on the hub could set:
      // posting {"__raw":"<forged line>"} made the module discard the real record and
      // ingest attacker-chosen text as an unstructured event.
      if (item.kind === "raw") {
        logs.push({
          timestamp: new Date(),
          source: sourceToken,
          level: "info",
          category: "AzureRaw",
          message: item.text.slice(0, MAX_JSON_MESSAGE_CHARS),
          rawPayload: { raw: item.text },
        });
        continue;
      }
      logs.push(azureRecordToLog(item.rec, sourceToken));
    } catch (err: any) {
      // A single hostile/odd record must never abort the surrounding batch —
      // that would wedge an Event Hub partition or a blob offset forever.
      log.warn(`[azure] record mapping failed, skipping one record: ${scrubError(err)}`);
    }
  }
  return logs;
}

// ── Ingest hand-off ───────────────────────────────────────────────────────────

/**
 * Push one chunk into the pipeline and report WHY anything was not stored.
 *
 * This exists because `processIngestedLogs().dropped` conflates two outcomes that
 * demand OPPOSITE cursor decisions, and getting that wrong is not a cosmetic bug —
 * it permanently wedges ingestion:
 *
 *   • **policy-filtered** — logGate returned `action:'drop'` (noise-pattern,
 *     tenant drop rule, low security score, dedup window, per-source rate limit).
 *     The event was consumed and DELIBERATELY discarded. It will be discarded
 *     identically on every future delivery, forever.
 *   • **writer-shed** — the gate said store, but batchLogWriter's lane was full and
 *     the durable spool was off/full, so the row was lost. This is transient
 *     backpressure and the cursor MUST be held so the event is re-delivered.
 *
 * Treating the first case as backpressure (which is what a bare `dropped > 0` test
 * does) is catastrophic here, because unlike a time-window poller this module holds
 * *positional* cursors: a Kafka offset and a per-blob byte offset. Azure Monitor
 * archives are dominated by low-score/duplicate records, so essentially every batch
 * contains at least one gate drop — the offset would never resolve, kafkajs would
 * re-fetch the identical window forever, and the ACCEPTED events in it would be
 * re-inserted on every pass. That is a permanent ingest stall plus an unbounded
 * duplicate storm, presented to the operator as a healthy, running collector.
 *
 * batchLogWriter.getStats().totalDropped is incremented ONLY on a real capacity
 * drop (enqueue() with no spool, or a flush overflow that could not spill), so the
 * delta across the call is a sound writer-shed signal. It is a process-wide counter
 * shared with the other ingest surfaces, so a concurrent syslog/HEC shed can be
 * misattributed to us — that direction is safe (we hold and re-read, producing
 * duplicates), and the reverse can never happen: if OUR rows were shed the counter
 * definitely moved. Clamping to `r.dropped` keeps another surface's burst from
 * inflating our shed count past the events we actually submitted.
 */
async function ingestChunk(
  logs: IngestableLog[],
  tenantId: string,
  ingestSource: string,
): Promise<{ accepted: number; filtered: number; shed: number }> {
  if (logs.length === 0) return { accepted: 0, filtered: 0, shed: 0 };
  const before = batchLogWriter.getStats().totalDropped;
  const r = await processIngestedLogs(logs, tenantId, randomUUID(), ingestSource);
  const after = batchLogWriter.getStats().totalDropped;
  const shed = Math.max(0, Math.min(r.dropped, after - before));
  return { accepted: r.accepted, filtered: r.dropped - shed, shed };
}

// ── Mode A: Event Hub over the Kafka endpoint ─────────────────────────────────

interface EventHubRuntime {
  consumer: Consumer;
  /** Set before disconnect so the CRASH handler does not schedule a restart into a stopped engine. */
  stopping: boolean;
  restartTimer?: NodeJS.Timeout;
}

const _consumers = new Map<string, EventHubRuntime>();
const _blobTimers = new Map<string, NodeJS.Timeout>();
const _failureCounts = new Map<string, number>();
const _inFlight = new Set<string>();
/** True between startAzureCollectors() and stopAzureCollectors() — gates SCHEDULING. */
let _running = false;
/**
 * True only while a graceful shutdown is draining. Kept separate from `_running`
 * because the two answer different questions and conflating them produced a false
 * success: pollAzureBlobCollector's per-blob loop used to break on `!_running`, so a
 * manual `POST /api/azure-collectors/:id/poll` issued while the background engine was
 * not started (the routes registered but startAzureCollectors() not yet wired in, or
 * simply not reached yet at boot) skipped EVERY blob and returned
 * `{ok:true, ingested:0, "Read 0 blob(s)"}` — telling the operator the container was
 * empty when it had never been looked at. An operator-requested poll must run on its
 * own merits; only an actual shutdown may cut it short.
 */
let _shuttingDown = false;

function backoffFor(id: string): number {
  const failures = (_failureCounts.get(id) ?? 0) + 1;
  _failureCounts.set(id, failures);
  return Math.min(15_000 * Math.pow(2, failures - 1), MAX_BACKOFF_MS);
}

async function startEventHubConsumer(c: AzureCollector): Promise<void> {
  const parsed = parseEventHubConnectionString(c.connectionString);
  if (!parsed) throw new Error("Event Hub connection string is missing or malformed");
  const host = eventHubBrokerHost(c.namespace) ?? parsed.host;
  if (!host) throw new Error("Event Hubs namespace failed host validation");
  if (host !== parsed.host) {
    throw new Error(`namespace ${host} does not match the connection string Endpoint ${parsed.host}`);
  }
  const topic = c.eventHubName || parsed.entityPath || "";
  if (!EVENTHUB_NAME_RE.test(topic)) throw new Error("eventHubName (Kafka topic) is missing or invalid");
  const groupId = c.consumerGroup || "$Default";
  if (!CONSUMER_GROUP_RE.test(groupId)) throw new Error("consumerGroup is invalid");

  const kafka = new Kafka({
    clientId: `exsiem-azure-${c.id}`,
    brokers: [`${host}:9093`],
    ssl: true,
    // Event Hubs' Kafka surface: literal "$ConnectionString" as the username, the
    // ENTIRE connection string as the password. Not a placeholder — that string is
    // the protocol.
    sasl: { mechanism: "plain", username: "$ConnectionString", password: String(c.connectionString) },
    logLevel: logLevel.WARN,
    // Event Hubs' broker is slower to complete the SASL handshake than a local
    // Kafka; the kafkajs defaults (1s connect / 1s auth) time out against it.
    connectionTimeout: 20_000,
    authenticationTimeout: 20_000,
    requestTimeout: 60_000,
    retry: { initialRetryTime: 500, maxRetryTime: 60_000, retries: 10 },
  });

  const consumer = kafka.consumer({
    groupId,
    sessionTimeout: 30_000,
    heartbeatInterval: 3_000,
    // Event Hubs caps a fetch response at 1 MB per partition; asking for more is
    // rejected outright rather than clamped.
    maxBytesPerPartition: 1_048_576,
    // Event Hubs does not create hubs on demand — an auto-create attempt is an error,
    // and leaving this on turns a typo'd hub name into a confusing broker error
    // instead of "topic not found".
    allowAutoTopicCreation: false,
    // NOTE on compression: kafkajs decompresses gzip natively, which covers Azure
    // Monitor's own diagnostic-settings producer and the default for most clients.
    // A third-party producer writing snappy/lz4/zstd to the same hub would make
    // kafkajs throw "unsupported compression codec" — that surfaces as a CRASH with
    // the codec named in last_error and an exponential-backoff restart, NOT as
    // silently skipped events. Adding a codec would need a new dependency, which
    // this project does not take (see the module header).
    retry: { initialRetryTime: 500, maxRetryTime: 60_000, retries: 10 },
  });

  const runtime: EventHubRuntime = { consumer, stopping: false };
  _consumers.set(c.id, runtime);

  consumer.on(consumer.events.CRASH, (event: any) => {
    const msg = scrubError(event?.payload?.error ?? "consumer crashed");
    setLastError(c.id, msg).catch(() => {});
    if (runtime.stopping || !_running) return;
    // restart:true means kafkajs is restarting itself; only take over when it isn't.
    if (event?.payload?.restart) {
      log.warn(`[azure] Event Hub consumer ${c.name} crashed, kafkajs is retrying: ${msg}`);
      return;
    }
    const delay = backoffFor(c.id);
    log.warn(`[azure] Event Hub consumer ${c.name} crashed unrecoverably — restarting in ${Math.round(delay / 1000)}s: ${msg}`);
    runtime.restartTimer = setTimeout(() => {
      if (!_running) return;
      stopOne(c.id)
        .then(() => loadAzureCollectorById(c.id))
        .then((fresh) => {
          if (fresh?.enabled && _running) return startOne(fresh);
        })
        .catch((e: any) => log.warn(`[azure] restart of ${c.name} failed: ${scrubError(e)}`));
    }, delay);
    if (runtime.restartTimer.unref) runtime.restartTimer.unref();
  });

  await consumer.connect();
  // fromBeginning:false — the authoritative cursor is the BROKER-side consumer-group
  // offset, which Event Hubs persists, so a restart resumes exactly where this group
  // left off. Replaying from the retention head on every restart would re-ingest up
  // to 7 days of events as duplicates.
  await consumer.subscribe({ topic, fromBeginning: false });

  await consumer.run({
    autoCommit: true,
    autoCommitInterval: 5_000,
    // Manual offset resolution: an offset is resolved ONLY after the events it covers
    // have been accepted by the pipeline, so an ingest shed or a crash mid-batch
    // re-delivers rather than skipping. At-least-once, never at-most-once.
    eachBatchAutoResolve: false,
    partitionsConsumedConcurrently: 2,
    eachBatch: async ({ batch, resolveOffset, heartbeat, commitOffsetsIfNecessary, isRunning, isStale, pause }) => {
      // Groups keep the message→offset relationship intact while still letting us cut
      // the hand-off to processIngestedLogs at MAX_LOGS_PER_FLUSH: one Event Hub
      // message can carry hundreds of records via the {"records":[…]} envelope.
      let group: Array<{ offset: string; logs: IngestableLog[] }> = [];
      let pendingCount = 0;
      let backpressured = false;

      const flush = async (): Promise<boolean> => {
        const entries = group;
        group = [];
        pendingCount = 0;
        if (entries.length === 0) return true;

        // Two independent constraints have to hold at once:
        //  - the hand-off to processIngestedLogs is capped at MAX_LOGS_PER_FLUSH, and a
        //    SINGLE message can blow past that on its own (a {"records":[…]} envelope
        //    routinely carries hundreds), so the cap is applied across message
        //    boundaries rather than per message;
        //  - an offset may only be resolved once EVERY log that message produced has
        //    been accepted, otherwise a message straddling a chunk boundary would be
        //    marked consumed while its tail was still shed.
        let buf: IngestableLog[] = [];
        let unresolved: string[] = [];

        const send = async (): Promise<boolean> => {
          if (buf.length === 0) return true;
          const chunk = buf;
          buf = [];
          const result = await ingestChunk(chunk, c.tenantId, "azure_eventhub");
          bumpEvents(c.id, result.accepted);
          if (result.shed > 0) {
            // Real backpressure. Do NOT resolve — leaving the offsets unresolved means
            // kafkajs re-fetches from the last resolved offset, so the shed events are
            // re-delivered instead of silently lost. Duplicates on re-delivery are
            // always preferable to losing a real security event.
            log.warn(
              `[azure] ${c.name}: ${result.shed}/${chunk.length} events shed by ingest backpressure — `
              + `holding Kafka offsets for re-delivery (no data loss)`,
            );
            return false;
          }
          if (result.filtered > 0) {
            // The gate deliberately discarded these (noise/dedup/low-score/rate/tenant
            // rule). They were consumed, not lost, and re-delivering them would produce
            // the identical verdict — so the offset MUST advance. Holding here would
            // wedge the partition permanently; debug, not warn, because this is the
            // normal steady state for Azure Monitor traffic.
            log.debug(
              `[azure] ${c.name}: ${result.filtered}/${chunk.length} events filtered by the log gate `
              + `(policy drop, not backpressure) — offsets advance`,
            );
          }
          return true;
        };

        for (const entry of entries) {
          for (const l of entry.logs) {
            buf.push(l);
            if (buf.length >= MAX_LOGS_PER_FLUSH) {
              if (!(await send())) return false;
              await heartbeat();
            }
          }
          unresolved.push(entry.offset);
          // Everything up to and including this message is durably accepted only when
          // the buffer has drained; otherwise its tail is still pending.
          if (buf.length === 0) {
            for (const o of unresolved) resolveOffset(o);
            unresolved = [];
          }
        }
        if (!(await send())) return false;
        for (const o of unresolved) resolveOffset(o);
        await commitOffsetsIfNecessary();
        return true;
      };

      for (const message of batch.messages) {
        if (!isRunning() || isStale() || runtime.stopping) break;
        let logs: IngestableLog[] = [];
        try {
          const text = message.value ? message.value.toString("utf8") : "";
          logs = recordsToLogs(decodeAzurePayload(text), "azure_eventhub");
        } catch (err: any) {
          // A poison message must not wedge the partition forever. Resolving its
          // offset after a decode failure is a deliberate, LOUD skip — the warn line
          // names the partition+offset so the operator can pull the raw message from
          // Event Hubs — not a silent drop.
          log.warn(
            `[azure] ${c.name}: undecodable message at ${batch.topic}[${batch.partition}]@${message.offset}, `
            + `skipping it to keep the partition moving: ${scrubError(err)}`,
          );
          resolveOffset(message.offset);
          continue;
        }
        group.push({ offset: message.offset, logs });
        pendingCount += logs.length;
        if (pendingCount >= MAX_LOGS_PER_FLUSH) {
          if (!(await flush())) { backpressured = true; break; }
          await heartbeat();
        }
      }

      if (!backpressured) {
        if (!(await flush())) backpressured = true;
      }

      if (backpressured) {
        // Pause this topic-partition so we stop pulling while the writer is saturated,
        // and resume on a timer. Without the pause kafkajs would immediately re-fetch
        // the same unresolved window and spin against the same backpressure.
        const resume = pause();
        const t = setTimeout(() => { try { resume(); } catch { /* consumer already gone */ } }, 5_000);
        if (t.unref) t.unref();
      }
    },
  });

  _failureCounts.delete(c.id);
  await setLastError(c.id, null);
  log.info(`[azure] Event Hub consumer started`, { collector: c.name, host, topic, groupId, tenantId: c.tenantId });
}

// ── Mode B: Azure Monitor diagnostic logs from a Storage blob container ────────

/** Per-blob watermark. `offset` is a BYTE offset — the blobs are appended to, not rewritten. */
interface BlobWatermark {
  offset: number;
  etag: string;
  lastModified: string;
  seenAt: string;
}
interface BlobCursorState {
  v: 1;
  blobs: Record<string, BlobWatermark>;
}

/**
 * The watermark map is keyed by BLOB NAME, which is attacker-/operator-supplied text
 * from the container listing — so it must never be a normal `{}`. Two concrete
 * failures on a prototype-bearing object, both silent:
 *   • a blob named `toString` (or `constructor`, `valueOf`, …) makes the
 *     `state.blobs[name]` lookup return an inherited FUNCTION, which reads as "already
 *     watermarked at offset undefined" — the candidate filter's `contentLength >
 *     known.offset` is then NaN-false and that blob is never ingested at all;
 *   • a blob named `__proto__` turns `state.blobs[name] = watermark` into a
 *     setPrototypeOf call, so the watermark is not stored (and vanishes from
 *     JSON.stringify), re-reading that blob from byte 0 on every poll forever.
 * A null-prototype map has neither behavior.
 */
function emptyBlobMap(): Record<string, BlobWatermark> {
  return Object.create(null) as Record<string, BlobWatermark>;
}

function parseBlobCursor(raw: string | null): BlobCursorState {
  if (!raw) return { v: 1, blobs: emptyBlobMap() };
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && parsed.blobs && typeof parsed.blobs === "object") {
      // Coerce every field rather than trusting the round-tripped JSON. A watermark
      // whose `offset` came back as a string/null/NaN (a hand-edited column, a
      // truncated TEXT write, an older build's shape) propagates straight into
      // `x-ms-range: bytes=NaN-NaN`, which Azure answers with 400 — and the per-blob
      // catch in pollAzureBlobCollector then retries that same blob on every poll,
      // forever, while the operator sees only a repeating warn line.
      const clean = emptyBlobMap();
      for (const [name, w] of Object.entries(parsed.blobs as Record<string, any>)) {
        if (!name || !w || typeof w !== "object") continue;
        const offset = Number((w as any).offset);
        if (!Number.isFinite(offset) || offset < 0) continue;
        clean[name] = {
          offset: Math.floor(offset),
          etag: typeof (w as any).etag === "string" ? (w as any).etag : "",
          lastModified: typeof (w as any).lastModified === "string" ? (w as any).lastModified : "",
          seenAt: typeof (w as any).seenAt === "string" ? (w as any).seenAt : new Date().toISOString(),
        };
      }
      return { v: 1, blobs: clean };
    }
  } catch { /* fall through */ }
  // Do not fail silently: a corrupted cursor means the next poll re-reads blobs from
  // byte 0 (duplicates), which the operator needs to know about.
  log.warn("[azure] blob cursor was unreadable — restarting watermarks from the start of each in-window blob");
  return { v: 1, blobs: emptyBlobMap() };
}

/**
 * Bound the serialized cursor. The archive layout creates one blob per resource per
 * hour forever, so an unpruned map grows without limit and eventually makes every
 * poll round-trip a multi-megabyte TEXT column.
 */
function pruneBlobCursor(state: BlobCursorState): BlobCursorState {
  const entries = Object.entries(state.blobs);
  if (entries.length <= MAX_TRACKED_BLOBS) return state;
  entries.sort((a, b) => Date.parse(b[1].seenAt ?? "") - Date.parse(a[1].seenAt ?? ""));
  const kept = emptyBlobMap();
  for (const [name, w] of entries.slice(0, MAX_TRACKED_BLOBS)) kept[name] = w;
  return { v: 1, blobs: kept };
}

interface BlobListEntry {
  name: string;
  contentLength: number;
  etag: string;
  lastModified: string;
}

function xmlDecode(s: string): string {
  return s.replace(/&(?:amp|lt|gt|quot|apos|#(\d+)|#x([0-9a-fA-F]+));/g, (m, dec, hex) => {
    // String.fromCodePoint THROWS RangeError on anything outside 0..0x10FFFF (and on
    // a surrogate half), so an entity like `&#99999999;` in a blob name would abort
    // parseBlobListXml, which aborts listContainerBlobs, which fails the ENTIRE poll —
    // one malformed name would stop every blob in the container from being ingested.
    // Leave an out-of-range entity as literal text instead.
    const cp = dec ? Number(dec) : hex ? parseInt(hex, 16) : NaN;
    if (Number.isFinite(cp)) {
      return cp >= 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCodePoint(cp) : m;
    }
    return { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'" }[m] ?? m;
  });
}

/**
 * Minimal List-Blobs XML reader.
 *
 * A full XML parser is not a dependency this project will take on (see the header),
 * and it is not needed: the List Blobs response is a fixed, flat shape emitted by
 * one server. We read only <Name>, <Content-Length>, <Etag> and <Last-Modified>
 * inside each <Blob> element, plus <NextMarker>. Anything unrecognized is ignored
 * rather than guessed at.
 */
export function parseBlobListXml(xml: string): { blobs: BlobListEntry[]; nextMarker: string | null } {
  const blobs: BlobListEntry[] = [];
  const blobRe = /<Blob>([\s\S]*?)<\/Blob>/g;
  let m: RegExpExecArray | null;
  while ((m = blobRe.exec(xml)) !== null) {
    const body = m[1];
    const name = /<Name>([\s\S]*?)<\/Name>/.exec(body)?.[1];
    if (!name) continue;
    const len = Number(/<Content-Length>([\s\S]*?)<\/Content-Length>/.exec(body)?.[1] ?? "0");
    // Azure spells it <Etag> in List Blobs but <ETag> elsewhere; accept both.
    const etag = /<E[Tt]ag>([\s\S]*?)<\/E[Tt]ag>/.exec(body)?.[1] ?? "";
    const lastModified = /<Last-Modified>([\s\S]*?)<\/Last-Modified>/.exec(body)?.[1] ?? "";
    blobs.push({
      name: xmlDecode(name),
      contentLength: Number.isFinite(len) ? len : 0,
      etag: xmlDecode(etag),
      lastModified: xmlDecode(lastModified),
    });
  }
  const marker = /<NextMarker>([\s\S]*?)<\/NextMarker>/.exec(xml)?.[1];
  return { blobs, nextMarker: marker && marker.trim() ? xmlDecode(marker.trim()) : null };
}

/**
 * Azure Storage **Shared Key** authorization.
 *
 * StringToSign is positional and unforgiving — one wrong blank line yields a 403
 * with no diagnostic, which is why this is spelled out rather than compressed:
 *
 *   VERB\n Content-Encoding\n Content-Language\n Content-Length\n Content-MD5\n
 *   Content-Type\n Date\n If-Modified-Since\n If-Match\n If-None-Match\n
 *   If-Unmodified-Since\n Range\n CanonicalizedHeaders CanonicalizedResource
 *
 * Three traps encoded below:
 *  1. Content-Length is the EMPTY STRING for a request with no body (API 2015-02-21+),
 *     not "0" — sending "0" fails to authorize.
 *  2. We send the range as `x-ms-range`, so the positional `Range` line stays EMPTY
 *     and the range participates via CanonicalizedHeaders instead. Signing it in both
 *     places (or in neither) is a 403.
 *  3. CanonicalizedResource uses the DECODED path and the query values decoded, with
 *     keys lowercased and sorted — signing the percent-encoded form does not match.
 */
export function buildSharedKeyAuth(opts: {
  method: string;
  accountName: string;
  accountKey: string;
  /** Decoded resource path WITHOUT the account, e.g. `/insights-logs/foo/PT1H.json`. */
  resourcePath: string;
  query: Record<string, string>;
  /** x-ms-* headers only; they are the sole contributors to CanonicalizedHeaders. */
  xmsHeaders: Record<string, string>;
}): string {
  const { method, accountName, accountKey, resourcePath, query, xmsHeaders } = opts;

  const canonicalHeaders = Object.entries(xmsHeaders)
    .map(([k, v]) => [k.toLowerCase().trim(), String(v).replace(/\r?\n/g, " ").trim()] as [string, string])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([k, v]) => `${k}:${v}\n`)
    .join("");

  const canonicalQuery = Object.keys(query)
    .map((k) => k.toLowerCase())
    .sort()
    .map((k) => {
      const key = Object.keys(query).find((q) => q.toLowerCase() === k)!;
      return `\n${k}:${query[key]}`;
    })
    .join("");

  const canonicalResource = `/${accountName}${resourcePath}${canonicalQuery}`;

  const stringToSign = [
    method.toUpperCase(),
    "", // Content-Encoding
    "", // Content-Language
    "", // Content-Length — EMPTY for a bodyless request, never "0"
    "", // Content-MD5
    "", // Content-Type
    "", // Date — we use x-ms-date instead
    "", // If-Modified-Since
    "", // If-Match
    "", // If-None-Match
    "", // If-Unmodified-Since
    "", // Range — empty; the range travels as x-ms-range in CanonicalizedHeaders
    canonicalHeaders + canonicalResource,
  ].join("\n");

  const signature = createHmac("sha256", Buffer.from(accountKey, "base64"))
    .update(stringToSign, "utf8")
    .digest("base64");
  return `SharedKey ${accountName}:${signature}`;
}

interface BlobAuthContext {
  host: string;
  accountName: string;
  container: string;
  sasToken: string | null;
  accountKey: string | null;
}

function blobAuthContext(cfg: {
  storageAccount?: string | null;
  container?: string | null;
  sasToken?: string | null;
  accountKey?: string | null;
}): BlobAuthContext {
  const host = blobServiceHost(cfg.storageAccount);
  const accountName = storageAccountName(cfg.storageAccount);
  if (!host || !accountName) throw new Error("storageAccount failed host validation (expected <account>.blob.core.windows.net)");
  const container = String(cfg.container ?? "");
  if (!CONTAINER_RE.test(container)) throw new Error("container is not a valid Azure blob container name");
  if (!cfg.sasToken && !cfg.accountKey) throw new Error("blob mode requires a sasToken or an accountKey");
  return { host, accountName, container, sasToken: cfg.sasToken ?? null, accountKey: cfg.accountKey ?? null };
}

/**
 * One authenticated Storage REST GET.
 *
 * SAS is preferred when present: it is a bearer credential in the query string, so
 * there is nothing to sign and the request cannot be broken by a canonicalization
 * mistake. Shared Key is the fallback for operators who cannot mint a SAS.
 */
async function storageGet(
  ctx: BlobAuthContext,
  resourcePath: string,
  query: Record<string, string>,
  extraXms: Record<string, string> = {},
  timeoutMs = 30_000,
): Promise<Response> {
  const xms: Record<string, string> = {
    "x-ms-date": new Date().toUTCString(),
    "x-ms-version": STORAGE_API_VERSION,
    ...extraXms,
  };
  const headers: Record<string, string> = { ...xms };

  const search = new URLSearchParams(query);
  if (ctx.sasToken) {
    // A SAS may be stored with or without its leading '?'; both are common in the portal.
    for (const [k, v] of new URLSearchParams(String(ctx.sasToken).replace(/^\?/, ""))) search.append(k, v);
  } else if (ctx.accountKey) {
    headers.Authorization = buildSharedKeyAuth({
      method: "GET",
      accountName: ctx.accountName,
      accountKey: ctx.accountKey,
      resourcePath,
      query,
      xmsHeaders: xms,
    });
  }

  // Percent-encode each path segment (blob names contain '=' and ':' from the
  // `resourceId=/SUBSCRIPTIONS/…` layout) while leaving the separators intact.
  const encodedPath = resourcePath.split("/").map((seg) => encodeURIComponent(seg)).join("/");
  const url = `https://${ctx.host}${encodedPath}?${search.toString()}`;

  // Defence in depth: the host allowlist above already pins this to a Microsoft
  // blob endpoint, and guardedFetch additionally pins the socket to the resolved
  // public IP and refuses redirects.
  return await guardedFetch(url, { method: "GET", headers, signal: AbortSignal.timeout(timeoutMs) });
}

async function listContainerBlobs(ctx: BlobAuthContext, prefix: string | null): Promise<BlobListEntry[]> {
  const out: BlobListEntry[] = [];
  let marker: string | null = null;
  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    const query: Record<string, string> = {
      restype: "container",
      comp: "list",
      maxresults: "1000",
    };
    if (prefix) query.prefix = prefix;
    if (marker) query.marker = marker;

    const res = await storageGet(ctx, `/${ctx.container}`, query);
    if (!res.ok) {
      const body = (await res.text().catch(() => "")).slice(0, 400);
      throw new Error(`List Blobs failed: HTTP ${res.status} ${res.statusText} ${body}`);
    }
    const xml = await res.text();
    const parsed = parseBlobListXml(xml);
    out.push(...parsed.blobs);
    marker = parsed.nextMarker;
    if (!marker) break;
    if (page === MAX_LIST_PAGES - 1) {
      log.warn(
        `[azure] container ${ctx.container} has more than ${MAX_LIST_PAGES * 1000} blobs under the configured prefix — `
        + `truncating this listing. Narrow blobPrefix (e.g. insights-logs-<category>/) so no blob is starved.`,
      );
    }
  }
  return out;
}

/**
 * Read the un-ingested tail of one blob and push it through the pipeline.
 *
 * Returns the new watermark, or null when nothing was consumed. The offset advances
 * ONLY over bytes whose records were accepted — a backpressure shed holds the offset
 * so the same tail is re-read next cycle.
 */
async function ingestBlobTail(
  c: AzureCollector,
  ctx: BlobAuthContext,
  entry: BlobListEntry,
  prev: BlobWatermark | undefined,
): Promise<{ watermark: BlobWatermark; ingested: number } | null> {
  let start = prev?.offset ?? 0;

  // A blob whose ETag changed AND whose length shrank was replaced, not appended to
  // (a re-uploaded archive, or a container reused for a different export). Resuming
  // at the old byte offset would skip the head of the new content, so restart at 0.
  if (prev && prev.etag && entry.etag && prev.etag !== entry.etag && entry.contentLength < prev.offset) {
    log.warn(`[azure] blob ${entry.name} shrank and changed ETag — re-reading from byte 0 (was at ${prev.offset})`);
    start = 0;
  }
  if (entry.contentLength <= start) return null;

  const end = Math.min(entry.contentLength, start + MAX_BYTES_PER_BLOB_READ) - 1;
  const res = await storageGet(
    ctx,
    `/${ctx.container}/${entry.name}`,
    {},
    { "x-ms-range": `bytes=${start}-${end}` },
    60_000,
  );
  if (!res.ok) {
    const body = (await res.text().catch(() => "")).slice(0, 300);
    throw new Error(`Get Blob ${entry.name} failed: HTTP ${res.status} ${res.statusText} ${body}`);
  }

  // The whole watermark scheme assumes the body we just received starts at exactly
  // `start`. If the service (or an interposed proxy/CDN) ignores x-ms-range and
  // answers 200 with the WHOLE blob, the bytes are silently misattributed: we would
  // store the blob's head again and then advance the watermark to `start + wholeLen`,
  // skipping everything past it. That is simultaneous duplication AND permanent loss,
  // and it is invisible — so verify the framing instead of assuming it.
  if (start > 0) {
    if (res.status !== 206) {
      throw new Error(
        `Get Blob ${entry.name}: asked for bytes ${start}-${end} but the service answered HTTP ${res.status} `
        + `(expected 206 Partial Content) — refusing to attribute a full-blob body to byte ${start}`,
      );
    }
    // `Content-Range: bytes <first>-<last>/<total>` — the first byte MUST be our start.
    const cr = res.headers.get("content-range") ?? "";
    const m = /bytes\s+(\d+)-(\d+)\//i.exec(cr);
    if (!m) throw new Error(`Get Blob ${entry.name}: 206 without a parseable Content-Range ("${cr.slice(0, 80)}")`);
    if (Number(m[1]) !== start) {
      throw new Error(`Get Blob ${entry.name}: Content-Range starts at ${m[1]}, expected ${start} — offset would desynchronize`);
    }
  }

  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length === 0) return null;

  // Work in BYTES, not characters. The watermark is a byte offset into the blob and
  // the content is UTF-8, so advancing by string length would desynchronize on any
  // non-ASCII record (Azure resource names and user principals routinely are).
  const lastNewline = buf.lastIndexOf(0x0a);
  // Derived from the bytes ACTUALLY received, not from the range we requested: a
  // short read (connection reset mid-body, a proxy truncating) would otherwise look
  // like "we hold the blob's final byte" and let the settled-blob branch below treat
  // a half-written record as a complete one.
  const isLastChunk = start + buf.length >= entry.contentLength;
  const settled = entry.lastModified
    ? Date.now() - Date.parse(entry.lastModified) > BLOB_SETTLED_MS
    : false;

  let consumableBytes: number;
  if (lastNewline >= 0) {
    consumableBytes = lastNewline + 1;
  } else if (isLastChunk && settled) {
    // A closed blob whose final record has no trailing newline. Without this the
    // last record of every hour's PT1H.json would never be ingested.
    consumableBytes = buf.length;
  } else {
    // Still being appended to and no complete line yet — wait for the writer.
    return null;
  }

  // A settled final chunk may hold one more complete record after the last newline.
  let text = buf.subarray(0, consumableBytes).toString("utf8");
  if (isLastChunk && settled && consumableBytes < buf.length) {
    const tail = buf.subarray(consumableBytes).toString("utf8").trim();
    if (tail) {
      try { JSON.parse(tail); text += tail; consumableBytes = buf.length; }
      catch { /* genuinely partial — leave it for the next poll */ }
    }
  }

  const logs = recordsToLogs(decodeAzurePayload(text), "azure_monitor");
  let ingested = 0;
  let filtered = 0;
  let acceptedBytes = 0;
  for (let i = 0; i < logs.length; i += MAX_LOGS_PER_FLUSH) {
    const chunk = logs.slice(i, i + MAX_LOGS_PER_FLUSH);
    const result = await ingestChunk(chunk, c.tenantId, "azure_blob");
    ingested += result.accepted;
    filtered += result.filtered;
    if (result.shed > 0) {
      // Hold the offset at the last fully-accepted position. Re-reading the tail next
      // cycle re-delivers some already-stored events; losing them does not come back.
      // NOTE this tests `shed`, not the raw dropped count: a gate policy drop is a
      // permanent, deterministic verdict, so holding the byte offset for one would
      // re-read the same tail on EVERY poll forever — the blob would never advance
      // and its accepted records would be re-inserted each cycle (see ingestChunk).
      log.warn(
        `[azure] ${c.name}: ${result.shed} events shed by ingest backpressure while reading ${entry.name} — `
        + `holding the blob offset for re-read (no data loss)`,
      );
      acceptedBytes = 0; // conservative: re-read the whole chunk window next cycle
      break;
    }
    acceptedBytes = consumableBytes;
  }
  if (logs.length === 0) acceptedBytes = consumableBytes; // whitespace-only tail
  if (filtered > 0) {
    log.debug(`[azure] ${c.name}: ${filtered} record(s) in ${entry.name} filtered by the log gate — offset advances`);
  }

  if (acceptedBytes === 0) return null;

  return {
    watermark: {
      offset: start + acceptedBytes,
      etag: entry.etag,
      lastModified: entry.lastModified,
      seenAt: new Date().toISOString(),
    },
    ingested,
  };
}

export interface AzureBlobPollResult {
  ingested: number;
  blobsRead: number;
  /** Blobs that passed the watermark filter and were attempted this poll. */
  candidates: number;
  /**
   * Blobs whose read threw — a 403 from a SAS without read permission, a lease, a
   * blob deleted mid-poll, a transient 5xx. Their watermarks did NOT advance, so
   * they are retried; but the count has to reach the caller, because a poll where
   * EVERY blob 403'd otherwise looks byte-for-byte identical to a poll of an empty
   * container ("read 0 blobs, ingested 0 events") and used to also clear last_error.
   */
  failures: number;
  /** First failure, already scrubbed of credentials — surfaced to the operator verbatim. */
  firstError: string | null;
  /** True when a graceful shutdown cut the poll short before every candidate was seen. */
  aborted: boolean;
}

/** One blob-mode poll: list → read tails → advance watermarks. Exported for the manual-poll route. */
export async function pollAzureBlobCollector(c: AzureCollector): Promise<AzureBlobPollResult> {
  const ctx = blobAuthContext(c);
  // The host allowlist already restricts this to a Microsoft blob endpoint; this
  // resolves it and re-checks every returned address, so a hijacked/poisoned DNS
  // answer pointing the storage host at an internal address is rejected before we
  // connect (guardedFetch then pins the socket to the checked IP).
  if (!(await isPublicFetchUrlSafe(`https://${ctx.host}/`))) {
    throw new Error(`storage host ${ctx.host} rejected by SSRF guard (resolves to a private/reserved address)`);
  }

  const state = parseBlobCursor(c.lastCursor);
  const all = await listContainerBlobs(ctx, c.blobPrefix);
  const cutoff = Date.now() - BLOB_LOOKBACK_MS;

  const candidates = all
    .filter((b) => {
      if (b.contentLength <= 0) return false;
      const lm = b.lastModified ? Date.parse(b.lastModified) : NaN;
      const known = state.blobs[b.name];
      // Always follow a blob we already have a watermark for, even if it has aged out
      // of the lookback window — otherwise its final appended records are stranded.
      if (known) return b.contentLength > known.offset;
      return !Number.isFinite(lm) || lm >= cutoff;
    })
    // Oldest first, so a backlog is ingested in chronological order.
    .sort((a, b) => Date.parse(a.lastModified || "0") - Date.parse(b.lastModified || "0"))
    .slice(0, MAX_BLOBS_PER_POLL);

  let ingested = 0;
  let blobsRead = 0;
  let failures = 0;
  let firstError: string | null = null;
  let aborted = false;
  for (const entry of candidates) {
    // Cooperate with a graceful shutdown ONLY. Gating this on the engine's running
    // flag silently zeroed every operator-triggered poll whenever the background
    // engine was not up (see _shuttingDown) — a poll that examined nothing reported
    // itself as a successful poll that found nothing.
    if (_shuttingDown) { aborted = true; break; }
    try {
      const res = await ingestBlobTail(c, ctx, entry, state.blobs[entry.name]);
      if (res) {
        state.blobs[entry.name] = res.watermark;
        ingested += res.ingested;
        blobsRead++;
      } else if (state.blobs[entry.name]) {
        state.blobs[entry.name].seenAt = new Date().toISOString();
      }
    } catch (err: any) {
      // One unreadable blob (deleted mid-poll, a lease, a transient 500) must not
      // abort the rest of the container — the watermark for that blob is simply not
      // advanced, so it is retried next cycle. It IS counted, so the caller can tell
      // "container is empty" apart from "every blob refused us".
      const msg = scrubError(err);
      failures++;
      if (!firstError) firstError = `${entry.name}: ${msg}`;
      log.warn(`[azure] ${c.name}: blob ${entry.name} failed, continuing with the rest: ${msg}`);
    }
  }

  await setCursor(c.id, JSON.stringify(pruneBlobCursor(state)));
  bumpEvents(c.id, ingested);
  return { ingested, blobsRead, candidates: candidates.length, failures, firstError, aborted };
}

/** Human-readable outcome, used identically by the scheduled poll and the manual one. */
function describeBlobPoll(r: AzureBlobPollResult): string {
  const bits = [`Read ${r.blobsRead}/${r.candidates} blob(s), ingested ${r.ingested} event(s)`];
  if (r.failures > 0) bits.push(`${r.failures} blob(s) failed (watermarks held, will retry) — first: ${r.firstError}`);
  if (r.aborted) bits.push("poll cut short by shutdown — remaining blobs are re-examined on next start");
  return bits.join("; ");
}

function scheduleBlobCollector(c: AzureCollector): void {
  if (_blobTimers.has(c.id)) return;
  const intervalMs = Math.max(60_000, (c.pollInterval ?? 300) * 1000);

  const runOnce = async () => {
    try {
      const fresh = await loadAzureCollectorById(c.id);
      if (!fresh || !fresh.enabled || fresh.mode !== "blob") { unscheduleBlob(c.id); return; }
      if (_inFlight.has(c.id)) {
        log.debug(`[azure] skip ${fresh.name} — previous poll still running`);
        return;
      }
      // Cross-node claim. Every node in a cluster schedules the same collector on its
      // own timer; without an atomic claim they all read the same watermark window and
      // ingest the SAME blob bytes. Flipping last_polled_at only while still due means
      // exactly one node wins per interval (same pattern as edrCollectors).
      const intervalSec = Math.max(60, fresh.pollInterval ?? 300);
      const claimed = await db.execute(sql`
        UPDATE azure_collectors SET last_polled_at = NOW()
         WHERE id = ${c.id}
           AND (last_polled_at IS NULL OR last_polled_at + (${intervalSec} * interval '1 second') <= NOW())
        RETURNING id
      `);
      if (rowsOf(claimed).length === 0) {
        log.debug(`[azure] skip ${fresh.name} — claimed by another node this window`);
        return;
      }

      _inFlight.add(c.id);
      let res: AzureBlobPollResult;
      try {
        res = await pollAzureBlobCollector(fresh);
        log.info(`[azure] polled ${fresh.name}`, {
          tenantId: fresh.tenantId, ingested: res.ingested, blobsRead: res.blobsRead,
          candidates: res.candidates, failures: res.failures,
        });
      } finally {
        _inFlight.delete(c.id);
      }
      // The container listing succeeded, so the collector itself is healthy — reset
      // the backoff. But do NOT clear last_error when individual blobs refused us:
      // wiping the error on a poll where every blob 403'd is precisely the "looks
      // like it worked" report this project refuses to emit.
      _failureCounts.delete(c.id);
      await setLastError(
        c.id,
        res.failures > 0
          ? `${res.failures}/${res.candidates} blob(s) unreadable this poll (watermarks held) — first: ${res.firstError}`
          : null,
      );
    } catch (err: any) {
      const msg = scrubError(err);
      setLastError(c.id, msg).catch(() => {});
      const delay = backoffFor(c.id);
      log.warn(`[azure] blob poll failed for ${c.name} — backing off ${Math.round(delay / 1000)}s: ${msg}`);
      unscheduleBlob(c.id);
      const retry = setTimeout(() => {
        _blobTimers.delete(c.id);
        if (_running) scheduleBlobCollector(c);
      }, delay);
      if (retry.unref) retry.unref();
      _blobTimers.set(c.id, retry);
    }
  };

  const timer = setInterval(runOnce, intervalMs);
  if (timer.unref) timer.unref();
  _blobTimers.set(c.id, timer);
  // Kick once immediately so a freshly-created collector does not wait a full
  // interval before the operator sees whether it works.
  setTimeout(() => { if (_running) void runOnce(); }, 2_000).unref?.();
}

function unscheduleBlob(id: string): void {
  const t = _blobTimers.get(id);
  if (t) { clearInterval(t); clearTimeout(t); _blobTimers.delete(id); }
}

// ── Lifecycle ─────────────────────────────────────────────────────────────────

async function startOne(c: AzureCollector): Promise<void> {
  if (c.mode === "eventhub") {
    if (_consumers.has(c.id)) return;
    try {
      await startEventHubConsumer(c);
    } catch (err: any) {
      const msg = scrubError(err);
      await setLastError(c.id, msg);
      // Tear down whatever partial runtime we registered so a retry starts clean.
      await stopOne(c.id);
      const delay = backoffFor(c.id);
      log.warn(`[azure] Event Hub consumer ${c.name} failed to start — retrying in ${Math.round(delay / 1000)}s: ${msg}`);
      const t = setTimeout(() => {
        if (!_running) return;
        loadAzureCollectorById(c.id)
          .then((fresh) => { if (fresh?.enabled && _running) return startOne(fresh); })
          .catch(() => {});
      }, delay);
      if (t.unref) t.unref();
      return;
    }
    return;
  }
  scheduleBlobCollector(c);
}

/** Stop one collector's runtime, AWAITING the Kafka disconnect. */
async function stopOne(id: string): Promise<void> {
  unscheduleBlob(id);
  const rt = _consumers.get(id);
  if (!rt) return;
  _consumers.delete(id);
  rt.stopping = true;
  if (rt.restartTimer) clearTimeout(rt.restartTimer);
  try {
    // A broker that has stopped answering can leave disconnect() pending forever;
    // the shutdown path must not be held hostage by one unreachable namespace.
    await Promise.race([
      rt.consumer.disconnect(),
      new Promise<void>((resolve) => setTimeout(resolve, 10_000).unref?.()),
    ]);
  } catch (err: any) {
    log.warn(`[azure] consumer disconnect for ${id} reported: ${scrubError(err)}`);
  }
}

/**
 * Start every enabled Azure collector. Safe to call once at boot; idempotent.
 * Failures are per-collector — one bad namespace never prevents the others starting.
 */
export function startAzureCollectors(): void {
  if (_running) return;
  _running = true;
  _shuttingDown = false;

  if (!_statsTimer) {
    _statsTimer = setInterval(() => { void flushStats(); }, 15_000);
    _statsTimer.unref?.();
  }

  ensureAzureSchema()
    .then(loadEnabledAzureCollectors)
    .then(async (collectors) => {
      for (const c of collectors) {
        // A SIGTERM during the schema/load round-trip must not leave consumers that
        // are connected AFTER stopAzureCollectors() has already drained the map —
        // they would never be disconnected and would hold their group membership.
        if (!_running) return;
        try { await startOne(c); }
        catch (err: any) { log.warn(`[azure] failed to start ${c.name}: ${scrubError(err)}`); }
      }
      if (!_running) return;
      const hubs = collectors.filter((c) => c.mode === "eventhub").length;
      const blobs = collectors.length - hubs;
      log.info(`[azure] started ${collectors.length} collector(s)`, { eventhub: hubs, blob: blobs });
    })
    .catch((err: any) => {
      log.warn(`[azure] startup failed: ${scrubError(err)}`, { stack: err?.stack });
    });
}

/**
 * Stop everything and AWAIT the Kafka disconnects.
 *
 * This returns a promise on purpose: a Kafka consumer that is not disconnected leaves
 * its group membership hanging, so the next process start waits out the session
 * timeout before it is assigned partitions — a visible ingest gap on every restart.
 * The caller in the graceful-shutdown path must `await` it (see wiringNeeded).
 */
export async function stopAzureCollectors(): Promise<void> {
  _running = false;
  _shuttingDown = true;

  for (const id of Array.from(_blobTimers.keys())) unscheduleBlob(id);

  const ids = Array.from(_consumers.keys());
  await Promise.all(ids.map((id) => stopOne(id)));

  // Give an in-flight blob poll a bounded moment to finish its current chunk.
  // pollAzureBlobCollector re-checks _shuttingDown between blobs so it exits promptly;
  // waiting here means its last processIngestedLogs call has landed in the writer
  // before the shutdown path moves on to flushing that writer.
  const drainDeadline = Date.now() + 5_000;
  while (_inFlight.size > 0 && Date.now() < drainDeadline) {
    await new Promise<void>((r) => setTimeout(r, 100).unref?.());
  }
  if (_inFlight.size > 0) {
    log.warn(`[azure] ${_inFlight.size} blob poll(s) still in flight at shutdown — their un-advanced watermarks mean the tail is re-read on next start (no loss)`);
  }

  if (_statsTimer) { clearInterval(_statsTimer); _statsTimer = null; }
  // Flush the coalesced counters so a restart does not lose the last window's tally.
  await flushStats().catch(() => {});

  _failureCounts.clear();
  _inFlight.clear();
  log.info(`[azure] stopped ${ids.length} Event Hub consumer(s) and all blob pollers`);
}

/** True when the engine is running — used by the route layer to report status honestly. */
export function isAzureCollectorRunning(id: string): boolean {
  return _consumers.has(id) || _blobTimers.has(id);
}

// ── Connectivity test ─────────────────────────────────────────────────────────

/**
 * Verify a config against the real Azure endpoint. Never reports success it did not
 * observe: mode=eventhub authenticates over SASL and fetches the hub's metadata (which
 * proves the hub EXISTS and the policy can read it, not merely that TLS completed);
 * mode=blob performs an authenticated List Blobs limited to one result.
 */
export async function testAzureConnectivity(config: AzureConnectivityConfig): Promise<AzureConnectivityResult> {
  const t0 = Date.now();
  const mode: AzureCollectorMode = config.mode === "blob" ? "blob" : "eventhub";
  try {
    if (mode === "eventhub") {
      const parsed = parseEventHubConnectionString(config.connectionString);
      if (!parsed) throw new Error("connectionString is missing or not a valid Event Hubs connection string");
      const host = eventHubBrokerHost(config.namespace) ?? parsed.host;
      if (!host) throw new Error("namespace failed Event Hubs host validation");
      if (host !== parsed.host) throw new Error(`namespace ${host} does not match the connection string Endpoint ${parsed.host}`);
      const topic = config.eventHubName || parsed.entityPath || "";
      if (!EVENTHUB_NAME_RE.test(topic)) throw new Error("eventHubName is missing or invalid");

      const kafka = new Kafka({
        clientId: "exsiem-azure-test",
        brokers: [`${host}:9093`],
        ssl: true,
        sasl: { mechanism: "plain", username: "$ConnectionString", password: String(config.connectionString) },
        logLevel: logLevel.NOTHING,
        connectionTimeout: 15_000,
        authenticationTimeout: 15_000,
        requestTimeout: 20_000,
        retry: { retries: 1, initialRetryTime: 300 },
      });
      const admin = kafka.admin();
      await admin.connect();
      try {
        const meta = await admin.fetchTopicMetadata({ topics: [topic] });
        const t = meta.topics.find((x) => x.name === topic);
        if (!t) throw new Error(`Event Hub "${topic}" not found in namespace ${host}`);
        return {
          success: true,
          mode,
          message: `Authenticated to ${host}; Event Hub "${topic}" has ${t.partitions.length} partition(s)`,
          latencyMs: Date.now() - t0,
          detail: { host, topic, partitions: t.partitions.length, consumerGroup: config.consumerGroup || "$Default" },
        };
      } finally {
        await admin.disconnect().catch(() => {});
      }
    }

    const ctx = blobAuthContext(config);
    if (!(await isPublicFetchUrlSafe(`https://${ctx.host}/`))) {
      throw new Error(`storage host ${ctx.host} rejected by SSRF guard`);
    }
    const query: Record<string, string> = { restype: "container", comp: "list", maxresults: "1" };
    if (config.blobPrefix) query.prefix = String(config.blobPrefix);
    const res = await storageGet(ctx, `/${ctx.container}`, query, {}, 15_000);
    if (!res.ok) {
      const body = (await res.text().catch(() => "")).slice(0, 300);
      throw new Error(`List Blobs returned HTTP ${res.status} ${res.statusText} ${body}`);
    }
    const { blobs } = parseBlobListXml(await res.text());
    return {
      success: true,
      mode,
      message: blobs.length
        ? `Listed container "${ctx.container}" — first blob: ${blobs[0].name}`
        : `Listed container "${ctx.container}" — it is reachable but currently empty under the configured prefix`,
      latencyMs: Date.now() - t0,
      detail: {
        host: ctx.host,
        container: ctx.container,
        auth: ctx.sasToken ? "sas" : "sharedKey",
        sampleBlob: blobs[0]?.name,
      },
    };
  } catch (err: any) {
    return { success: false, mode, message: scrubError(err), latencyMs: Date.now() - t0 };
  }
}

/**
 * Manual one-shot run for a route-triggered poll.
 *
 * Event Hub mode has no "poll" — it is a live consumer — so this reports that
 * honestly instead of returning a zero-count success that looks like it worked.
 */
export async function runAzureCollectorOnce(
  c: AzureCollector,
): Promise<{ ok: boolean; mode: AzureCollectorMode; ingested: number; message: string }> {
  if (c.mode === "eventhub") {
    const live = _consumers.has(c.id);
    return {
      ok: false,
      mode: "eventhub",
      ingested: 0,
      message: live
        ? "Event Hub collectors stream continuously; there is nothing to poll. The consumer is connected — see events_collected."
        : "Event Hub collectors stream continuously; there is nothing to poll. The consumer is NOT currently connected — check last_error.",
    };
  }
  // A manual poll deliberately bypasses the cross-node claim (the operator asked for
  // it NOW), but it must still respect the in-process overlap guard: running it
  // alongside the scheduled poll would have both reading the same watermark window
  // and ingesting the same blob bytes twice.
  if (_inFlight.has(c.id)) {
    return { ok: false, mode: "blob", ingested: 0, message: "A poll for this collector is already running — try again shortly." };
  }
  _inFlight.add(c.id);
  try {
    const res = await pollAzureBlobCollector(c);
    await flushStats();
    await setLastError(
      c.id,
      res.failures > 0
        ? `${res.failures}/${res.candidates} blob(s) unreadable this poll (watermarks held) — first: ${res.firstError}`
        : null,
    );
    // Stamp the claim lease so the scheduled timer does not immediately re-poll the
    // window this manual run just consumed.
    await db.execute(sql`UPDATE azure_collectors SET last_polled_at = NOW() WHERE id = ${c.id}`);
    // `ok` means "this poll achieved something or had nothing to do" — NOT merely
    // "no exception escaped". A poll in which every candidate blob refused us (a SAS
    // with list-but-not-read permission is the common cause) read nothing at all, and
    // reporting that as a success with ingested:0 would read to the operator as
    // "the container is empty", which is the exact opposite of what happened.
    const nothingAchieved = res.candidates > 0 && res.blobsRead === 0 && res.failures > 0;
    return {
      ok: !nothingAchieved && !res.aborted,
      mode: "blob",
      ingested: res.ingested,
      message: describeBlobPoll(res),
    };
  } finally {
    _inFlight.delete(c.id);
  }
}
