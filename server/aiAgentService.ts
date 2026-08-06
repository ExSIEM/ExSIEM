/**
 * ExSIEM — the Agent Identity Service (AIS): registration, attestation, status.
 *
 * `aiAgentIdentity.ts` gives one investigate() call a run identity and per-action
 * capabilities; `aiAgentRevocation.ts` can stop it. What neither provides is a
 * DURABLE registry of which agent instances exist, what public key each holds,
 * and a short-lived, verifiable ticket ("attestation") that a verifier in another
 * module — or on another node — can check without trusting the caller. That
 * registry is this file.
 *
 * WHAT AN ATTESTATION TOKEN IS HERE
 * A token is a server-signed statement: "at time T this AIS had a registered,
 * unexpired, unrevoked instance whose four identity layers hash to `binding`, and
 * it was authorised under `policyHash` for exactly `capabilities`." The signature
 * is an HMAC with the SERVER secret (agentSecretHmac, the same trust anchor as
 * active-response and provenance signatures — one server secret, one signing
 * path). Consequences, stated rather than implied:
 *   • It is TAMPER-EVIDENT: a token cannot be edited, re-scoped to another
 *     session, or given fresh capabilities without the server secret.
 *   • It is NOT an agent-held credential. Anything running inside this process
 *     can mint one, because it can reach the same secret. Proof that a specific
 *     INSTANCE (and not merely this process) originated an action comes from the
 *     Ed25519 instance signature over canonicalRequest(), which the gateway
 *     checks separately with the public key registered here. This module stores
 *     only the public half and never accepts a private key.
 *   • It says NOTHING about whether the runtime holding that private key is
 *     honest — see ATTESTATION_SCOPE in the shared contract.
 *
 * FAIL CLOSED. Every path in validateAttestation that cannot positively establish
 * a fact — unparseable token, unreadable database, missing instance, ambiguous
 * canonical form — returns valid:false with the most precise failure it can
 * justify. There is no path on which an error yields valid:true.
 *
 * TENANCY. Every instance row carries tenant_id, the tenant is one of the four
 * layers inside bindingHash(), and listInstances() refuses to run without a
 * tenant. A token minted for tenant A therefore cannot validate against an
 * identity presenting tenant B: the recomputed binding differs.
 *
 * CANONICALISATION. canonicalToken() joins fields with "|" and capabilities with
 * ",". Those separators are therefore forbidden inside the fields themselves, at
 * issue time AND at validation time; otherwise two different tokens could share
 * one canonical string and one signature. This is checked, not assumed. The same
 * argument applies to the NUL that separates the halves of a nonce-store key, so
 * control characters are rejected in every identity field for the same reason.
 *
 * NOT CLAIMED. The nonce store is one per-process Map shared by every tenant, so
 * a tenant that can drive MAX_TRACKED_NONCES authenticated requests inside one
 * token window makes consumeNonce() refuse for everyone. That is the fail-closed
 * direction, but it is a denial-of-service, and fixing it properly needs a shared
 * store with per-tenant quotas rather than anything this file can do alone.
 */
import { randomUUID, createHash, timingSafeEqual } from "crypto";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { agentSecretHmac } from "./activeResponse";
import {
  type LayeredAgentIdentity,
  type AttestationToken,
  type AttestationVerdict,
  type AttestationFailure,
  bindingHash,
  canonicalToken,
  ATTESTATION_TTL_SECS,
  INSTANCE_TTL_SECS,
  CLOCK_SKEW_SECS,
} from "./aiAgentContract";
import { AI_AGENT_TYPE, AI_AGENT_VERSION, computePolicyHash, type AgentRunIdentity } from "./aiAgentIdentity";
import { isRevoked } from "./aiAgentRevocation";

const log = createChildLogger("ai-agent-service");

// ── Bounds ──────────────────────────────────────────────────────────────────
// Every one of these exists to keep a hostile or buggy caller from turning a
// registration or a token into unbounded storage/CPU.

/** Longest total life an instance may reach across re-attestations. Re-attesting
 *  keeps TOKENS short-lived; it must not make the INSTANCE immortal. */
export const MAX_INSTANCE_LIFETIME_SECS = 12 * 60 * 60;   // 12 hours
/** Expired rows are kept this long before the sweep drops them, so a just-expired
 *  instance still reports "expired" rather than the less useful "unknown_instance". */
export const EXPIRED_RETENTION_SECS = 60 * 60;            // 1 hour
export const MAX_CAPABILITIES = 64;
const MAX_FIELD_LEN = 256;
const MAX_KEY_LEN = 2048;
const LIST_LIMIT = 200;
const SWEEP_BATCH = 1000;

/** Anti-replay store size. See consumeNonce() for the per-process caveat. */
export const MAX_TRACKED_NONCES = 50_000;
const NONCE_SWEEP_INTERVAL_MS = 30_000;
const MAX_NONCE_LEN = 128;

// ── Self-creating tables ────────────────────────────────────────────────────
// Same pattern as aiAgentRevocation.ts / reportScheduler.ts: no drizzle schema,
// no migration. instance_id and token_id are TEXT rather than UUID because the
// id is supplied by the key-generating owner and we validate its shape ourselves
// rather than letting the database decide what is well-formed.

const ENSURE_INSTANCES = sql`
  CREATE TABLE IF NOT EXISTS ai_agent_instances (
    instance_id TEXT PRIMARY KEY,
    agent_family TEXT NOT NULL,
    agent_version TEXT NOT NULL,
    model_id TEXT,
    config_hash TEXT NOT NULL,
    public_key TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    user_id TEXT,
    role TEXT,
    session_id TEXT NOT NULL,
    goal_hash TEXT NOT NULL,
    binding TEXT NOT NULL,
    spawned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
  )
`;
const ENSURE_INSTANCES_IDX = sql`
  CREATE INDEX IF NOT EXISTS idx_ai_agent_instances_tenant
    ON ai_agent_instances (tenant_id, expires_at DESC)
`;
const ENSURE_INSTANCES_EXPIRY_IDX = sql`
  CREATE INDEX IF NOT EXISTS idx_ai_agent_instances_expiry
    ON ai_agent_instances (expires_at)
`;

// Tokens are recorded for the audit trail and for operator visibility. Validation
// deliberately does NOT require the token row to be present: the HMAC plus the
// live instance row already decide the verdict, and making validation depend on a
// second row would add a failure mode that could only ever deny.
// tenant_id is not in the minimal column list but is carried anyway so token
// history can be read per-tenant without a join back to a possibly swept row.
const ENSURE_TOKENS = sql`
  CREATE TABLE IF NOT EXISTS ai_agent_tokens (
    token_id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    binding TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    signature TEXT NOT NULL
  )
`;
const ENSURE_TOKENS_IDX = sql`
  CREATE INDEX IF NOT EXISTS idx_ai_agent_tokens_instance
    ON ai_agent_tokens (instance_id, issued_at DESC)
`;
const ENSURE_TOKENS_EXPIRY_IDX = sql`
  CREATE INDEX IF NOT EXISTS idx_ai_agent_tokens_expiry
    ON ai_agent_tokens (expires_at)
`;

export async function ensureAgentServiceTables(): Promise<void> {
  await db.execute(ENSURE_INSTANCES);
  await db.execute(ENSURE_TOKENS);
  // Indexes are an optimisation; a failure here must not stop the service from
  // starting, and correctness never depends on one existing.
  for (const stmt of [ENSURE_INSTANCES_IDX, ENSURE_INSTANCES_EXPIRY_IDX, ENSURE_TOKENS_IDX, ENSURE_TOKENS_EXPIRY_IDX]) {
    await db.execute(stmt).catch((err: any) => {
      log.warn(`agent service index creation skipped: ${err?.message ?? String(err)}`);
    });
  }
}

// ── Row shape ───────────────────────────────────────────────────────────────

export interface StoredInstance {
  instanceId: string;
  agentFamily: string;
  agentVersion: string;
  modelId: string | null;
  configHash: string;
  /** Ed25519 public key (base64url SPKI). The private half never reaches this module. */
  publicKey: string;
  tenantId: string;
  userId: string | null;
  role: string | null;
  sessionId: string;
  goalHash: string;
  /** bindingHash() over the four layers, computed at registration. */
  binding: string;
  spawnedAt: string;
  expiresAt: string;
  lastSeenAt: string | null;
  revokedAt: string | null;
}

// ── Small helpers ───────────────────────────────────────────────────────────

const SEPARATORS = ["|", ","];

/** A field that ends up inside canonicalToken() must not contain its separators,
 *  or two distinct tokens could share one canonical string and one signature. */
function separatorSafe(v: string): boolean {
  return !SEPARATORS.some((s) => v.includes(s));
}

/**
 * No C0/C7F control character may appear in any identity field. Three reasons,
 * all of them load-bearing rather than cosmetic:
 *   • NUL is the key separator in the nonce store below. That store's collision
 *     argument is only sound if NUL genuinely cannot appear in an instance id,
 *     and a JSON body can carry a NUL escape perfectly well, so it has to be
 *     CHECKED here rather than assumed there.
 *   • A newline in an instance id or agent family ends up in a log line.
 *   • Postgres rejects NUL in TEXT anyway; catching it here turns a driver-level
 *     exception into a named validation error.
 * A constant character class — linear, no backtracking, nothing built from config.
 */
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

function fieldShapeError(s: string, name: string, maxLen: number): string | null {
  if (s.length > maxLen) return `${name} exceeds ${maxLen} characters`;
  if (!separatorSafe(s)) return `${name} must not contain "|" or ","`;
  if (CONTROL_CHARS.test(s)) return `${name} must not contain control characters`;
  return null;
}

function requireField(value: unknown, name: string, maxLen = MAX_FIELD_LEN): string {
  const s = typeof value === "string" ? value.trim() : "";
  if (!s) throw new Error(`${name} is required`);
  const bad = fieldShapeError(s, name, maxLen);
  if (bad) throw new Error(bad);
  return s;
}

function optionalField(value: unknown, name: string, maxLen = MAX_FIELD_LEN): string | null {
  if (value === null || value === undefined) return null;
  const s = String(value).trim();
  if (!s) return null;
  const bad = fieldShapeError(s, name, maxLen);
  if (bad) throw new Error(bad);
  return s;
}

function parseTs(value: unknown): number | null {
  if (value === null || value === undefined) return null;
  const t = value instanceof Date ? value.getTime() : Date.parse(String(value));
  return Number.isFinite(t) ? t : null;
}

function isoOrNull(value: unknown): string | null {
  const t = parseTs(value);
  return t === null ? null : new Date(t).toISOString();
}

/** Hash a raw goal string. The raw goal is never stored — it routinely contains
 *  attacker-authored text pasted into a query. */
export function hashGoal(goal: string): string {
  return createHash("sha256").update(String(goal ?? ""), "utf8").digest("hex");
}

function rowToInstance(r: any): StoredInstance {
  return {
    instanceId: String(r.instance_id),
    agentFamily: String(r.agent_family),
    agentVersion: String(r.agent_version),
    modelId: r.model_id ?? null,
    configHash: String(r.config_hash),
    publicKey: String(r.public_key),
    tenantId: String(r.tenant_id),
    userId: r.user_id ?? null,
    role: r.role ?? null,
    sessionId: String(r.session_id),
    goalHash: String(r.goal_hash),
    binding: String(r.binding),
    spawnedAt: isoOrNull(r.spawned_at) ?? new Date(0).toISOString(),
    expiresAt: isoOrNull(r.expires_at) ?? new Date(0).toISOString(),
    lastSeenAt: isoOrNull(r.last_seen_at),
    revokedAt: isoOrNull(r.revoked_at),
  };
}

/** Rebuild the four-layer identity a row stands for. The binding recomputed from
 *  this must equal the stored `binding`; verifyStoredBinding() below checks that. */
export function identityFromInstance(row: StoredInstance): LayeredAgentIdentity {
  return {
    type: {
      family: row.agentFamily,
      version: row.agentVersion,
      modelId: row.modelId,
      configHash: row.configHash,
    },
    instance: {
      instanceId: row.instanceId,
      publicKey: row.publicKey,
      spawnedAt: row.spawnedAt,
      expiresAt: row.expiresAt,
    },
    principal: { userId: row.userId, role: row.role, tenantId: row.tenantId },
    session: { sessionId: row.sessionId, goalHash: row.goalHash },
  };
}

/** True when the stored binding still matches the stored layers. A false here
 *  means the row was edited underneath us — treated as forged, never as authority. */
export function verifyStoredBinding(row: StoredInstance): boolean {
  return bindingHash(identityFromInstance(row)) === row.binding;
}

/**
 * Shim so revocation scope matching (`isRevoked`) can be reused verbatim rather
 * than reimplemented. isRevoked reads only runId, agentType and principal.userId;
 * the capability fields are deliberately empty and are never consulted there.
 */
function revocationSubject(row: StoredInstance): AgentRunIdentity {
  return {
    runId: row.instanceId,
    agentType: row.agentFamily,
    agentVersion: row.agentVersion,
    modelId: row.modelId,
    principal: { userId: row.userId, role: row.role, tenantId: row.tenantId },
    granted: [],
    policyHash: computePolicyHash([]),
    issuedAt: row.spawnedAt,
    expiresAt: row.expiresAt,
  };
}

// ── Test store ──────────────────────────────────────────────────────────────
// Everything below reads instances through loadInstance(), so the pure decision
// logic (validateAttestation ordering, binding/policy comparison, clock skew) can
// be exercised without a live database.

let testInstances: Map<string, StoredInstance> | null = null;

async function loadInstance(instanceId: string): Promise<StoredInstance | null> {
  if (testInstances) return testInstances.get(instanceId) ?? null;
  const res: any = await db.execute(sql`
    SELECT instance_id, agent_family, agent_version, model_id, config_hash, public_key,
           tenant_id, user_id, role, session_id, goal_hash, binding,
           spawned_at, expires_at, last_seen_at, revoked_at
    FROM ai_agent_instances
    WHERE instance_id = ${instanceId}
    LIMIT 1
  `);
  const rows: any[] = res.rows ?? res ?? [];
  return rows.length ? rowToInstance(rows[0]) : null;
}

// ── Registration ────────────────────────────────────────────────────────────

export interface RegisterInstanceInput {
  /** Ed25519 public key, base64url SPKI. A PEM-labelled private key is refused;
   *  see registerInstance for the exact — and limited — extent of that check. */
  publicKey: string;
  /** Hash over the configuration that determines behaviour — see AgentTypeIdentity. */
  configHash: string;
  tenantId: string;
  sessionId?: string | null;
  /** Supply exactly one of goalHash (already hashed) or goal (hashed here, never stored). */
  goalHash?: string | null;
  goal?: string | null;
  agentFamily?: string | null;
  agentVersion?: string | null;
  modelId?: string | null;
  userId?: string | null;
  role?: string | null;
  /** Caller-chosen id, normally the one its key pair was generated under. */
  instanceId?: string | null;
  ttlSecs?: number;
  now?: Date;
}

/**
 * Register one running instance and return the identity it must present.
 *
 * Stores the PUBLIC key only. A payload carrying a PEM "PRIVATE KEY" label is
 * rejected rather than trimmed: a caller that sends one has a defect worth
 * failing loudly, and silently accepting it would put a signing key in a table
 * that operators reasonably assume holds none.
 *
 * Be precise about that check: it is a PEM-LABEL heuristic, not a proof that the
 * value is a public key. A bare base64 PKCS#8 private key with no armour would
 * still be stored, because nothing here parses the key material. What limits the
 * damage is that this module never signs with the stored value — it is only ever
 * handed to aiAgentKeys' verifier, where an unparseable or wrong key verifies
 * nothing and every action from that instance is denied.
 *
 * Re-registering an id already in use is refused (ON CONFLICT DO NOTHING). Were
 * it an upsert, anyone who learned an instance id could rebind it to their own
 * session, tenant or public key and inherit the tokens minted against it.
 */
export async function registerInstance(
  input: RegisterInstanceInput,
): Promise<{ identity: LayeredAgentIdentity; instanceId: string }> {
  const tenantId = requireField(input?.tenantId, "tenantId");

  const publicKey = requireField(input?.publicKey, "publicKey", MAX_KEY_LEN);
  if (/PRIVATE KEY/i.test(publicKey)) {
    throw new Error("registerInstance received a private key — only the public half may be registered");
  }

  const configHash = requireField(input?.configHash, "configHash");
  const agentFamily = optionalField(input?.agentFamily, "agentFamily") ?? AI_AGENT_TYPE;
  const agentVersion = optionalField(input?.agentVersion, "agentVersion") ?? AI_AGENT_VERSION;
  const modelId = optionalField(input?.modelId, "modelId");
  const userId = optionalField(input?.userId, "userId");
  const role = optionalField(input?.role, "role");
  const sessionId = optionalField(input?.sessionId, "sessionId") ?? randomUUID();
  const instanceId = optionalField(input?.instanceId, "instanceId") ?? randomUUID();

  const goalHash = input?.goalHash
    ? requireField(input.goalHash, "goalHash")
    : hashGoal(String(input?.goal ?? ""));

  const now = input?.now ?? new Date();
  const ttl = Math.max(1, Math.min(Number(input?.ttlSecs ?? INSTANCE_TTL_SECS) || INSTANCE_TTL_SECS, MAX_INSTANCE_LIFETIME_SECS));
  const expiresAt = new Date(now.getTime() + ttl * 1000);

  const identity: LayeredAgentIdentity = {
    type: { family: agentFamily, version: agentVersion, modelId, configHash },
    instance: {
      instanceId,
      publicKey,
      spawnedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
    },
    principal: { userId, role, tenantId },
    session: { sessionId, goalHash },
  };
  const binding = bindingHash(identity);

  const res: any = await db.execute(sql`
    INSERT INTO ai_agent_instances (
      instance_id, agent_family, agent_version, model_id, config_hash, public_key,
      tenant_id, user_id, role, session_id, goal_hash, binding,
      spawned_at, expires_at, last_seen_at
    ) VALUES (
      ${instanceId}, ${agentFamily}, ${agentVersion}, ${modelId}, ${configHash}, ${publicKey},
      ${tenantId}, ${userId}, ${role}, ${sessionId}, ${goalHash}, ${binding},
      ${now}, ${expiresAt}, ${now}
    )
    ON CONFLICT (instance_id) DO NOTHING
    RETURNING instance_id
  `);
  const rows: any[] = res.rows ?? res ?? [];
  if (rows.length === 0) {
    throw new Error("instance id is already registered — refusing to rebind it");
  }

  log.info(`agent instance registered: ${instanceId}`, { tenantId, agentFamily, sessionId });
  return { identity, instanceId };
}

// ── Status ──────────────────────────────────────────────────────────────────

/**
 * Fetch one instance.
 *
 * `tenantId` is optional ONLY because internal verification paths (the gateway
 * validating a token) legitimately resolve an instance before they know which
 * tenant to expect — the binding check that follows is what enforces tenancy
 * there. Any caller serving a tenant-scoped request MUST pass tenantId; without
 * it this is a cross-tenant read.
 */
export async function getInstance(instanceId: string, tenantId?: string | null): Promise<StoredInstance | null> {
  const id = optionalField(instanceId, "instanceId");
  if (!id) return null;
  const row = await loadInstance(id);
  if (!row) return null;
  if (tenantId !== undefined && tenantId !== null && String(tenantId) !== row.tenantId) return null;
  return row;
}

/** Instances for ONE tenant, newest first, capped at LIST_LIMIT. Refuses to run
 *  without a tenant, so there is no call shape that lists across tenants.
 *  Deliberately NOT filtered to live rows: an operator looking at this list needs
 *  to see the ones that just expired or were revoked too. Read expiresAt and
 *  revokedAt to tell them apart — do not treat presence here as "still valid". */
export async function listInstances(tenantId: string): Promise<StoredInstance[]> {
  const tid = requireField(tenantId, "tenantId");
  if (testInstances) {
    return [...testInstances.values()].filter((r) => r.tenantId === tid).slice(0, LIST_LIMIT);
  }
  const res: any = await db.execute(sql`
    SELECT instance_id, agent_family, agent_version, model_id, config_hash, public_key,
           tenant_id, user_id, role, session_id, goal_hash, binding,
           spawned_at, expires_at, last_seen_at, revoked_at
    FROM ai_agent_instances
    WHERE tenant_id = ${tid}
    ORDER BY spawned_at DESC
    LIMIT ${LIST_LIMIT}
  `);
  return ((res.rows ?? res ?? []) as any[]).map(rowToInstance);
}

/**
 * End an instance now: expiry is pulled to the present and revoked_at is stamped,
 * so already-minted tokens stop validating on their next use. Tokens are not
 * individually invalidated because validation consults the instance row on every
 * check — there is nowhere for a stale token to hide.
 *
 * This is local containment for one instance. Fleet-wide containment (a run, a
 * principal, the whole agent type) belongs to aiAgentRevocation.ts and is checked
 * here too; the two are complementary, not alternatives.
 */
export async function expireInstance(instanceId: string, tenantId?: string | null): Promise<boolean> {
  const id = optionalField(instanceId, "instanceId");
  if (!id) return false;
  // Same tenant semantics as getInstance(): the filter is dropped ONLY for the
  // explicitly unscoped call (undefined/null). A truthiness test would have made
  // tenantId="" — a request whose tenant resolution failed — mean "every tenant",
  // which is the direction that ends with one tenant expiring another's instance.
  const tenantFilter = tenantId === undefined || tenantId === null ? null : String(tenantId);
  const res: any = await db.execute(sql`
    UPDATE ai_agent_instances
    SET expires_at = NOW(), revoked_at = COALESCE(revoked_at, NOW())
    WHERE instance_id = ${id}
      ${tenantFilter === null ? sql`` : sql`AND tenant_id = ${tenantFilter}`}
    RETURNING instance_id
  `);
  const rows: any[] = res.rows ?? res ?? [];
  if (rows.length) log.warn(`agent instance expired on request: ${id}`);
  return rows.length > 0;
}

// ── Attestation issue ───────────────────────────────────────────────────────

export interface IssueOptions {
  /** When set, the instance must belong to this tenant or issuance is refused. */
  tenantId?: string | null;
  now?: Date;
}

function sanitizeCapabilities(capabilities: readonly string[] | null | undefined): string[] {
  const list = Array.isArray(capabilities) ? capabilities : [];
  if (list.length > MAX_CAPABILITIES) {
    throw new Error(`capabilities exceed the ${MAX_CAPABILITIES} entry limit`);
  }
  const out = new Set<string>();
  for (const raw of list) {
    if (typeof raw !== "string") throw new Error("capabilities must be strings");
    const c = raw.trim();
    if (!c) continue;
    if (c.length > MAX_FIELD_LEN) throw new Error("capability name is too long");
    // "," separates capabilities inside canonicalToken(); "|" separates fields.
    if (!separatorSafe(c)) throw new Error(`capability "${c}" must not contain "|" or ","`);
    out.add(c);
  }
  return [...out].sort();
}

/**
 * Mint a short-lived attestation for a live instance.
 *
 * Refuses for an unknown, expired or revoked instance, and for a row whose stored
 * binding no longer matches its own columns. The token's `binding` is copied from
 * the row, never from the caller — a caller that could choose the binding could
 * mint a token for a session it does not own.
 */
export async function issueAttestation(
  instanceId: string,
  policyHash: string,
  capabilities: readonly string[],
  opts: IssueOptions = {},
): Promise<AttestationToken> {
  const id = requireField(instanceId, "instanceId");
  const policy = requireField(policyHash, "policyHash");
  const caps = sanitizeCapabilities(capabilities);
  const now = opts.now ?? new Date();

  const row = await loadInstance(id);
  if (!row) throw new Error("cannot attest: unknown instance");
  if (opts.tenantId !== undefined && opts.tenantId !== null && String(opts.tenantId) !== row.tenantId) {
    throw new Error("cannot attest: instance belongs to another tenant");
  }
  if (row.revokedAt) throw new Error("cannot attest: instance is revoked");
  const rowExpiry = parseTs(row.expiresAt);
  if (rowExpiry === null || rowExpiry <= now.getTime()) {
    throw new Error("cannot attest: instance registration has expired");
  }
  if (!verifyStoredBinding(row)) {
    throw new Error("cannot attest: stored binding does not match the stored identity layers");
  }
  const rev = isRevoked(revocationSubject(row));
  if (rev.revoked) throw new Error(`cannot attest: agent revoked (${rev.scope}): ${rev.reason ?? "no reason given"}`);

  // A token must never outlive the instance that backs it.
  const wantExpiry = now.getTime() + ATTESTATION_TTL_SECS * 1000;
  const expiresAt = new Date(Math.min(wantExpiry, rowExpiry));

  const base: Omit<AttestationToken, "signature"> = {
    tokenId: randomUUID(),
    instanceId: row.instanceId,
    binding: row.binding,
    policyHash: policy,
    capabilities: caps,
    issuedAt: now.toISOString(),
    expiresAt: expiresAt.toISOString(),
  };
  const token: AttestationToken = { ...base, signature: agentSecretHmac(canonicalToken(base)) };

  if (!testInstances) {
    // Recorded for audit. Issuance fails if this fails: an unrecorded token is a
    // capability grant with no trail, and handing one out anyway is the quiet
    // failure mode this codebase keeps removing.
    await db.execute(sql`
      INSERT INTO ai_agent_tokens (token_id, instance_id, tenant_id, binding, policy_hash, capabilities, issued_at, expires_at, signature)
      VALUES (${token.tokenId}, ${token.instanceId}, ${row.tenantId}, ${token.binding}, ${token.policyHash},
              ${JSON.stringify(token.capabilities)}::jsonb, ${now}, ${expiresAt}, ${token.signature})
    `);
    await db.execute(sql`
      UPDATE ai_agent_instances SET last_seen_at = ${now} WHERE instance_id = ${row.instanceId}
    `).catch((err: any) => {
      // last_seen_at is observability, not authorization. Losing the update does
      // not affect any decision, so it must not fail an otherwise valid issue.
      log.warn(`last_seen_at update failed for ${row.instanceId}: ${err?.message ?? String(err)}`);
    });
  }

  return token;
}

/**
 * Silent renewal. A long investigation must not be forced to choose between a
 * long-lived token and a broken run, so re-attestation issues a fresh short token
 * and pushes the instance expiry out — but only up to MAX_INSTANCE_LIFETIME_SECS
 * measured from spawn. An instance that has already expired is NOT resurrected:
 * renewal extends a live registration, it does not undo the end of one.
 *
 * EVERY refusal reason issueAttestation() knows about is re-checked HERE, before
 * the expiry is written. Checking them only afterwards would still refuse the
 * token, but the registration would already have been extended by another hour —
 * so a contained instance would outlive its own containment, and if the
 * revocation entry later lapsed the row would still be live.
 */
export async function reattest(
  instanceId: string,
  policyHash: string,
  capabilities: readonly string[],
  opts: IssueOptions = {},
): Promise<AttestationToken> {
  const id = requireField(instanceId, "instanceId");
  // Validate the token arguments before extending anything: a call that cannot
  // produce a token must not leave a longer-lived registration behind it.
  requireField(policyHash, "policyHash");
  sanitizeCapabilities(capabilities);
  const now = opts.now ?? new Date();

  const row = await loadInstance(id);
  if (!row) throw new Error("cannot re-attest: unknown instance");
  if (opts.tenantId !== undefined && opts.tenantId !== null && String(opts.tenantId) !== row.tenantId) {
    throw new Error("cannot re-attest: instance belongs to another tenant");
  }
  if (row.revokedAt) throw new Error("cannot re-attest: instance is revoked");
  if (!verifyStoredBinding(row)) {
    throw new Error("cannot re-attest: stored binding does not match the stored identity layers");
  }
  const rev = isRevoked(revocationSubject(row));
  if (rev.revoked) {
    throw new Error(`cannot re-attest: agent revoked (${rev.scope}): ${rev.reason ?? "no reason given"}`);
  }

  const spawned = parseTs(row.spawnedAt);
  const expiry = parseTs(row.expiresAt);
  if (spawned === null || expiry === null) throw new Error("cannot re-attest: instance timestamps are unreadable");
  if (expiry <= now.getTime()) throw new Error("cannot re-attest: instance registration has already expired");

  const hardStop = spawned + MAX_INSTANCE_LIFETIME_SECS * 1000;
  if (now.getTime() >= hardStop) {
    throw new Error("cannot re-attest: instance has reached its maximum lifetime");
  }
  const nextExpiry = new Date(Math.min(now.getTime() + INSTANCE_TTL_SECS * 1000, hardStop));

  if (!testInstances) {
    await db.execute(sql`
      UPDATE ai_agent_instances
      SET expires_at = ${nextExpiry}, last_seen_at = ${now}
      WHERE instance_id = ${row.instanceId} AND revoked_at IS NULL AND expires_at > NOW()
    `);
  } else {
    testInstances.set(row.instanceId, { ...row, expiresAt: nextExpiry.toISOString(), lastSeenAt: now.toISOString() });
  }

  return issueAttestation(row.instanceId, policyHash, capabilities, opts);
}

// ── Attestation validation ──────────────────────────────────────────────────

function deny(failure: AttestationFailure, detail: string): AttestationVerdict {
  return { valid: false, failure, detail };
}

function structurallyValid(t: any): t is AttestationToken {
  if (!t || typeof t !== "object") return false;
  for (const f of ["tokenId", "instanceId", "binding", "policyHash", "issuedAt", "expiresAt", "signature"]) {
    const v = (t as any)[f];
    if (typeof v !== "string" || !v || v.length > MAX_FIELD_LEN) return false;
  }
  if (!Array.isArray(t.capabilities)) return false;
  if (t.capabilities.length > MAX_CAPABILITIES) return false;
  if (!t.capabilities.every((c: any) => typeof c === "string" && c.length <= MAX_FIELD_LEN)) return false;
  // Canonical-form safety: a "|" in a field or a "," in a capability would let two
  // different tokens produce one canonical string, hence one signature.
  for (const f of ["tokenId", "instanceId", "binding", "policyHash", "issuedAt", "expiresAt"]) {
    if (!separatorSafe((t as any)[f])) return false;
  }
  if (!t.capabilities.every((c: string) => separatorSafe(c))) return false;
  return true;
}

/**
 * Verify a presented token against the presented identity and the policy in force.
 *
 * Checks run in a fixed order so the reported failure is the most specific true
 * one, and so cheap pure checks run before any database work:
 *   malformed → bad_signature → not_yet_valid/expired → unknown_instance →
 *   revoked → binding_mismatch → policy_mismatch
 *
 * The binding comparison is the anti-replay of the four layers: the binding is
 * RECOMPUTED from the identity actually presented, so a token minted for one
 * session, tenant, principal or public key does not validate under another.
 *
 * Every failure path returns valid:false. A database error returns
 * unknown_instance — being unable to look an instance up is not evidence that it
 * exists, and there is no branch on which an exception produces valid:true.
 */
export async function validateAttestation(
  token: AttestationToken | null | undefined,
  identity: LayeredAgentIdentity | null | undefined,
  currentPolicyHash: string | null | undefined,
  now: Date = new Date(),
): Promise<AttestationVerdict> {
  // 1. Structure.
  if (!structurallyValid(token)) return deny("malformed", "token is missing or structurally invalid");
  const t = token as AttestationToken;
  // All four layers must be OBJECTS, not just the three ids that used to be
  // checked here. bindingHash() below dereferences identity.type.family; an
  // identity with no `type` layer at all used to throw a TypeError out of this
  // function instead of returning a verdict, which is not the same thing as
  // failing closed for a caller that does not wrap it in a try/catch.
  if (!identity || !identity.type || !identity.instance || !identity.principal || !identity.session) {
    return deny("malformed", "presented identity is missing one of the four layers");
  }
  if (!identity.instance.instanceId || !identity.principal.tenantId || !identity.session.sessionId) {
    return deny("malformed", "presented identity is incomplete");
  }
  const issued = parseTs(t.issuedAt);
  const expires = parseTs(t.expiresAt);
  if (issued === null || expires === null) return deny("malformed", "token timestamps are unparseable");
  if (expires <= issued) return deny("malformed", "token expiry precedes its issue time");
  // Defence in depth against a future issue path that forgets the TTL: a token
  // whose window is longer than the contract allows is treated as malformed even
  // though its signature verifies.
  if (expires - issued > (ATTESTATION_TTL_SECS + CLOCK_SKEW_SECS) * 1000) {
    return deny("malformed", "token window exceeds ATTESTATION_TTL_SECS");
  }

  // 2. Signature. Recomputed over the canonical form; a mismatch ends it here, so
  //    nothing downstream ever reads an unauthenticated field.
  let expectedSig: string;
  try {
    const { signature, ...rest } = t;
    expectedSig = agentSecretHmac(canonicalToken(rest));
  } catch (err: any) {
    // Typically a missing server secret. Unable to verify ⇒ deny.
    return deny("bad_signature", `signature could not be computed: ${err?.message ?? String(err)}`);
  }
  const a = Buffer.from(expectedSig, "utf8");
  const b = Buffer.from(String(t.signature), "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return deny("bad_signature", "token signature does not match its contents");
  }

  // 3. Window, with the tolerated skew from the contract.
  const skew = CLOCK_SKEW_SECS * 1000;
  const nowMs = now.getTime();
  if (issued > nowMs + skew) return deny("not_yet_valid", "token issue time is in the future");
  if (expires < nowMs - skew) return deny("expired", "token has expired");

  // 4. The instance must still exist. Fail closed on any read error.
  let row: StoredInstance | null;
  try {
    row = await loadInstance(t.instanceId);
  } catch (err: any) {
    log.error(`instance lookup failed during attestation validation: ${err?.message ?? String(err)}`);
    return deny("unknown_instance", "instance lookup failed — failing closed");
  }
  if (!row) return deny("unknown_instance", "no such registered instance");
  const rowExpiry = parseTs(row.expiresAt);
  if (rowExpiry === null) return deny("expired", "instance expiry is unreadable — failing closed");
  if (rowExpiry < nowMs - skew) return deny("expired", "instance registration has expired");

  // 5. Revocation — the row's own flag, then the fleet-wide list (which itself
  //    fails closed when it has never loaded).
  if (row.revokedAt) return deny("revoked", "instance was revoked");
  const rev = isRevoked(revocationSubject(row));
  if (rev.revoked) return deny("revoked", `agent revoked (${rev.scope}): ${rev.reason ?? "no reason given"}`);

  // 6. Binding. Recomputed from the identity presented right now, then compared
  //    to the token AND to the row. Tenant, principal, session, public key and
  //    config hash are all inside that hash, so this single comparison is what
  //    stops a cross-session, cross-tenant or cross-instance replay.
  if (!verifyStoredBinding(row)) {
    return deny("binding_mismatch", "stored binding does not match the stored identity layers");
  }
  if (t.instanceId !== identity.instance.instanceId) {
    return deny("binding_mismatch", "token was minted for a different instance");
  }
  let presented: string;
  try {
    presented = bindingHash(identity);
  } catch (err: any) {
    // A shape the layer check above did not anticipate. Unable to recompute the
    // binding ⇒ unable to establish it, so deny rather than throw.
    return deny("binding_mismatch", `presented identity could not be hashed: ${err?.message ?? String(err)}`);
  }
  if (presented !== t.binding) return deny("binding_mismatch", "presented identity does not match the token binding");
  if (presented !== row.binding) return deny("binding_mismatch", "presented identity does not match the registered instance");

  // 7. Policy. A policy change kills every token issued under the old one; there
  //    is no grace period, because a grace period is exactly the window in which
  //    a just-tightened policy is not yet enforced.
  const current = typeof currentPolicyHash === "string" ? currentPolicyHash.trim() : "";
  if (!current) return deny("policy_mismatch", "no current policy hash supplied — failing closed");
  if (current !== t.policyHash) return deny("policy_mismatch", "policy has changed since the token was issued");

  return { valid: true, token: t };
}

// ── Anti-replay ─────────────────────────────────────────────────────────────

/**
 * Single-use nonces, PER PROCESS.
 *
 * A nonce is accepted once per instance and then remembered until the token
 * window it belongs to has passed. Be precise about the limit: this store lives
 * in this Node process's memory. On a multi-node (or multi-worker) deployment, a
 * request replayed against a DIFFERENT node is NOT caught by this alone — that
 * node has never seen the nonce. What this does provide is:
 *   • single use within one process, which is where a retry storm or a replayed
 *     request from the same client connection normally lands, and
 *   • a hard bound on the replay window everywhere, because the token itself
 *     expires in ATTESTATION_TTL_SECS.
 * A nonce is retained until the token's expiry PLUS CLOCK_SKEW_SECS, because that
 * — not expiresAt — is the last moment validateAttestation will still accept the
 * token. Retaining only to expiresAt reopened single-use for the skew window.
 * Closing the cross-node gap needs a shared store (Redis, or a unique index in
 * Postgres); it is not claimed here and is not implemented here.
 */
// Keyed `${instanceId}\u0000${nonce}` -> retain-until ms. Plain concatenation
// would let instance "ab" + nonce "c" share a key with "a" + "bc" — one tenant's
// agent could then burn another's nonces, refusing that agent's next request.
// The separator only removes that collision if NUL cannot appear in either
// field, so that is ENFORCED (here, and by requireField/optionalField on the
// registration path) rather than assumed: a JSON body can carry a NUL escape.
const nonces = new Map<string, number>();
let lastNonceSweep = 0;

function sweepNonces(nowMs: number): void {
  for (const [k, exp] of nonces) {
    if (exp <= nowMs) nonces.delete(k);
  }
  lastNonceSweep = nowMs;
}

/**
 * Consume a nonce. Returns true only if it is newly seen and usable; false on a
 * repeat, an unusable input, or a full store — a nonce we cannot record is a
 * nonce we cannot prove is fresh, so it is refused rather than waved through.
 */
export function consumeNonce(
  instanceId: string,
  nonce: string,
  expiresAt: Date | string,
  now: Date = new Date(),
): boolean {
  const id = typeof instanceId === "string" ? instanceId.trim() : "";
  const n = typeof nonce === "string" ? nonce.trim() : "";
  if (!id || !n || n.length > MAX_NONCE_LEN || id.length > MAX_FIELD_LEN) return false;
  // NUL (or any control character) in either half would break the key separator
  // above and let one instance's key collide with another's — see the note there.
  if (CONTROL_CHARS.test(id) || CONTROL_CHARS.test(n)) return false;

  const nowMs = now.getTime();
  const expTs = parseTs(expiresAt);
  if (expTs === null || expTs <= nowMs) return false;
  // Retention must cover the WHOLE window in which the token is still accepted,
  // not just its nominal expiry. validateAttestation tolerates CLOCK_SKEW_SECS
  // past expiresAt, so retaining only until expiresAt left a skew-wide hole: the
  // entry went stale while the token was still valid, and the identical signed
  // request replayed in that window was accepted a second time.
  const skewMs = CLOCK_SKEW_SECS * 1000;
  // Never retain longer than a token can be accepted, whatever the caller asked
  // for — otherwise a caller could pin memory with a far-future expiry.
  const ttlCap = nowMs + (ATTESTATION_TTL_SECS + 2 * CLOCK_SKEW_SECS) * 1000;
  const retainUntil = Math.min(expTs + skewMs, ttlCap);

  if (nowMs - lastNonceSweep > NONCE_SWEEP_INTERVAL_MS || nonces.size >= MAX_TRACKED_NONCES) {
    sweepNonces(nowMs);
  }
  if (nonces.size >= MAX_TRACKED_NONCES) {
    log.error(`nonce store is full (${nonces.size}) — refusing to accept unverifiable nonces`);
    return false;
  }

  const key = `${id}\u0000${n}`;
  const seen = nonces.get(key);
  if (seen !== undefined && seen > nowMs) return false;   // replay within the window
  nonces.set(key, retainUntil);
  return true;
}

/** Observability for the per-process nonce store. */
export function nonceStoreStats(): { tracked: number; capacity: number; lastSweepAgeMs: number | null } {
  return {
    tracked: nonces.size,
    capacity: MAX_TRACKED_NONCES,
    lastSweepAgeMs: lastNonceSweep ? Date.now() - lastNonceSweep : null,
  };
}

// ── Sweep ───────────────────────────────────────────────────────────────────

export interface SweepResult {
  instancesDropped: number;
  tokensDropped: number;
  noncesDropped: number;
}

/**
 * Drop expired registrations (and with them the public keys they hold) plus the
 * tokens minted against them. Bounded per call: at most SWEEP_BATCH rows of each
 * kind, so a long-neglected table cannot turn one sweep into a table scan that
 * blocks the pool. Call it on a timer; it is safe to call concurrently.
 *
 * Rows are kept for EXPIRED_RETENTION_SECS past expiry so a recently-expired
 * instance still validates as "expired" rather than "unknown_instance".
 *
 * The PRIVATE keys are not this module's to delete: they never leave the process
 * that generated them (see aiAgentKeys.ts, which sweeps its own store). Deleting
 * the row here removes only the public half and the registration.
 */
export async function sweepExpiredInstances(): Promise<SweepResult> {
  const nowMs = Date.now();
  const before = nonces.size;
  sweepNonces(nowMs);
  const noncesDropped = before - nonces.size;

  if (testInstances) {
    let dropped = 0;
    for (const [id, row] of testInstances) {
      const exp = parseTs(row.expiresAt);
      if (exp !== null && exp < nowMs - EXPIRED_RETENTION_SECS * 1000) {
        testInstances.delete(id);
        dropped++;
      }
    }
    return { instancesDropped: dropped, tokensDropped: 0, noncesDropped };
  }

  let tokensDropped = 0;
  let instancesDropped = 0;
  try {
    const tokRes: any = await db.execute(sql`
      DELETE FROM ai_agent_tokens
      WHERE token_id IN (
        SELECT token_id FROM ai_agent_tokens
        WHERE expires_at < NOW() - make_interval(secs => ${EXPIRED_RETENTION_SECS}::double precision)
        LIMIT ${SWEEP_BATCH}
      )
      RETURNING token_id
    `);
    tokensDropped = ((tokRes.rows ?? tokRes ?? []) as any[]).length;

    const instRes: any = await db.execute(sql`
      DELETE FROM ai_agent_instances
      WHERE instance_id IN (
        SELECT instance_id FROM ai_agent_instances
        WHERE expires_at < NOW() - make_interval(secs => ${EXPIRED_RETENTION_SECS}::double precision)
        LIMIT ${SWEEP_BATCH}
      )
      RETURNING instance_id
    `);
    instancesDropped = ((instRes.rows ?? instRes ?? []) as any[]).length;
  } catch (err: any) {
    // Housekeeping only. A failed sweep leaves expired rows in place; they still
    // fail every validation, so this costs storage, not safety.
    log.warn(`agent instance sweep failed: ${err?.message ?? String(err)}`);
  }

  if (instancesDropped || tokensDropped) {
    log.info(`agent identity sweep: ${instancesDropped} instances, ${tokensDropped} tokens dropped`);
  }
  return { instancesDropped, tokensDropped, noncesDropped };
}

// ── Test hooks ──────────────────────────────────────────────────────────────
// The decision logic above is pure apart from one instance read. These hooks
// replace that read so ordering, binding comparison and clock-skew behaviour can
// be tested without a database. Note that isRevoked() fails closed until the
// revocation mirror has loaded, so a test also calls __setRevocationsForTests([]).

export function __setInstancesForTests(rows: StoredInstance[]): void {
  testInstances = new Map(rows.map((r) => [r.instanceId, r]));
}

export function __resetInstancesForTests(): void {
  testInstances = null;
}

export function __resetNoncesForTests(): void {
  nonces.clear();
  lastNonceSweep = 0;
}
