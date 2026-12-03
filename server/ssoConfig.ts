/**
 * Per-tenant SSO / IdP configuration (DB-backed SAML 2.0 + OIDC).
 *
 * WHY THIS EXISTS
 * ---------------
 * Until now SSO was process-wide: server/samlAuth.ts read SAML_* env vars at
 * module load and server/auth.ts read OIDC_* / ISSUER_URL at module load. That
 * means ONE identity provider for the entire deployment and a process restart
 * for any change — which is fine for a single-org install and fatal for the
 * MSSP/multi-tenant story the product sells (docs/MSSP_BUSINESS_GUIDE.md): an
 * MSSP's customers each federate to their OWN Okta/Entra/ADFS tenant, and no
 * MSSP is going to restart the SIEM (dropping ingest) to onboard a customer.
 *
 * This module makes the IdP a per-tenant DATABASE row, resolved at login time,
 * with the credentials encrypted at rest and every mutation in the audit trail.
 *
 * THE FALLBACK CONTRACT (non-negotiable — read before changing anything)
 * ---------------------------------------------------------------------
 * A silent authentication break is the worst regression this codebase can ship:
 * the operator finds out when nobody can log in, and the fix requires the very
 * console they are locked out of. So the resolution rule is explicit and narrow:
 *
 *   1. A tenant that HAS a `sso_configs` row for a protocol uses that row —
 *      even when the row is `enabled = false`. A disabled row means "this tenant
 *      turned this IdP off"; falling back to the process env there would silently
 *      RE-ENABLE an IdP an admin just switched off. The DB row is authoritative.
 *   2. A tenant with NO row for a protocol falls back to the legacy env config
 *      (SAML_* / OIDC_*), byte-for-byte what samlAuth.ts / auth.ts read today.
 *      Every existing deployment therefore keeps working with zero changes, and
 *      an operator migrates tenant-by-tenant at their own pace.
 *   3. No row and no env config → null. Callers must treat null as "SSO is not
 *      configured for this tenant" and fail closed (503 / hide the SSO button) —
 *      never as "allow the login by some other means".
 *
 * Two failure modes sit either side of rule 2 and are deliberately NOT the same:
 *   - the sso_configs TABLE DOES NOT EXIST (the DDL never ran: restricted grants,
 *     a read-only replica, a migration not applied) is definitive evidence that
 *     no row exists, so it takes branch 2 and the env config keeps serving
 *     logins. Anything else would mean shipping this module turns every
 *     env-configured deployment's SSO off on upgrade.
 *   - any OTHER query failure leaves us unable to tell whether a row exists, so
 *     it returns null (branch 3, fail closed) rather than risk pointing a tenant
 *     at the deployment-wide IdP that is not theirs.
 *
 * `source` on every returned config records which of those branches produced it
 * ("database" | "env"), so a route, a log line, or an admin UI can always answer
 * "where did this IdP come from?" instead of guessing.
 *
 * SECURITY POSTURE
 * ----------------
 *  - sp_private_key and client_secret are AES-256-GCM encrypted at rest
 *    (security.encryptField) and MASKED in every read path that can reach an
 *    API response (maskSsoConfig). getSsoConfig() returns plaintext and is for
 *    the auth strategies ONLY — never hand its result to a route response.
 *  - Every query is tenant-scoped. The CRUD surface takes the tenant from the
 *    server-controlled session (req.tenantId, set by enforceTenantIsolation),
 *    NEVER from the request body: a tenant admin configuring another tenant's
 *    IdP is a full account-takeover of that tenant.
 *  - validateSsoConfig() rejects a config that would fail (or be unsafe) at
 *    login time rather than at 3am: unparseable IdP cert, non-https or
 *    SSRF-reachable issuer/discovery URLs, missing OIDC client secret, JIT
 *    provisioning with no email-domain allowlist, a default/group-mapped role
 *    above the low-privilege baseline. The provisioning-policy half of that list
 *    (JIT / allowlist / roles) applies to BOTH protocols: those are shared
 *    columns and both login paths provision users. Its ONE relaxation is that
 *    the DNS-dependent reachability checks become warnings for a DISABLED
 *    config, so turning a compromised or dead IdP OFF is never blocked by that
 *    IdP being unreachable — re-enabling it re-runs the full check.
 *  - An attacker-supplied issuer_url/discovery_url is an SSRF vector (the server
 *    fetches it during discovery), so both go through isPublicFetchUrlSafe and
 *    every fetch goes through safeFetchJson, which pins the validated IP to the
 *    socket and never follows redirects.
 *
 * ENV KNOBS INTRODUCED HERE (both default OFF, both documented)
 *   EXSIEM_ALLOW_INSECURE_SSO_URLS=true       — permit http:// IdP URLs (lab only;
 *                                               an AuthnRequest/authorization code
 *                                               over http is trivially interceptable)
 *   EXSIEM_ALLOW_UNSIGNED_SAML_ASSERTIONS=true — permit want_assertions_signed=false
 *                                               (an unsigned assertion is a forgeable
 *                                               login; there is no safe default here)
 *   SSO_CONFIG_CACHE_TTL_MS                    — per-tenant config cache TTL (default 30s)
 *   SSO_DEFAULT_TENANT_ID                      — tenant used when a request carries no
 *                                               usable tenant hint (falls back to
 *                                               SAML_DEFAULT_TENANT_ID, then DEFAULT_TENANT_ID)
 *
 * #StumpIndustriesLLC;)
 */

import { Router, type Request, type Response, type NextFunction, type RequestHandler } from "express";
import { X509Certificate, createPrivateKey } from "crypto";
import { sql } from "drizzle-orm";
import { db, pool } from "./db";
import { createChildLogger } from "./logger";
import {
  encryptField, decryptField, isEncrypted,
  auditLog, SecurityEvents,
  enforceTenantIsolation as defaultEnforceTenantIsolation,
  apiLimiter as defaultApiLimiter,
} from "./security";
import { requireAdmin as defaultRequireAdmin } from "./rbac";
import { isPublicFetchUrlSafe, safeFetchJson } from "./lib/ssrfGuard";
import { DEFAULT_TENANT_ID } from "@shared/schema";

import { providerConfigProblems } from "@shared/ssoProviders";
import { credentialMustBeReentered, movedDestination } from "./lib/credentialDestination";

const log = createChildLogger("sso-config");

// ── Types ─────────────────────────────────────────────────────────────────────

export type SsoProtocol = "saml" | "oidc";

/** Where a resolved config came from — see "THE FALLBACK CONTRACT" above. */
export type SsoConfigSource = "database" | "env";

/**
 * Claim/attribute names to read out of the IdP assertion or id_token. Stored as
 * jsonb so an IdP with non-standard attribute URIs (ADFS emits the full
 * http://schemas.xmlsoap.org/... URIs, Entra emits its own set) is a config
 * change, not a code change.
 */
export interface SsoAttributeMapping {
  email?: string;
  firstName?: string;
  lastName?: string;
  groups?: string;
  role?: string;
}

export interface SsoConfig {
  id: string;
  tenantId: string;
  protocol: SsoProtocol;
  enabled: boolean;
  displayName: string | null;
  /**
   * Hostname (or first DNS label) this tenant's portal is served on, used by
   * resolveSsoForRequest to map an incoming request to a tenant in an MSSP
   * deployment (acme.siem.example.com → the Acme tenant). Optional; a
   * deployment that routes by explicit tenant id never needs it.
   */
  hostHint: string | null;
  /** SP Assertion Consumer Service / OIDC redirect URI. Null → the process default. */
  callbackUrl: string | null;

  // ── SAML ────────────────────────────────────────────────────────────────────
  entryPoint: string | null;          // IdP SSO URL (where the browser is redirected)
  issuer: string | null;              // OUR entity ID as the SP
  idpCert: string | null;             // IdP signing certificate (PEM or bare base64)
  wantAssertionsSigned: boolean;
  signatureAlgorithm: string | null;  // sha256 | sha512 (our AuthnRequest signing)
  spPrivateKey: string | null;        // SECRET — encrypted at rest, masked on read
  nameIdFormat: string | null;
  attributeMapping: SsoAttributeMapping;

  // ── OIDC ────────────────────────────────────────────────────────────────────
  issuerUrl: string | null;
  clientId: string | null;
  clientSecret: string | null;        // SECRET — encrypted at rest, masked on read
  scopes: string[];
  discoveryUrl: string | null;
  allowedEmailDomains: string[];
  jitProvisioning: boolean;
  /**
   * May a FIRST login through this IdP bind, by e-mail, onto an existing
   * ExSIEM account that has no SSO link yet? Even when true the binding is
   * refused for a password account, a superadmin, an account outside this
   * tenant, or a role above provisionableCeiling(). Once linked, logins bind by
   * (config, subject) and this flag no longer matters. Default true so an
   * install that pre-dates the link table keeps signing its SSO users in.
   */
  allowEmailAutoLink: boolean;
  defaultRole: string | null;
  groupToRoleMap: Record<string, string>;

  createdAt: Date | null;
  updatedAt: Date | null;
  /** "database" for a stored row, "env" for the legacy process-wide fallback. */
  source: SsoConfigSource;
}

/** Create/update payload. Every field except tenantId/protocol is optional. */
export interface SsoConfigInput {
  tenantId: string;
  protocol: SsoProtocol;
  enabled?: boolean;
  displayName?: string | null;
  hostHint?: string | null;
  callbackUrl?: string | null;
  entryPoint?: string | null;
  issuer?: string | null;
  idpCert?: string | null;
  wantAssertionsSigned?: boolean;
  signatureAlgorithm?: string | null;
  spPrivateKey?: string | null;
  nameIdFormat?: string | null;
  attributeMapping?: SsoAttributeMapping;
  issuerUrl?: string | null;
  clientId?: string | null;
  clientSecret?: string | null;
  scopes?: string[];
  discoveryUrl?: string | null;
  allowedEmailDomains?: string[];
  jitProvisioning?: boolean;
  allowEmailAutoLink?: boolean;
  defaultRole?: string | null;
  groupToRoleMap?: Record<string, string>;
}

export interface SsoValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

export interface SsoTestCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface SsoTestResult {
  success: boolean;
  protocol: SsoProtocol;
  message: string;
  checks: SsoTestCheck[];
  /** Populated for SAML when the IdP certificate parsed. */
  certificate?: {
    subject: string;
    issuer: string;
    validFrom: string;
    validTo: string;
    daysLeft: number;
    expired: boolean;
    fingerprint256: string;
  };
  /** Populated for OIDC when discovery succeeded (endpoint URLs only, no secrets). */
  discovery?: {
    issuer?: string;
    authorization_endpoint?: string;
    token_endpoint?: string;
    jwks_uri?: string;
    userinfo_endpoint?: string;
    end_session_endpoint?: string;
  };
  durationMs: number;
}

export interface SsoResolution {
  tenantId: string;
  matchedBy: "tenant_id" | "host_hint" | "host_label" | "env_default_tenant" | "default_tenant";
  /** Enabled SAML config for the resolved tenant (DB row or env fallback), else null. */
  saml: SsoConfig | null;
  /** Enabled OIDC config for the resolved tenant (DB row or env fallback), else null. */
  oidc: SsoConfig | null;
  /**
   * True when a host hint was supplied but the lookup FAILED (as opposed to
   * finding nothing), so `tenantId` is the default tenant by fallback and not by
   * evidence. Callers must not log a user in against a degraded resolution — see
   * resolveSsoForRequest.
   */
  degraded: boolean;
}

// ── Constants ─────────────────────────────────────────────────────────────────

/**
 * Mask sentinel for secret fields in API responses. Same shape as the EDR
 * collector masking in routes.ts ("***") so the client can use one convention:
 * a field equal to the sentinel on a PUT means "leave the stored secret alone".
 */
export const SSO_MASK = "***";

/** Columns holding a credential — encrypted at rest, masked on every read path. */
export const SSO_SECRET_FIELDS = ["spPrivateKey", "clientSecret"] as const;

/**
 * Roles an IdP may provision or map a group to. `superadmin` is deliberately
 * absent: it carries CROSS-TENANT authority, so allowing an IdP group claim
 * (an attribute the customer's IdP admin controls, and in some IdPs the user
 * themselves can influence) to grant it would let a tenant escalate out of its
 * own tenancy. `admin` is permitted because tenant-admin-by-group is a real
 * enterprise requirement, but validateSsoConfig warns about it.
 */
const PROVISIONABLE_ROLES = new Set(["viewer", "analyst", "content_developer", "admin"]);
/**
 * Roles a brand-new JIT user may be created as. Mirrors auth.ts's OIDC_DEFAULT_ROLE
 * clamp ("viewer" default, clamped to the low-privilege set so an env typo can't
 * mass-provision admins) — the DB path must not be a weaker door than the env path.
 */
const JIT_DEFAULT_ROLES = new Set(["viewer", "analyst", "content_developer"]);

/** node-saml accepts sha1|sha256|sha512; sha1 is refused (collision-weak). */
const SIGNATURE_ALGORITHMS = new Set(["sha256", "sha512"]);

const ALLOW_INSECURE_SSO_URLS = () => process.env.EXSIEM_ALLOW_INSECURE_SSO_URLS === "true";
const ALLOW_UNSIGNED_SAML = () => process.env.EXSIEM_ALLOW_UNSIGNED_SAML_ASSERTIONS === "true";

// ── Schema (runtime-ensured; shared/schema.ts is not touched) ─────────────────

const CREATE_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS sso_configs (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id              TEXT NOT NULL,
    protocol               TEXT NOT NULL,
    enabled                BOOLEAN NOT NULL DEFAULT false,
    display_name           TEXT,
    host_hint              TEXT,
    callback_url           TEXT,
    entry_point            TEXT,
    issuer                 TEXT,
    idp_cert               TEXT,
    want_assertions_signed BOOLEAN NOT NULL DEFAULT true,
    signature_algorithm    TEXT DEFAULT 'sha256',
    sp_private_key         TEXT,
    name_id_format         TEXT,
    attribute_mapping      JSONB NOT NULL DEFAULT '{}'::jsonb,
    issuer_url             TEXT,
    client_id              TEXT,
    client_secret          TEXT,
    scopes                 JSONB NOT NULL DEFAULT '[]'::jsonb,
    discovery_url          TEXT,
    allowed_email_domains  JSONB NOT NULL DEFAULT '[]'::jsonb,
    jit_provisioning       BOOLEAN NOT NULL DEFAULT false,
    default_role           TEXT DEFAULT 'viewer',
    group_to_role_map      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by             TEXT,
    updated_by             TEXT
  );
`;

// Idempotent ALTERs so an install that created the table from an earlier build
// gains later columns without a manual migration (same approach as
// apiKeyService.ensureApiKeyColumns / azureEventHub).
const ALTER_SQL = [
  `ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS host_hint TEXT`,
  `ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS callback_url TEXT`,
  `ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS name_id_format TEXT`,
  `ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS signature_algorithm TEXT DEFAULT 'sha256'`,
  `ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS group_to_role_map JSONB NOT NULL DEFAULT '{}'::jsonb`,
  `ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS created_by TEXT`,
  `ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS updated_by TEXT`,
  // Review D-06: per-config switch for first-login e-mail auto-link. NOT NULL
  // DEFAULT true so rows written before the column existed keep their users
  // signing in; the link table then takes over from the first login on.
  `ALTER TABLE sso_configs ADD COLUMN IF NOT EXISTS allow_email_auto_link BOOLEAN NOT NULL DEFAULT true`,
];

// One IdP per protocol per tenant. This UNIQUE index is the thing that makes
// "which SAML config applies to this tenant?" a question with exactly one answer
// — without it, two half-configured rows would make login non-deterministic
// (whichever the planner returned first), which is the worst kind of auth bug:
// intermittent and unreproducible.
const INDEX_SQL = [
  `CREATE UNIQUE INDEX IF NOT EXISTS sso_configs_tenant_protocol_uniq ON sso_configs (tenant_id, protocol)`,
  // Two DIFFERENT tenants must not claim the same portal hostname for the same
  // protocol — that would make host-based tenant resolution ambiguous, i.e. a
  // login could land in the wrong tenant. (resolveSsoForRequest ALSO refuses an
  // ambiguous host at read time, because this index cannot exist on installs
  // where a duplicate already slipped in before it was added.)
  `CREATE UNIQUE INDEX IF NOT EXISTS sso_configs_host_protocol_uniq ON sso_configs (lower(host_hint), protocol) WHERE host_hint IS NOT NULL`,
  `CREATE INDEX IF NOT EXISTS sso_configs_tenant_idx ON sso_configs (tenant_id)`,
];

let _schemaEnsured = false;
let _schemaEnsuring: Promise<void> | null = null;
let _schemaFailedAt = 0;
let _schemaFailure: string | null = null;

/**
 * How long to wait before re-attempting the DDL after a failure. Without a
 * cooldown, an install whose DB role cannot run DDL (restricted grants, a
 * read-only replica, a not-yet-applied migration) re-issues CREATE TABLE + 7
 * ALTERs + 3 CREATE INDEXes on EVERY call — and getSsoConfig sits on the LOGIN
 * path, so that is 11 failing statements plus 11 warn lines per authentication
 * attempt. A config-table permission problem must not escalate into a database
 * and log-volume incident.
 */
const SCHEMA_RETRY_COOLDOWN_MS = 60_000;

/**
 * Why the sso_configs table is unavailable, or null when it is fine. Exposed so
 * an admin surface can SAY "the SSO configuration table could not be created"
 * instead of showing an empty list that reads as "no configurations".
 */
export function ssoSchemaFailureReason(): string | null {
  return _schemaEnsured ? null : _schemaFailure;
}

/**
 * Create the table/indexes if missing. Idempotent, lazily called by every entry
 * point, and single-flighted so a burst of concurrent logins doesn't fire N
 * concurrent CREATEs. Failures are logged and swallowed: a DDL permission
 * problem must degrade to "no DB configs, env fallback still works" (which
 * getSsoConfig implements by treating a missing table as a definitive "no row")
 * rather than taking down authentication.
 */
export async function ensureSsoConfigSchema(): Promise<void> {
  if (_schemaEnsured) return;
  if (_schemaEnsuring) return _schemaEnsuring;
  // Inside the post-failure cooldown, do not retry — return immediately so the
  // caller's own query runs (and fails fast) instead of paying for the DDL again.
  if (_schemaFailedAt && Date.now() - _schemaFailedAt < SCHEMA_RETRY_COOLDOWN_MS) return;
  _schemaEnsuring = (async () => {
    try {
      await db.execute(sql.raw(CREATE_TABLE_SQL));
      for (const stmt of ALTER_SQL) {
        try { await db.execute(sql.raw(stmt)); } catch (e: any) {
          log.warn(`sso_configs ALTER skipped (${stmt}): ${e?.message ?? String(e)}`);
        }
      }
      for (const stmt of INDEX_SQL) {
        try { await db.execute(sql.raw(stmt)); } catch (e: any) {
          // A duplicate-row conflict here is real information: it means two rows
          // already contend for one (tenant, protocol) or one hostname, so log it
          // loudly rather than pretending the constraint exists.
          log.warn(`sso_configs index not created (${stmt}): ${e?.message ?? String(e)}`);
        }
      }
      _schemaEnsured = true;
      _schemaFailedAt = 0;
      _schemaFailure = null;
    } catch (err: any) {
      _schemaFailedAt = Date.now();
      _schemaFailure = err?.message ?? String(err);
      log.warn(
        `sso_configs table setup warning (retrying in ${Math.round(SCHEMA_RETRY_COOLDOWN_MS / 1000)}s; tenants fall back to the SAML_*/OIDC_* environment configuration until it succeeds): ${_schemaFailure}`,
        { stack: err?.stack },
      );
    } finally {
      _schemaEnsuring = null;
    }
  })();
  return _schemaEnsuring;
}

/**
 * True when a query error means "the sso_configs table is not there" — which is
 * DEFINITIVE evidence that no row exists, as opposed to a transient failure
 * where we cannot know. Mirrors the 42P01 handling used elsewhere in the
 * codebase (routes.ts asset_risk_scores), including the drizzle `cause`
 * wrapping of the underlying pg error.
 */
function isMissingTableError(err: any): boolean {
  const code = err?.code ?? err?.cause?.code;
  return code === "42P01" || /relation .*sso_configs.* does not exist/i.test(String(err?.message ?? ""));
}

// ── Row mapping / crypto ──────────────────────────────────────────────────────

/**
 * Decrypt a stored credential, tolerating BOTH a legacy plaintext value (rows
 * written before encryption, or hand-inserted by an operator) and a ciphertext
 * we can no longer open (FIELD_ENCRYPTION_KEY rotated). Returning the raw value
 * on failure matches edrCollectors.safeDecrypt: a decrypt error must not brick
 * every login for the tenant — the strategy will fail with the IdP's own error,
 * which is far easier to diagnose than a 500 from the config loader.
 */
function safeDecrypt(value: string | null | undefined): string | null {
  if (!value) return null;
  try {
    return isEncrypted(value) ? decryptField(value) : value;
  } catch {
    return value;
  }
}

function encryptSecret(value: string | null | undefined): string | null {
  if (value === null || value === undefined || value === "") return null;
  return isEncrypted(value) ? value : encryptField(value);
}

/** jsonb comes back parsed from pg, but tolerate a string (older drivers/casts). */
function asObject(v: unknown): Record<string, any> {
  if (v && typeof v === "object" && !Array.isArray(v)) return v as Record<string, any>;
  if (typeof v === "string" && v.trim()) {
    try {
      const p = JSON.parse(v);
      return p && typeof p === "object" && !Array.isArray(p) ? p : {};
    } catch { return {}; }
  }
  return {};
}

function asStringArray(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x)).filter(Boolean);
  if (typeof v === "string" && v.trim()) {
    try {
      const p = JSON.parse(v);
      if (Array.isArray(p)) return p.map((x) => String(x)).filter(Boolean);
    } catch { /* fall through to delimiter-splitting */ }
    // Split on commas AND whitespace. OIDC scopes are SPACE-delimited everywhere
    // an operator will have copied them from (the spec, every IdP console), so
    // pasting "openid email profile" must not become the single bogus scope
    // "openid email profile" — which would then fail the openid check and send
    // an admin hunting a validation error they cannot see the cause of.
    return v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  }
  return [];
}

function rowToSsoConfig(row: Record<string, unknown>): SsoConfig {
  return {
    id: String(row.id),
    tenantId: String(row.tenant_id ?? ""),
    protocol: (String(row.protocol) === "oidc" ? "oidc" : "saml") as SsoProtocol,
    enabled: Boolean(row.enabled),
    displayName: (row.display_name as string | null) ?? null,
    hostHint: (row.host_hint as string | null) ?? null,
    callbackUrl: (row.callback_url as string | null) ?? null,
    entryPoint: (row.entry_point as string | null) ?? null,
    issuer: (row.issuer as string | null) ?? null,
    idpCert: (row.idp_cert as string | null) ?? null,
    // ONLY an explicit false disables signature checking. Boolean(row.x) would map
    // a SQL NULL (a column added by an out-of-band migration, or a row inserted by
    // hand) to `false` — i.e. silently accepting UNSIGNED assertions, which is a
    // forgeable login. Anything that is not literally false fails CLOSED to true.
    wantAssertionsSigned: row.want_assertions_signed === false || row.want_assertions_signed === "f" ? false : true,
    signatureAlgorithm: (row.signature_algorithm as string | null) ?? "sha256",
    spPrivateKey: safeDecrypt(row.sp_private_key as string | null),
    nameIdFormat: (row.name_id_format as string | null) ?? null,
    attributeMapping: asObject(row.attribute_mapping) as SsoAttributeMapping,
    issuerUrl: (row.issuer_url as string | null) ?? null,
    clientId: (row.client_id as string | null) ?? null,
    clientSecret: safeDecrypt(row.client_secret as string | null),
    scopes: asStringArray(row.scopes),
    discoveryUrl: (row.discovery_url as string | null) ?? null,
    allowedEmailDomains: asStringArray(row.allowed_email_domains).map((d) => d.toLowerCase()),
    jitProvisioning: Boolean(row.jit_provisioning),
    // Only an explicit false disables e-mail auto-link (a NULL from a row that
    // pre-dates the column means "unchanged behaviour", i.e. allowed).
    allowEmailAutoLink: row.allow_email_auto_link === false || row.allow_email_auto_link === "f" ? false : true,
    defaultRole: (row.default_role as string | null) ?? "viewer",
    groupToRoleMap: asObject(row.group_to_role_map) as Record<string, string>,
    createdAt: row.created_at ? new Date(row.created_at as string) : null,
    updatedAt: row.updated_at ? new Date(row.updated_at as string) : null,
    source: "database",
  };
}

function rowsOf(result: unknown): Record<string, unknown>[] {
  if (Array.isArray(result)) return result as Record<string, unknown>[];
  const r = (result as any)?.rows;
  return Array.isArray(r) ? r : [];
}

/**
 * Strip every credential from a config before it can reach an API response.
 * A masked field is `SSO_MASK` when a secret IS stored and `null` when it is
 * not — so the UI can distinguish "configured, hidden" from "never set", which
 * is exactly the distinction an admin needs when debugging a failing login.
 */
export function maskSsoConfig(cfg: SsoConfig): SsoConfig {
  return {
    ...cfg,
    spPrivateKey: cfg.spPrivateKey ? SSO_MASK : null,
    clientSecret: cfg.clientSecret ? SSO_MASK : null,
  };
}

/**
 * The admin-facing shape: masked, plus the computed login endpoints an IdP
 * administrator has to register (per-config ACS / redirect URI, SP metadata,
 * start URL). Computed on read so a PUBLIC_BASE_URL change is reflected at once.
 */
export function describeSsoConfig(cfg: SsoConfig): SsoConfig & { endpoints: ReturnType<typeof ssoEndpoints> } {
  return { ...maskSsoConfig(cfg), endpoints: ssoEndpoints(cfg) };
}

// ── Env fallback (see "THE FALLBACK CONTRACT" at the top) ─────────────────────

function envList(name: string): string[] {
  return (process.env[name] || "").split(",").map((s) => s.trim()).filter(Boolean);
}

/**
 * The legacy process-wide SAML config, expressed as an SsoConfig. Field-for-field
 * the same env vars server/samlAuth.ts reads today (SAML_ENABLED, SAML_ENTRY_POINT,
 * SAML_ISSUER, SAML_CALLBACK_URL, SAML_CERT, SAML_PRIVATE_KEY, SAML_*_CLAIM), so a
 * deployment that never touches the new UI behaves exactly as before.
 *
 * Returns null unless the env config is actually usable — mirroring
 * samlAuth.isSamlEnabled(), which requires enabled + entry point + cert. A half-set
 * env must not masquerade as a configured IdP.
 */
export function envSamlConfig(tenantId: string): SsoConfig | null {
  const enabled = process.env.SAML_ENABLED === "true";
  const entryPoint = process.env.SAML_ENTRY_POINT || "";
  const cert = process.env.SAML_CERT || "";
  if (!enabled || !entryPoint || !cert) return null;
  return {
    id: `env:saml`,
    tenantId,
    protocol: "saml",
    enabled: true,
    displayName: "Environment SAML (legacy)",
    hostHint: null,
    callbackUrl: process.env.SAML_CALLBACK_URL || "/api/auth/saml/callback",
    entryPoint,
    issuer: process.env.SAML_ISSUER || "exsiem-sp",
    idpCert: cert,
    // samlAuth.ts hardcodes wantAssertionsSigned:true — keep that posture.
    wantAssertionsSigned: true,
    signatureAlgorithm: "sha256",
    spPrivateKey: process.env.SAML_PRIVATE_KEY || null,
    nameIdFormat: process.env.SAML_NAME_ID_FORMAT || null,
    attributeMapping: {
      email: process.env.SAML_EMAIL_CLAIM || "email",
      firstName: process.env.SAML_FIRSTNAME_CLAIM || "firstName",
      lastName: process.env.SAML_LASTNAME_CLAIM || "lastName",
      role: process.env.SAML_ROLE_CLAIM || "role",
    },
    issuerUrl: null,
    clientId: null,
    clientSecret: null,
    scopes: [],
    discoveryUrl: null,
    allowedEmailDomains: [],
    jitProvisioning: true, // samlAuth.ts JIT-provisions unknown emails as analyst
    allowEmailAutoLink: true,
    defaultRole: "analyst",
    groupToRoleMap: {},
    createdAt: null,
    updatedAt: null,
    source: "env",
  };
}

/**
 * The legacy process-wide OIDC config, expressed as an SsoConfig. Same env vars
 * server/auth.ts reads (OIDC_DOMAINS gates it, ISSUER_URL defaults to Google
 * exactly as auth.ts does, OIDC_CLIENT_ID/SECRET, OIDC_ALLOWED_EMAIL_DOMAINS,
 * OIDC_DEFAULT_ROLE), so an existing OIDC deployment is unchanged.
 *
 * NOTE on allowedEmailDomains: auth.ts treats an EMPTY list as "no restriction".
 * That legacy behavior is preserved for env-sourced configs only — see
 * isEmailDomainAllowed(), which fails CLOSED for database-sourced configs.
 */
export function envOidcConfig(tenantId: string): SsoConfig | null {
  const domains = process.env.OIDC_DOMAINS || "";
  if (!domains.trim()) return null;
  const primaryDomain = domains.split(",")[0].trim();
  const defaultRole = (() => {
    const r = (process.env.OIDC_DEFAULT_ROLE || "viewer").trim();
    return JIT_DEFAULT_ROLES.has(r) ? r : "viewer";
  })();
  return {
    id: `env:oidc`,
    tenantId,
    protocol: "oidc",
    enabled: true,
    displayName: "Environment OIDC (legacy)",
    hostHint: primaryDomain || null,
    callbackUrl: primaryDomain ? `https://${primaryDomain}/api/callback` : null,
    entryPoint: null,
    issuer: null,
    idpCert: null,
    wantAssertionsSigned: true,
    signatureAlgorithm: null,
    spPrivateKey: null,
    nameIdFormat: null,
    attributeMapping: {},
    issuerUrl: process.env.ISSUER_URL || "https://accounts.google.com",
    clientId: process.env.OIDC_CLIENT_ID || null,
    clientSecret: process.env.OIDC_CLIENT_SECRET || null,
    scopes: ["openid", "email", "profile", "offline_access"],
    discoveryUrl: null,
    allowedEmailDomains: envList("OIDC_ALLOWED_EMAIL_DOMAINS").map((d) => d.toLowerCase()),
    jitProvisioning: true, // auth.ts upsertUser JIT-provisions on first login
    allowEmailAutoLink: true,
    defaultRole,
    groupToRoleMap: {},
    createdAt: null,
    updatedAt: null,
    source: "env",
  };
}

/** The env fallback for a protocol, or null when the env doesn't configure it. */
export function envSsoConfig(tenantId: string, protocol: SsoProtocol): SsoConfig | null {
  return protocol === "saml" ? envSamlConfig(tenantId) : envOidcConfig(tenantId);
}

// ── Resolution cache ──────────────────────────────────────────────────────────
//
// getSsoConfig is called on the LOGIN path, so it must not add a DB round trip to
// every SSO redirect/callback. A short TTL keeps it fast while bounding staleness;
// mutations invalidate the entry immediately in the process that made them.
//
// Multi-worker honesty: ExSIEM runs clustered, and this cache is per-process, so a
// config change made on worker A is visible to worker B within SSO_CONFIG_CACHE_TTL_MS
// (default 30s), not instantly. That is an acceptable and DOCUMENTED window for an
// admin-initiated IdP change; it is NOT a security control (authorization is always
// re-read from the DB per request in auth.ts).

interface CacheEntry { cfg: SsoConfig | null; at: number }
const _cache = new Map<string, CacheEntry>();
/** Login-path cache keyed by config id (see getSsoConfigForLogin). */
const _byIdCache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = (() => {
  const n = parseInt(process.env.SSO_CONFIG_CACHE_TTL_MS ?? "30000", 10);
  return Number.isFinite(n) && n >= 0 ? n : 30_000;
})();

function cacheKey(tenantId: string, protocol: SsoProtocol): string {
  return `${tenantId}|${protocol}`;
}

/** Drop cached configs. No args = everything; tenant only = both protocols. */
export function invalidateSsoConfigCache(tenantId?: string, protocol?: SsoProtocol): void {
  // The by-id cache is small (one entry per stored config) and every mutation
  // goes through here, so it is simply dropped wholesale rather than tracked
  // per tenant — a stale login-path config is the one thing this must not keep.
  _byIdCache.clear();
  if (!tenantId) { _cache.clear(); return; }
  if (protocol) { _cache.delete(cacheKey(tenantId, protocol)); return; }
  _cache.delete(cacheKey(tenantId, "saml"));
  _cache.delete(cacheKey(tenantId, "oidc"));
}

// ── Resolution helpers ────────────────────────────────────────────────────────

/**
 * The config that applies to (tenantId, protocol), with SECRETS IN PLAINTEXT.
 *
 * For the auth strategies — never return this from an HTTP handler; use
 * maskSsoConfig() (the CRUD router already does).
 *
 * Resolution, in order (see "THE FALLBACK CONTRACT" at the top of the file):
 *   DB row for this tenant   → returned as-is, INCLUDING when enabled=false
 *                              (a disabled row means "off", not "use the env")
 *   no DB row                → the legacy SAML_* / OIDC_* env config, source:"env"
 *   neither                  → null
 *
 * A DB error is NOT treated as "no row": that would silently swap a tenant's IdP
 * for the deployment-wide env one during a transient outage. We fall back to env
 * when the query definitively returned zero rows — or when the table itself does
 * not exist, which is equally definitive evidence that no row exists and is what
 * keeps an env-configured install working when the DDL cannot run (see THE
 * FALLBACK CONTRACT). Every other error returns null, uncached.
 */
export async function getSsoConfig(tenantId: string, protocol: SsoProtocol): Promise<SsoConfig | null> {
  if (!tenantId) return null;
  const key = cacheKey(tenantId, protocol);
  const hit = _cache.get(key);
  if (hit && CACHE_TTL_MS > 0 && Date.now() - hit.at < CACHE_TTL_MS) return hit.cfg;

  await ensureSsoConfigSchema();
  let cfg: SsoConfig | null = null;
  try {
    const rows = rowsOf(await db.execute(sql`
      SELECT * FROM sso_configs WHERE tenant_id = ${tenantId} AND protocol = ${protocol} LIMIT 1
    `));
    if (rows.length > 0) {
      cfg = rowToSsoConfig(rows[0]);
    } else {
      cfg = envSsoConfig(tenantId, protocol);
    }
  } catch (err: any) {
    if (isMissingTableError(err)) {
      // The table is NOT THERE (the DDL never ran — restricted grants, a
      // read-only replica, a migration not applied). That is definitive evidence
      // that this tenant has no row, which is precisely the "no row" branch of
      // the fallback contract, so the legacy SAML_*/OIDC_* env configuration must
      // keep serving logins. Returning null here instead would take SSO down
      // deployment-wide the moment this module is wired into the login path —
      // the exact silent authentication break this file's header exists to
      // prevent, and the one an operator can least recover from (the fix lives
      // behind the console they can no longer sign in to).
      cfg = envSsoConfig(tenantId, protocol);
      log.warn(
        `sso_configs table is unavailable (${err?.message ?? String(err)}); tenant=${tenantId} protocol=${protocol} is being served by the ${cfg ? "SAML_*/OIDC_* environment configuration" : "no configuration (env fallback is also unset)"}`,
      );
    } else {
      // Any OTHER failure — connection reset, timeout, permission denied on an
      // existing table — leaves us genuinely unable to tell whether a row exists.
      // Returning the env config there could point a tenant at the WRONG IdP
      // mid-outage, so return null (fail closed: "SSO unavailable right now")
      // WITHOUT caching it, so the next attempt re-reads instead of pinning the
      // outage for a whole TTL.
      log.error(`sso_configs lookup failed for tenant=${tenantId} protocol=${protocol}: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return null;
    }
  }

  if (CACHE_TTL_MS > 0) _cache.set(key, { cfg, at: Date.now() });
  return cfg;
}

/**
 * Like getSsoConfig but returns null unless the config is ENABLED. This is what
 * a login route wants: "is there a live IdP for this tenant?".
 */
export async function getActiveSsoConfig(tenantId: string, protocol: SsoProtocol): Promise<SsoConfig | null> {
  const cfg = await getSsoConfig(tenantId, protocol);
  return cfg && cfg.enabled ? cfg : null;
}

/**
 * A stored, ENABLED config looked up by its id, for the per-config login
 * routes (/api/auth/sso/:configId/...). Deliberately unscoped by tenant — the
 * caller is an unauthenticated browser mid-login and the id is the whole
 * binding: the strategy built from THIS row is the only one that will verify
 * the assertion or id_token that arrives at this row's callback URL.
 *
 * Returns null for a malformed id, an unknown id, a DISABLED row (a disabled
 * IdP must not authenticate anyone, and must not fall back to the env config —
 * see THE FALLBACK CONTRACT), or any DB error (fail closed, uncached). Secrets
 * are in plaintext: never hand the result to a response.
 */
export async function getSsoConfigForLogin(id: string): Promise<SsoConfig | null> {
  if (!isUuid(id)) return null;
  const key = id.toLowerCase();
  const hit = _byIdCache.get(key);
  if (hit && CACHE_TTL_MS > 0 && Date.now() - hit.at < CACHE_TTL_MS) return hit.cfg;
  await ensureSsoConfigSchema();
  try {
    const rows = rowsOf(await db.execute(sql`
      SELECT * FROM sso_configs WHERE id = ${id}::uuid AND enabled = true LIMIT 1
    `));
    const cfg = rows.length ? rowToSsoConfig(rows[0]) : null;
    if (CACHE_TTL_MS > 0) _byIdCache.set(key, { cfg, at: Date.now() });
    return cfg;
  } catch (err: any) {
    if (isMissingTableError(err)) return null;
    log.error(`sso_configs lookup by id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return null;
  }
}

const EMAIL_DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

/**
 * "Email-first" discovery: which ENABLED stored configs list this e-mail
 * domain in allowed_email_domains?
 *
 * The answer is a function of CONFIGURATION only — never of whether an account
 * with that address exists — so a login page can ask it before any session
 * exists without turning the endpoint into a user-enumeration oracle. A domain
 * claimed by MORE THAN ONE tenant resolves to nothing (with a warning): routing
 * a user to whichever IdP the planner returned first could land them in the
 * wrong customer's tenant, and "no SSO for this domain" is the safe answer.
 * Env-configured providers are not discoverable here — they are already
 * offered to every login page through getPublicSsoStatus.
 */
export async function findSsoConfigsForEmailDomain(domainRaw: string): Promise<SsoConfig[]> {
  const domain = String(domainRaw ?? "").trim().toLowerCase();
  if (!domain || !EMAIL_DOMAIN_RE.test(domain)) return [];
  await ensureSsoConfigSchema();
  let rows: Record<string, unknown>[];
  try {
    rows = rowsOf(await db.execute(sql`
      SELECT * FROM sso_configs
      WHERE enabled = true
        AND allowed_email_domains @> ${JSON.stringify([domain])}::jsonb
      ORDER BY protocol ASC
      LIMIT 10
    `));
  } catch (err: any) {
    if (!isMissingTableError(err)) {
      log.error(`SSO e-mail-domain discovery failed for '${domain}': ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
    return [];
  }
  const tenants = new Set(rows.map((r) => String(r.tenant_id ?? "")));
  if (tenants.size > 1) {
    log.warn(`SSO e-mail domain '${domain}' is listed by ${tenants.size} tenants — refusing to guess; discovery offers no provider`);
    return [];
  }
  return rows.map(rowToSsoConfig);
}

// ── Role ceilings (review D-06) ───────────────────────────────────────────────

/** Privilege order used for ceiling comparisons. superadmin is above every ceiling. */
const ROLE_RANK: Record<string, number> = { viewer: 0, analyst: 1, content_developer: 2, admin: 3 };

/** Rank of a role; unknown roles rank as viewer, superadmin as +Infinity. */
export function roleRank(role: string | null | undefined): number {
  const r = String(role ?? "").trim();
  if (r === "superadmin") return Number.POSITIVE_INFINITY;
  return ROLE_RANK[r] ?? 0;
}

/**
 * The HIGHEST role this config can hand out on its own: the clamped default
 * role, or the most privileged role its admin-configured group map can reach.
 * An e-mail auto-link onto an existing account is refused above this line —
 * a tenant's IdP may only take over accounts it could have created itself, so
 * an admin/superadmin that was granted in-app can never be captured by
 * whoever controls (or can edit their own e-mail at) that tenant's directory.
 * Never "superadmin": mapGroupsToRole cannot produce it and the default is
 * clamped to the JIT set.
 */
export function provisionableCeiling(cfg: SsoConfig): string {
  let best = clampProvisioningRole(cfg.defaultRole);
  for (const role of Object.values(cfg.groupToRoleMap ?? {})) {
    const r = String(role ?? "").trim();
    if (PROVISIONABLE_ROLES.has(r) && roleRank(r) > roleRank(best)) best = r;
  }
  return best;
}

/** True when `role` is at or below `ceiling` (superadmin never is). */
export function roleWithinCeiling(role: string | null | undefined, ceiling: string): boolean {
  return roleRank(role) <= roleRank(ceiling);
}

// ── Per-config login endpoints ────────────────────────────────────────────────
//
// A stored config's callback is a PER-CONFIG path. The config id in the path is
// what binds an inbound assertion / authorization code to exactly one stored
// configuration: the strategy for that id is the only one that will verify it,
// so an assertion minted for tenant A's IdP cannot be presented at tenant B's
// callback and be judged by B's rules. (The env-configured platform default
// keeps its historical /api/auth/saml/callback and /api/callback.)

/** Root-relative callback (ACS / redirect URI) path for a stored config. */
export function ssoCallbackPath(cfg: Pick<SsoConfig, "id">): string {
  return `/api/auth/sso/${cfg.id}/callback`;
}

/**
 * The public origin (scheme + host[:port]) the IdP will send the browser back
 * to. An absolute `callbackUrl` on the row supplies it (only its ORIGIN is
 * honoured — the path is always the per-config one above), otherwise
 * PUBLIC_BASE_URL. Empty when neither is set: the endpoints are then
 * root-relative, which is enough for an IdP-initiated POST but not for the
 * AssertionConsumerServiceURL / redirect_uri an SP-initiated request must
 * carry — which is why the docs list PUBLIC_BASE_URL as required for
 * per-tenant SSO.
 */
export function ssoPublicOrigin(cfg: Pick<SsoConfig, "callbackUrl">): string {
  for (const candidate of [cfg.callbackUrl, process.env.PUBLIC_BASE_URL]) {
    const v = String(candidate ?? "").trim();
    if (!v || !/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) continue;
    try { return new URL(v).origin; } catch { /* try the next */ }
  }
  return "";
}

/** Absolute (when an origin is known) callback URL to register at the IdP. */
export function ssoCallbackUrl(cfg: Pick<SsoConfig, "id" | "callbackUrl">): string {
  return ssoPublicOrigin(cfg) + ssoCallbackPath(cfg);
}

/** Root-relative SP-initiated start URL the login page links to. */
export function ssoStartUrl(cfg: Pick<SsoConfig, "id">): string {
  return `/api/auth/sso/start?config=${encodeURIComponent(cfg.id)}`;
}

/** Every login-time URL an IdP administrator needs, computed — never stored. */
export function ssoEndpoints(cfg: Pick<SsoConfig, "id" | "callbackUrl" | "protocol">): {
  startUrl: string; callbackUrl: string; metadataUrl: string | null;
} {
  const origin = ssoPublicOrigin(cfg);
  return {
    startUrl: origin + ssoStartUrl(cfg),
    callbackUrl: ssoCallbackUrl(cfg),
    metadataUrl: cfg.protocol === "saml" ? `${origin}/api/auth/sso/${cfg.id}/metadata` : null,
  };
}

/**
 * Normalize a caller-supplied hint into a bare lowercase host (or the hint
 * itself when it isn't a URL/host). Strips scheme, credentials, port, trailing
 * dot and IPv6 brackets so "https://acme.siem.example.com:8443/login" and
 * "ACME.siem.example.com." resolve identically.
 */
function normalizeHint(raw: string | null | undefined): string {
  let s = String(raw ?? "").trim();
  if (!s) return "";
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try { s = new URL(s).hostname; } catch { /* keep the raw string */ }
  }
  s = s.replace(/^\[|\]$/g, "");
  // Strip a :port only when the remainder still looks like host:port (never for IPv6).
  const m = /^([^:]+):(\d{1,5})$/.exec(s);
  if (m) s = m[1];
  return s.replace(/\.$/, "").toLowerCase();
}

/** The tenant used when a request carries no usable hint. */
export function defaultSsoTenantId(): string {
  return process.env.SSO_DEFAULT_TENANT_ID
    || process.env.SAML_DEFAULT_TENANT_ID
    || DEFAULT_TENANT_ID;
}

/**
 * Decide WHICH tenant's IdP applies to an incoming login request.
 *
 * `hostOrTenantHint` is whatever the caller can supply — req.hostname, a
 * ?tenant= query value, an explicit tenant id from a /sso/:tenantId route.
 * Order of resolution (first hit wins):
 *
 *   1. exact tenant id                 — an MSSP portal that routes by id
 *   2. host_hint column, exact host    — acme.siem.example.com → Acme
 *   3. host_hint / tenant id == first DNS label  — "acme" from acme.siem.example.com
 *   4. SSO_DEFAULT_TENANT_ID / SAML_DEFAULT_TENANT_ID / DEFAULT_TENANT_ID
 *
 * An AMBIGUOUS host (two different tenants claiming it) resolves to NO match and
 * falls through to the default, with a warning: quietly picking one of them could
 * land a user in the wrong customer's tenant, which is the single worst outcome
 * this function can produce.
 *
 * Returns the enabled SAML and OIDC configs for the resolved tenant (DB or env
 * fallback), so a caller can render "Sign in with <IdP>" without a second call.
 *
 * DANGER: the returned configs carry PLAINTEXT credentials (they come from
 * getActiveSsoConfig, which the auth strategies need in the clear). Never
 * `res.json()` this result. A pre-auth login page wants getPublicSsoStatus()
 * below, which cannot leak a secret because it never carries one.
 */
export async function resolveSsoForRequest(hostOrTenantHint?: string | null): Promise<SsoResolution> {
  const hint = normalizeHint(hostOrTenantHint);
  let tenantId = "";
  let matchedBy: SsoResolution["matchedBy"] = "default_tenant";
  let degraded = false;

  if (hint) {
    await ensureSsoConfigSchema();
    try {
      // lower(tenant_id): normalizeHint() lower-cases its input (it has to — a
      // hostname is case-insensitive), so comparing it against a raw tenant_id
      // would never match a tenant whose id contains an uppercase character.
      // Tenant ids are operator-chosen varchars, not guaranteed-lowercase UUIDs.
      const exact = rowsOf(await db.execute(sql`
        SELECT DISTINCT tenant_id FROM sso_configs WHERE lower(tenant_id) = ${hint} LIMIT 2
      `));
      if (exact.length === 1) {
        tenantId = String(exact[0].tenant_id);
        matchedBy = "tenant_id";
      }

      if (!tenantId) {
        const byHost = rowsOf(await db.execute(sql`
          SELECT DISTINCT tenant_id FROM sso_configs WHERE lower(host_hint) = ${hint} LIMIT 5
        `));
        if (byHost.length === 1) {
          tenantId = String(byHost[0].tenant_id);
          matchedBy = "host_hint";
        } else if (byHost.length > 1) {
          log.warn(`SSO host hint '${hint}' maps to ${byHost.length} tenants — refusing to guess; using the default tenant`);
        }
      }

      // First DNS label (acme.siem.example.com → "acme"), matched against either
      // a host_hint stored as the bare label or the tenant id itself.
      const label = hint.includes(".") ? hint.split(".")[0] : "";
      if (!tenantId && label) {
        const byLabel = rowsOf(await db.execute(sql`
          SELECT DISTINCT tenant_id FROM sso_configs
          WHERE lower(host_hint) = ${label} OR lower(tenant_id) = ${label}
          LIMIT 5
        `));
        if (byLabel.length === 1) {
          tenantId = String(byLabel[0].tenant_id);
          matchedBy = "host_label";
        } else if (byLabel.length > 1) {
          log.warn(`SSO host label '${label}' maps to ${byLabel.length} tenants — refusing to guess; using the default tenant`);
        }
      }
    } catch (err: any) {
      if (isMissingTableError(err)) {
        // No table means no host mappings exist AT ALL — a definitive "no match",
        // which is the ordinary single-tenant/legacy shape. Fall through to the
        // default tenant so the SAML_*/OIDC_* env configuration keeps serving
        // logins exactly as it did before this module existed.
        log.warn(`SSO tenant resolution: sso_configs table is unavailable; using the default tenant and the environment configuration for hint '${hint}'`);
      } else {
        // A real query failure means we do NOT know which tenant this host
        // belongs to. Quietly defaulting would hand an MSSP customer's users to
        // the DEFAULT tenant's IdP and, on a JIT path, provision them into the
        // WRONG TENANT — the single worst outcome this function can produce, and
        // one that survives the outage as bad data. Mark the resolution degraded
        // and offer no provider; the login route must fail closed (503) instead.
        degraded = true;
        log.error(`SSO tenant resolution query failed for hint '${hint}' — refusing to assume the default tenant: ${err?.message ?? String(err)}`, { stack: err?.stack });
      }
    }
  }

  if (!tenantId) {
    tenantId = defaultSsoTenantId();
    matchedBy = process.env.SSO_DEFAULT_TENANT_ID || process.env.SAML_DEFAULT_TENANT_ID
      ? "env_default_tenant"
      : "default_tenant";
  }

  // A degraded resolution offers NO provider: authenticating against an IdP we
  // only guessed at is worse than not authenticating at all.
  if (degraded) return { tenantId, matchedBy, saml: null, oidc: null, degraded };

  const [saml, oidc] = await Promise.all([
    getActiveSsoConfig(tenantId, "saml"),
    getActiveSsoConfig(tenantId, "oidc"),
  ]);
  return { tenantId, matchedBy, saml, oidc, degraded };
}

/** Non-secret description of one provider, safe for an UNAUTHENTICATED response. */
export interface PublicSsoProvider {
  protocol: SsoProtocol;
  displayName: string;
  loginUrl: string;
  source: SsoConfigSource;
  /** Stored-config id (the per-config login routes key on it); absent for the env fallback. */
  configId?: string;
}

/** Project one config to what an unauthenticated login page may see. */
export function toPublicSsoProvider(cfg: SsoConfig): PublicSsoProvider {
  const generic = cfg.protocol === "saml" ? "SAML SSO" : "OIDC SSO";
  if (cfg.source === "env") {
    return {
      protocol: cfg.protocol,
      displayName: cfg.displayName || generic,
      loginUrl: cfg.protocol === "saml" ? "/api/auth/saml" : "/api/login",
      source: "env",
    };
  }
  return {
    protocol: cfg.protocol,
    displayName: cfg.displayName || generic,
    loginUrl: ssoStartUrl(cfg),
    source: "database",
    configId: cfg.id,
  };
}

export interface PublicSsoStatus {
  tenantId: string;
  matchedBy: SsoResolution["matchedBy"];
  providers: PublicSsoProvider[];
  /** True when the tenant for this host could not be determined (see SsoResolution). */
  degraded: boolean;
}

/**
 * What a PRE-AUTH login page is allowed to know: which IdP buttons to render.
 *
 * This exists so no route ever has to hand-pick fields off an SsoResolution — the
 * login page is unauthenticated by necessity, and one `res.json(resolution)` there
 * would publish every tenant's client secret and SP private key to the internet.
 * This function constructs the response from scratch and carries no credential,
 * no entity id, no entry point and no certificate, so that mistake is not
 * available to make. Display name falls back to a generic label rather than
 * echoing the configured issuer/entry point, which can itself identify a
 * customer's internal IdP host.
 */
export async function getPublicSsoStatus(hostOrTenantHint?: string | null): Promise<PublicSsoStatus> {
  const r = await resolveSsoForRequest(hostOrTenantHint);
  const providers: PublicSsoProvider[] = [];
  // A stored config's loginUrl is its per-config start route; only the env
  // fallback still points at the historical /api/auth/saml and /api/login. A
  // stored OIDC row used to advertise /api/login — the env-only route, which
  // ignored the row entirely — so the button was live and the login was dead.
  if (r.saml) providers.push(toPublicSsoProvider(r.saml));
  if (r.oidc) providers.push(toPublicSsoProvider(r.oidc));
  return { tenantId: r.tenantId, matchedBy: r.matchedBy, providers, degraded: r.degraded };
}

// ── Certificate / key helpers ─────────────────────────────────────────────────

/**
 * Accept the two shapes IdPs actually hand operators: a full PEM block, and the
 * bare base64 body (what the Azure/Entra portal copies to the clipboard, and what
 * @node-saml's `idpCert` also accepts). Normalizing to full PEM here means the
 * validator, the tester and the strategy all see the same bytes — a config that
 * validates cannot then fail to parse inside passport at login time.
 */
export function normalizeCertPem(raw: string | null | undefined): string {
  const t = String(raw ?? "").trim();
  if (!t) return "";
  if (/-----BEGIN CERTIFICATE-----/.test(t)) return t.replace(/\r\n/g, "\n");
  const b64 = t.replace(/\s+/g, "");
  // Not base64 at all → return unchanged so the X509 parser produces a real,
  // quotable error message instead of us inventing one.
  if (!/^[A-Za-z0-9+/=]+$/.test(b64) || b64.length < 64) return t;
  const wrapped = b64.match(/.{1,64}/g)?.join("\n") ?? b64;
  return `-----BEGIN CERTIFICATE-----\n${wrapped}\n-----END CERTIFICATE-----\n`;
}

export interface ParsedCert {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysLeft: number;
  expired: boolean;
  fingerprint256: string;
}

/** Parse an IdP signing cert. Throws with the OpenSSL message on bad input. */
export function parseIdpCert(raw: string): ParsedCert {
  const x509 = new X509Certificate(normalizeCertPem(raw));
  const validTo = new Date(x509.validTo);
  const validFrom = new Date(x509.validFrom);
  const daysLeft = Math.floor((validTo.getTime() - Date.now()) / 86_400_000);
  return {
    subject: x509.subject,
    issuer: x509.issuer,
    validFrom: validFrom.toISOString(),
    validTo: validTo.toISOString(),
    daysLeft,
    expired: daysLeft < 0,
    fingerprint256: x509.fingerprint256,
  };
}

// ── Validation ────────────────────────────────────────────────────────────────

function isHttpsUrl(raw: string): { ok: boolean; reason?: string } {
  let u: URL;
  try { u = new URL(raw); } catch { return { ok: false, reason: "is not a valid absolute URL" }; }
  if (u.protocol === "https:") return { ok: true };
  if (u.protocol === "http:" && ALLOW_INSECURE_SSO_URLS()) return { ok: true };
  if (u.protocol === "http:") {
    return { ok: false, reason: "must use https (an AuthnRequest / authorization code sent over http is interceptable). Set EXSIEM_ALLOW_INSECURE_SSO_URLS=true only for a lab." };
  }
  return { ok: false, reason: `must use https, not ${u.protocol}` };
}

const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const HOSTNAME_RE = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;

/**
 * Reject a configuration that would fail — or be quietly unsafe — at login time.
 *
 * The whole point is that the failure surfaces HERE, while an admin is looking at
 * the form, instead of at 3am when the on-call engineer can't sign in to the SIEM
 * during an incident. Anything that is merely suspicious (an admin-granting group
 * map, a soon-to-expire cert) is a warning; anything that guarantees a broken or
 * forgeable login is an error.
 *
 * ONE DELIBERATE EXCEPTION: the DNS-dependent reachability checks
 * (isPublicFetchUrlSafe) are downgraded to warnings when the config being
 * validated is DISABLED. Turning an IdP OFF must never be blocked by the IdP
 * being unreachable — the moment an operator most needs to disable a federation
 * is when it is compromised, hijacked or its DNS is gone, which is exactly when
 * a resolve-or-refuse check would lock them out of their own kill switch. The
 * static checks (https scheme, cert parse, role clamps) still apply, and a
 * disabled config is never used for a login, so nothing unsafe is reachable.
 */
export async function validateSsoConfig(
  cfg: SsoConfigInput | SsoConfig,
  opts: { skipReachabilityChecks?: boolean } = {},
): Promise<SsoValidationResult> {
  const errors: string[] = [];
  const warnings: string[] = [];

  // A config with enabled explicitly false cannot authenticate anyone, so an
  // unresolvable host is information, not a blocker. (enabled === undefined — a
  // create payload that never mentioned it — is NOT treated as disabled: that
  // path is a brand-new config and deserves the full check.)
  const isDisabled = (cfg as any).enabled === false;
  const reachabilityFatal = !opts.skipReachabilityChecks && !isDisabled;
  const pushReachability = (msg: string) => {
    if (reachabilityFatal) errors.push(msg);
    else warnings.push(`${msg} (reported as a warning because this configuration is disabled — disabling an IdP must never be blocked by the IdP being unreachable)`);
  };

  const protocol = (cfg as any).protocol;
  if (protocol !== "saml" && protocol !== "oidc") {
    return { valid: false, errors: ["protocol must be 'saml' or 'oidc'"], warnings };
  }
  if (!String((cfg as any).tenantId ?? "").trim()) errors.push("tenantId is required");

  const hostHint = (cfg as any).hostHint as string | null | undefined;
  if (hostHint && !HOSTNAME_RE.test(String(hostHint).trim())) {
    errors.push("hostHint must be a hostname or a single DNS label (e.g. 'acme' or 'acme.siem.example.com')");
  }

  const callbackUrl = (cfg as any).callbackUrl as string | null | undefined;
  if (callbackUrl && /^[a-z][a-z0-9+.-]*:\/\//i.test(callbackUrl)) {
    const r = isHttpsUrl(callbackUrl);
    if (!r.ok) errors.push(`callbackUrl ${r.reason}`);
  } else if (callbackUrl && !callbackUrl.startsWith("/")) {
    errors.push("callbackUrl must be an absolute https URL or a root-relative path starting with '/'");
  }

  if (protocol === "saml") {
    const entryPoint = String((cfg as any).entryPoint ?? "").trim();
    if (!entryPoint) {
      errors.push("entryPoint (the IdP SSO URL) is required for SAML");
    } else {
      const r = isHttpsUrl(entryPoint);
      if (!r.ok) errors.push(`entryPoint ${r.reason}`);
      else if (!(await isPublicFetchUrlSafe(entryPoint))) {
        // The entry point is also fetched by testSsoConfig, so a private/metadata
        // target here turns the SIEM into an SSRF probe. (Operators who genuinely
        // run an on-prem ADFS on an internal address opt in via
        // EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS, which isPublicFetchUrlSafe honors.)
        // NB isPublicFetchUrlSafe also returns false for a host that does not
        // RESOLVE, so this covers "IdP DNS is gone" as well as "IdP is internal".
        pushReachability("entryPoint does not resolve, or resolves to a private/loopback/metadata address, which is refused. Set EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true if this is an intentional on-prem IdP.");
      }
    }

    if (!String((cfg as any).issuer ?? "").trim()) {
      errors.push("issuer (this SP's entity ID, e.g. 'exsiem-sp') is required for SAML");
    }

    const cert = String((cfg as any).idpCert ?? "").trim();
    if (!cert) {
      errors.push("idpCert (the IdP signing certificate) is required for SAML — without it any assertion would be accepted unverified");
    } else {
      try {
        const parsed = parseIdpCert(cert);
        if (parsed.expired) {
          errors.push(`idpCert expired on ${parsed.validTo} — the IdP's assertions will not validate. Upload the IdP's current signing certificate.`);
        } else if (parsed.daysLeft <= 30) {
          warnings.push(`idpCert expires in ${parsed.daysLeft} day(s) (${parsed.validTo}) — schedule the rollover now.`);
        }
      } catch (e: any) {
        errors.push(`idpCert is not a parseable X.509 certificate: ${e?.message ?? String(e)}. Paste the IdP's base64/PEM signing certificate.`);
      }
    }

    const wants = (cfg as any).wantAssertionsSigned;
    if (wants === false && !ALLOW_UNSIGNED_SAML()) {
      errors.push("wantAssertionsSigned=false accepts UNSIGNED assertions, i.e. anyone who can POST to the ACS URL can log in as anyone. Refused. (EXSIEM_ALLOW_UNSIGNED_SAML_ASSERTIONS=true overrides this for a lab.)");
    } else if (wants === false) {
      warnings.push("wantAssertionsSigned=false is enabled via EXSIEM_ALLOW_UNSIGNED_SAML_ASSERTIONS — assertions are NOT verified. Do not use this in production.");
    }

    const sigAlg = String((cfg as any).signatureAlgorithm ?? "sha256").trim().toLowerCase();
    if (sigAlg && !SIGNATURE_ALGORITHMS.has(sigAlg)) {
      errors.push(`signatureAlgorithm must be one of ${[...SIGNATURE_ALGORITHMS].join(", ")} (sha1 is refused as collision-weak)`);
    }

    const key = (cfg as any).spPrivateKey as string | null | undefined;
    // A masked placeholder means "keep the stored key" and is resolved before we
    // get here; anything else must actually parse, because an unparseable key
    // throws inside passport-saml at the first login, not at save time.
    if (key && key !== SSO_MASK) {
      try {
        createPrivateKey(key);
      } catch (e: any) {
        errors.push(`spPrivateKey is not a usable PEM private key: ${e?.message ?? String(e)} (passphrase-protected keys are not supported — supply an unencrypted PKCS#8/PKCS#1 key)`);
      }
    }

    const nameId = (cfg as any).nameIdFormat as string | null | undefined;
    if (nameId && !/^urn:oasis:names:tc:SAML:/.test(String(nameId))) {
      warnings.push("nameIdFormat does not look like a SAML NameID format URN (urn:oasis:names:tc:SAML:...) — most IdPs will ignore or reject it.");
    }

    const mapping = (cfg as any).attributeMapping as SsoAttributeMapping | undefined;
    if (mapping) {
      for (const [k, v] of Object.entries(mapping)) {
        if (v !== undefined && v !== null && (typeof v !== "string" || !v.trim())) {
          errors.push(`attributeMapping.${k} must be a non-empty claim/attribute name`);
        }
      }
      if (!mapping.email) {
        warnings.push("attributeMapping.email is unset — the assertion's NameID will be used as the email. Set it if your IdP emits a dedicated email attribute.");
      }
    }
  }

  if (protocol === "oidc") {
    const issuerUrl = String((cfg as any).issuerUrl ?? "").trim();
    if (!issuerUrl) {
      errors.push("issuerUrl is required for OIDC");
    } else {
      const r = isHttpsUrl(issuerUrl);
      if (!r.ok) errors.push(`issuerUrl ${r.reason}`);
      else if (!(await isPublicFetchUrlSafe(issuerUrl))) {
        // This is the SSRF-critical one: the server FETCHES the discovery document
        // derived from issuerUrl, so an attacker-supplied value pointed at
        // 169.254.169.254 / an internal service would exfiltrate through the
        // discovery response. Refuse before it can ever be fetched.
        pushReachability("issuerUrl does not resolve, or resolves to a private/loopback/metadata address, which is refused (SSRF). Set EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true if this is an intentional on-prem IdP.");
      }
    }

    const discoveryUrl = String((cfg as any).discoveryUrl ?? "").trim();
    if (discoveryUrl) {
      const r = isHttpsUrl(discoveryUrl);
      if (!r.ok) errors.push(`discoveryUrl ${r.reason}`);
      else if (!(await isPublicFetchUrlSafe(discoveryUrl))) {
        pushReachability("discoveryUrl does not resolve, or resolves to a private/loopback/metadata address, which is refused (SSRF). Set EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true if this is an intentional on-prem IdP.");
      } else if (issuerUrl) {
        try {
          if (new URL(discoveryUrl).host !== new URL(issuerUrl).host) {
            // Discovery metadata served from a different host than the issuer is
            // the classic IdP mix-up shape — the metadata (and therefore the token
            // endpoint the server will POST the client secret to) would be under
            // someone else's control.
            warnings.push("discoveryUrl host differs from issuerUrl host — verify this is intended; the discovery document dictates where the client secret is sent.");
          }
        } catch { /* both already validated as URLs above */ }
      }
    }

    // Provider rules (shared/ssoProviders.ts): an Entra issuer pinned to one
    // directory by its GUID, a Google issuer only with an allowed domain. The
    // wizard applies the same rules; this is where an API caller meets them.
    errors.push(...providerConfigProblems({
      issuerUrl,
      allowedEmailDomains: ((cfg as any).allowedEmailDomains as string[] | undefined) ?? [],
    }));

    if (!String((cfg as any).clientId ?? "").trim()) errors.push("clientId is required for OIDC");

    const secret = (cfg as any).clientSecret as string | null | undefined;
    if (!secret || !String(secret).trim()) {
      errors.push("clientSecret is required for OIDC — the authorization-code exchange authenticates with it, so a config without one fails at the token endpoint on the first login");
    }

    const scopes = (cfg as any).scopes as string[] | undefined;
    if (scopes && scopes.length > 0 && !scopes.map((s) => s.toLowerCase()).includes("openid")) {
      errors.push("scopes must include 'openid' — without it the IdP returns no id_token and the login cannot complete");
    }
    if (scopes && !scopes.map((s) => s.toLowerCase()).includes("email")) {
      warnings.push("scopes does not include 'email' — user provisioning and the email-domain allowlist both depend on the email claim.");
    }

  }

  // ── Provisioning policy: applies to BOTH protocols ──────────────────────────
  //
  // jit_provisioning, allowed_email_domains, default_role and group_to_role_map
  // are shared columns, and BOTH login paths provision users (samlAuth.ts creates
  // an unknown email on first assertion; auth.ts upserts on first id_token). When
  // these checks lived inside the OIDC branch, a SAML row could be saved with
  // default_role='superadmin', a group map granting superadmin, or JIT enabled
  // with an empty allowlist — every clamp this module advertises was simply
  // absent for half of the configurations it stores. They are protocol-agnostic
  // policy, so they are validated protocol-agnostically.
  {
    const jit = (cfg as any).jitProvisioning === true;
    const domains = ((cfg as any).allowedEmailDomains as string[] | undefined) ?? [];
    if (jit && domains.length === 0) {
      // Fail CLOSED. With JIT on and no allowlist, ANY account the IdP will
      // authenticate self-provisions into this tenant — with the default Google
      // issuer that is literally every Google account on the internet.
      errors.push("allowedEmailDomains must list at least one domain when jitProvisioning is enabled — otherwise any account the IdP authenticates self-provisions into this tenant");
    }
    for (const d of domains) {
      if (!DOMAIN_RE.test(String(d).trim())) {
        errors.push(`allowedEmailDomains entry '${d}' is not a valid domain (use 'example.com', not '@example.com' or a URL)`);
      }
    }

    const defaultRole = String((cfg as any).defaultRole ?? "viewer").trim();
    if (defaultRole && !JIT_DEFAULT_ROLES.has(defaultRole)) {
      errors.push(`defaultRole must be one of ${[...JIT_DEFAULT_ROLES].join(", ")} — a self-service IdP login must never provision an admin/superadmin directly`);
    }

    const groupMap = ((cfg as any).groupToRoleMap as Record<string, string> | undefined) ?? {};
    for (const [group, role] of Object.entries(groupMap)) {
      if (!String(group).trim()) { errors.push("groupToRoleMap contains an empty group name"); continue; }
      const r = String(role ?? "").trim();
      if (!PROVISIONABLE_ROLES.has(r)) {
        errors.push(`groupToRoleMap['${group}'] = '${role}' is not assignable — allowed: ${[...PROVISIONABLE_ROLES].join(", ")} (superadmin is cross-tenant and can never be granted by an IdP group claim)`);
      } else if (r === "admin") {
        warnings.push(`groupToRoleMap['${group}'] grants tenant admin. Anyone who can add a member to that IdP group becomes an ExSIEM admin — confirm the group is tightly controlled.`);
      }
    }
  }

  return { valid: errors.length === 0, errors, warnings };
}

// ── Connectivity test ─────────────────────────────────────────────────────────

/** Discovery URL for an OIDC config (explicit, or derived per OIDC Discovery 1.0). */
export function oidcDiscoveryUrl(cfg: Pick<SsoConfig, "discoveryUrl" | "issuerUrl">): string {
  if (cfg.discoveryUrl && cfg.discoveryUrl.trim()) return cfg.discoveryUrl.trim();
  const base = String(cfg.issuerUrl ?? "").trim().replace(/\/+$/, "");
  return base ? `${base}/.well-known/openid-configuration` : "";
}

/**
 * Actively test a config against the real IdP and return a structured result.
 *
 * OIDC: fetches the discovery document (safeFetchJson — DNS-rebind-safe, no
 * redirect following) and asserts the endpoints openid-client will need exist,
 * that the advertised `issuer` matches EXACTLY (openid-client rejects a mismatch,
 * including a trailing-slash difference, and that rejection is otherwise only
 * discovered on the first real login), and that the JWKS actually contains keys.
 *
 * SAML: parses the signing certificate (reporting expiry — an expired IdP cert is
 * the single most common 3am SSO outage) and confirms the entry point is a
 * reachable https endpoint.
 *
 * Honesty note: neither path can prove the CREDENTIALS are correct — an OIDC
 * client secret is only exercised by a real code exchange, and a SAML trust is
 * only exercised by a real assertion. The result says so rather than implying a
 * green tick means "login will work".
 */
export async function testSsoConfig(cfg: SsoConfigInput | SsoConfig): Promise<SsoTestResult> {
  const started = Date.now();
  const checks: SsoTestCheck[] = [];
  const protocol: SsoProtocol = (cfg as any).protocol === "oidc" ? "oidc" : "saml";

  // A config that cannot be saved cannot be tested — run the static validator
  // first so the operator gets the precise reason instead of a network error.
  const validation = await validateSsoConfig(cfg);
  checks.push({
    name: "configuration",
    ok: validation.valid,
    detail: validation.valid
      ? `Configuration is valid${validation.warnings.length ? ` (${validation.warnings.length} warning(s): ${validation.warnings.join("; ")})` : ""}`
      : validation.errors.join("; "),
  });
  if (!validation.valid) {
    return {
      success: false, protocol, checks,
      message: "Configuration is invalid — fix the errors above before testing connectivity.",
      durationMs: Date.now() - started,
    };
  }

  if (protocol === "saml") {
    let certInfo: ParsedCert | undefined;
    try {
      certInfo = parseIdpCert(String((cfg as any).idpCert ?? ""));
      checks.push({
        name: "idp_certificate",
        ok: !certInfo.expired,
        detail: certInfo.expired
          ? `Certificate EXPIRED on ${certInfo.validTo} (subject ${certInfo.subject}) — assertions will fail signature validation.`
          : `Valid until ${certInfo.validTo} (${certInfo.daysLeft} day(s) left), subject ${certInfo.subject}, SHA-256 ${certInfo.fingerprint256}`,
      });
    } catch (e: any) {
      checks.push({ name: "idp_certificate", ok: false, detail: `Certificate did not parse: ${e?.message ?? String(e)}` });
    }

    const entryPoint = String((cfg as any).entryPoint ?? "").trim();
    try {
      // Any HTTP status means the endpoint is live and routable. IdP SSO
      // endpoints commonly answer a bare GET with 302/400/405 (they expect a
      // SAMLRequest), so treating a non-2xx as failure would report a perfectly
      // healthy Okta/Entra endpoint as broken. Only a transport error is a fail.
      const res = await safeFetchJson(entryPoint, { method: "GET", timeoutMs: 8000, maxBytes: 256 * 1024 });
      checks.push({
        name: "entry_point_reachable",
        ok: true,
        detail: `Reached ${entryPoint} (HTTP ${res.status} ${res.statusText || ""}). Any status is fine here — the IdP expects a SAMLRequest, not a bare GET.`,
      });
    } catch (e: any) {
      checks.push({
        name: "entry_point_reachable",
        ok: false,
        detail: `Could not reach ${entryPoint}: ${e?.message ?? String(e)}`,
      });
    }

    const spKey = (cfg as any).spPrivateKey as string | null | undefined;
    if (spKey && spKey !== SSO_MASK) {
      try { createPrivateKey(spKey); checks.push({ name: "sp_private_key", ok: true, detail: "SP private key parsed." }); }
      catch (e: any) { checks.push({ name: "sp_private_key", ok: false, detail: `SP private key did not parse: ${e?.message ?? String(e)}` }); }
    }

    const success = checks.every((c) => c.ok);
    return {
      success, protocol, checks, certificate: certInfo,
      message: success
        ? "SAML configuration looks correct. Note: this does not prove the IdP trusts this SP — only a real assertion does."
        : "SAML configuration test failed — see the individual checks.",
      durationMs: Date.now() - started,
    };
  }

  // ── OIDC ────────────────────────────────────────────────────────────────────
  const discoUrl = oidcDiscoveryUrl(cfg as any);
  let doc: any = null;
  try {
    const res = await safeFetchJson(discoUrl, {
      method: "GET",
      headers: { accept: "application/json" },
      timeoutMs: 10_000,
      maxBytes: 1024 * 1024,
    });
    if (!res.ok) {
      checks.push({
        name: "discovery_document",
        ok: false,
        detail: `GET ${discoUrl} returned HTTP ${res.status} ${res.statusText}. ${res.status >= 300 && res.status < 400 ? "Redirects are not followed for server-side fetches of tenant-supplied URLs — configure the final URL directly." : ""}`,
      });
    } else {
      try {
        doc = res.json();
        checks.push({ name: "discovery_document", ok: true, detail: `Fetched ${discoUrl}` });
      } catch (e: any) {
        checks.push({ name: "discovery_document", ok: false, detail: `${discoUrl} did not return JSON: ${e?.message ?? String(e)}` });
      }
    }
  } catch (e: any) {
    checks.push({ name: "discovery_document", ok: false, detail: `Could not fetch ${discoUrl}: ${e?.message ?? String(e)}` });
  }

  if (doc && typeof doc === "object") {
    const required = ["authorization_endpoint", "token_endpoint", "jwks_uri"] as const;
    for (const field of required) {
      const v = doc[field];
      const present = typeof v === "string" && !!v.trim();
      let ok = present;
      let detail = present ? String(v) : `Missing '${field}' — openid-client cannot complete a login without it.`;
      if (present) {
        const https = isHttpsUrl(String(v));
        if (!https.ok) { ok = false; detail = `${v} ${https.reason}`; }
      }
      checks.push({ name: field, ok, detail });
    }

    // OIDC Discovery requires the document's `issuer` to equal the issuer
    // identifier used to fetch it. openid-client enforces this and a mismatch —
    // very often a single trailing slash — fails EVERY login with an opaque
    // "unexpected iss" long after the config was "saved successfully".
    const declared = typeof doc.issuer === "string" ? doc.issuer.trim() : "";
    const configured = String((cfg as any).issuerUrl ?? "").trim();
    const issuerOk = !!declared && !!configured && declared === configured;
    checks.push({
      name: "issuer_match",
      ok: issuerOk,
      detail: issuerOk
        ? `Discovery issuer matches configured issuerUrl (${declared})`
        : `Discovery document declares issuer '${declared || "(absent)"}' but issuerUrl is '${configured}'. These must match EXACTLY (a trailing slash counts) or every login is rejected. Set issuerUrl to '${declared}'.`,
    });

    if (typeof doc.userinfo_endpoint !== "string" || !doc.userinfo_endpoint.trim()) {
      checks.push({ name: "userinfo_endpoint", ok: true, detail: "Absent — profile claims must then come from the id_token. Not fatal." });
    }

    // Fetch the JWKS: an id_token cannot be verified without usable signing keys,
    // and a jwks_uri that 404s or serves an empty key set is a login-time failure
    // that discovery alone would not reveal.
    // Only fetch it when it is an https URL: jwks_uri comes out of the discovery
    // DOCUMENT, i.e. from the remote side rather than from anything we validated,
    // so it is the one URL in this function nobody has vetted. safeFetchJson would
    // still refuse a private/loopback target and pin the socket to the checked IP,
    // but there is no reason to make an http request for a key set at all — the
    // required-endpoint loop above has already recorded the scheme problem.
    if (typeof doc.jwks_uri === "string" && doc.jwks_uri.trim() && isHttpsUrl(doc.jwks_uri.trim()).ok) {
      try {
        const jres = await safeFetchJson(doc.jwks_uri.trim(), { method: "GET", timeoutMs: 10_000, maxBytes: 1024 * 1024 });
        if (!jres.ok) {
          checks.push({ name: "jwks", ok: false, detail: `GET ${doc.jwks_uri} returned HTTP ${jres.status} ${jres.statusText}` });
        } else {
          const jwks = jres.json();
          const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
          checks.push({
            name: "jwks",
            ok: keys.length > 0,
            detail: keys.length > 0 ? `${keys.length} signing key(s) published` : "JWKS contains no keys — id_token signatures cannot be verified.",
          });
        }
      } catch (e: any) {
        checks.push({ name: "jwks", ok: false, detail: `Could not fetch JWKS: ${e?.message ?? String(e)}` });
      }
    }
  }

  const success = checks.every((c) => c.ok);
  return {
    success,
    protocol,
    checks,
    discovery: doc
      ? {
          issuer: typeof doc.issuer === "string" ? doc.issuer : undefined,
          authorization_endpoint: typeof doc.authorization_endpoint === "string" ? doc.authorization_endpoint : undefined,
          token_endpoint: typeof doc.token_endpoint === "string" ? doc.token_endpoint : undefined,
          jwks_uri: typeof doc.jwks_uri === "string" ? doc.jwks_uri : undefined,
          userinfo_endpoint: typeof doc.userinfo_endpoint === "string" ? doc.userinfo_endpoint : undefined,
          end_session_endpoint: typeof doc.end_session_endpoint === "string" ? doc.end_session_endpoint : undefined,
        }
      : undefined,
    message: success
      ? "OIDC discovery succeeded and all required endpoints are present. Note: the client_id/client_secret are only exercised by a real code exchange, so this does not prove they are correct."
      : "OIDC configuration test failed — see the individual checks.",
    durationMs: Date.now() - started,
  };
}

// ── Strategy adapters (what samlAuth.ts / auth.ts consume) ────────────────────

/**
 * Build the @node-saml/passport-saml Strategy options for a resolved config.
 *
 * Mirrors server/samlAuth.ts's current option object exactly — including
 * acceptedClockSkewMs:5000 and validateInResponseTo:"ifPresent" (which binds a
 * SP-initiated Response to its outstanding AuthnRequest while keeping
 * IdP-initiated logins working) — so switching a tenant from env to DB config
 * changes WHICH IdP is used and nothing about how assertions are validated.
 */
export function toSamlStrategyOptions(cfg: SsoConfig): Record<string, unknown> {
  const issuer = cfg.issuer || "exsiem-sp";
  return {
    entryPoint: cfg.entryPoint ?? "",
    issuer,
    // node-saml defaults the expected Audience to the issuer; stated explicitly
    // because it is one of the three things (with the IdP certificate and the
    // per-config Destination check in samlAuth.ts) that scope an assertion to
    // THIS configuration.
    audience: issuer,
    // A stored config's ACS is its per-config path (see ssoCallbackUrl): the
    // config id in the path binds the inbound assertion to this row. The env
    // fallback keeps SAML_CALLBACK_URL exactly as before.
    callbackUrl: cfg.source === "env"
      ? (cfg.callbackUrl || process.env.SAML_CALLBACK_URL || "/api/auth/saml/callback")
      : ssoCallbackUrl(cfg),
    idpCert: normalizeCertPem(cfg.idpCert),
    ...(cfg.spPrivateKey ? { privateKey: cfg.spPrivateKey } : {}),
    // Default TRUE even if a legacy row somehow stored null: an unsigned
    // assertion is a forgeable login, so the fallback must be the safe one.
    wantAssertionsSigned: cfg.wantAssertionsSigned !== false,
    ...(cfg.signatureAlgorithm ? { signatureAlgorithm: cfg.signatureAlgorithm } : {}),
    ...(cfg.nameIdFormat ? { identifierFormat: cfg.nameIdFormat } : {}),
    acceptedClockSkewMs: 5000,
    validateInResponseTo: "ifPresent",
  };
}

/** Claim name for a mapped attribute, with the same defaults samlAuth.ts uses. */
export function samlClaim(cfg: SsoConfig, field: keyof SsoAttributeMapping): string {
  const defaults: Record<string, string> = {
    email: "email", firstName: "firstName", lastName: "lastName", role: "role", groups: "groups",
  };
  const v = cfg.attributeMapping?.[field];
  return (typeof v === "string" && v.trim()) ? v.trim() : defaults[field as string];
}

/**
 * Is this email allowed to (JIT-)provision under `cfg`?
 *
 * The two sources deliberately behave DIFFERENTLY on an empty allowlist, and the
 * difference is the whole fallback contract in miniature:
 *   - source "env": empty means "no restriction", which is exactly what
 *     server/auth.ts does today (`if (OIDC_ALLOWED_EMAIL_DOMAINS.length > 0)`).
 *     Changing that would break existing deployments on upgrade — an auth
 *     regression we refuse to ship.
 *   - source "database": empty + JIT on fails CLOSED. validateSsoConfig already
 *     refuses to SAVE such a config, so this only triggers on a hand-edited row —
 *     precisely the case where silently allowing open self-provisioning would be
 *     worst.
 */
export function isEmailDomainAllowed(cfg: SsoConfig, email: string | null | undefined): boolean {
  const domain = String(email ?? "").split("@")[1]?.toLowerCase() ?? "";
  const list = (cfg.allowedEmailDomains ?? []).map((d) => d.toLowerCase());
  if (list.length > 0) return !!domain && list.includes(domain);
  if (cfg.source === "env") return true;            // legacy behavior, preserved
  if (!cfg.jitProvisioning) return true;            // no provisioning happens anyway
  log.warn(`SSO config ${cfg.id} (tenant ${cfg.tenantId}) has jitProvisioning enabled with an EMPTY allowedEmailDomains — refusing the login (fail closed)`);
  return false;
}

/**
 * Map IdP group claims to an ExSIEM role via group_to_role_map. Returns null when
 * nothing matches, so the caller applies its own default.
 *
 * `superadmin` can never be produced here even if a row says so: superadmin is
 * cross-tenant authority, and an IdP group is controlled by the customer's own
 * directory admin (and in some directories, self-service). Group→role mapping
 * must not be a path out of a tenancy.
 */
export function mapGroupsToRole(cfg: SsoConfig, groups: unknown): string | null {
  const map = cfg.groupToRoleMap ?? {};
  if (!map || Object.keys(map).length === 0) return null;
  const list = Array.isArray(groups)
    ? groups.map((g) => String(g))
    : typeof groups === "string" ? groups.split(",").map((g) => g.trim()) : [];
  if (list.length === 0) return null;
  const lowered = new Map(Object.entries(map).map(([g, r]) => [g.toLowerCase(), String(r)]));
  // Highest privilege wins when a user is in several mapped groups.
  const rank = ["viewer", "analyst", "content_developer", "admin"];
  let best: string | null = null;
  for (const g of list) {
    const role = lowered.get(g.toLowerCase());
    if (!role || !PROVISIONABLE_ROLES.has(role)) continue;
    if (best === null || rank.indexOf(role) > rank.indexOf(best)) best = role;
  }
  return best;
}

/**
 * Clamp a role that came from the IdP ASSERTION (a role/claim attribute the
 * directory — and sometimes the user — controls) to the JIT-provisionable set.
 * `admin` is deliberately NOT in that set: an assertion attribute must never
 * mint an ExSIEM admin.
 *
 * This is the clamp for the DEFAULT role and for raw claim values. It is NOT the
 * clamp for a group→role mapping: that mapping is stored configuration an ExSIEM
 * admin explicitly saved (and validateSsoConfig warned about), so it legitimately
 * reaches `admin`. Use resolveProvisionedRole() to combine the two correctly —
 * clampProvisioningRole(mapGroupsToRole(...)) silently downgrades a configured
 * admin group to viewer, which looks like the group mapping "just doesn't work".
 */
export function clampProvisioningRole(role: string | null | undefined): string {
  const r = String(role ?? "").trim();
  return JIT_DEFAULT_ROLES.has(r) ? r : "viewer";
}

/**
 * THE role a login should provision/assign, given the IdP's group claims.
 *
 * One function so both login paths (samlAuth.ts, auth.ts) apply identical policy:
 *   1. an explicit, admin-configured group→role mapping wins (may be `admin`,
 *      never `superadmin` — mapGroupsToRole cannot return it);
 *   2. otherwise the tenant's configured default role, clamped to the
 *      low-privilege JIT set so a hand-edited row cannot mass-provision admins.
 *
 * Returns "viewer" rather than throwing on nonsense input: an unexpected value
 * here must degrade to the LEAST privilege, never to a default that happens to
 * be higher.
 */
export function resolveProvisionedRole(cfg: SsoConfig, groups: unknown): string {
  const mapped = mapGroupsToRole(cfg, groups);
  if (mapped && PROVISIONABLE_ROLES.has(mapped)) return mapped;
  return clampProvisioningRole(cfg.defaultRole);
}

// ── CRUD (all tenant-scoped) ──────────────────────────────────────────────────

export class SsoConfigConflictError extends Error {
  constructor(msg: string) { super(msg); this.name = "SsoConfigConflictError"; }
}

/**
 * The id column is a UUID, so a non-UUID `:id` path parameter makes Postgres
 * raise 22P02 (invalid input syntax for type uuid) — turning what should be a
 * clean 404 into a 500 with a driver error string in the log. Treat a malformed
 * id as "no such row" instead, which is also what a caller probing ids should see.
 */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function isUuid(v: string | undefined | null): boolean {
  return UUID_RE.test(String(v ?? "").trim());
}

/** Every config row for a tenant, secrets DECRYPTED (mask before responding). */
export async function listSsoConfigs(tenantId: string): Promise<SsoConfig[]> {
  await ensureSsoConfigSchema();
  const rows = rowsOf(await db.execute(sql`
    SELECT * FROM sso_configs WHERE tenant_id = ${tenantId} ORDER BY protocol ASC
  `));
  return rows.map(rowToSsoConfig);
}

/**
 * Every config row across all tenants — for a SUPERADMIN cross-tenant view only.
 * Callers must have proven superadmin AND must mask before responding.
 */
export async function listAllSsoConfigs(limit = 500): Promise<SsoConfig[]> {
  await ensureSsoConfigSchema();
  const rows = rowsOf(await db.execute(sql`
    SELECT * FROM sso_configs ORDER BY tenant_id ASC, protocol ASC LIMIT ${limit}
  `));
  return rows.map(rowToSsoConfig);
}

/**
 * Fetch one row BY ID AND TENANT. The tenant predicate is a parameter, not an
 * afterthought: an id-only lookup followed by a comparison is one forgotten
 * `return` away from letting a tenant admin read another tenant's IdP secrets.
 */
export async function getSsoConfigById(id: string, tenantId: string): Promise<SsoConfig | null> {
  if (!isUuid(id) || !tenantId) return null;
  await ensureSsoConfigSchema();
  const rows = rowsOf(await db.execute(sql`
    SELECT * FROM sso_configs WHERE id = ${id}::uuid AND tenant_id = ${tenantId} LIMIT 1
  `));
  return rows.length ? rowToSsoConfig(rows[0]) : null;
}

function normalizeInput(input: SsoConfigInput): SsoConfigInput {
  return {
    ...input,
    displayName: input.displayName?.toString().trim() || null,
    hostHint: input.hostHint ? String(input.hostHint).trim().toLowerCase() : null,
    allowedEmailDomains: (input.allowedEmailDomains ?? []).map((d) => String(d).trim().toLowerCase()).filter(Boolean),
    scopes: (input.scopes ?? []).map((s) => String(s).trim()).filter(Boolean),
    signatureAlgorithm: input.signatureAlgorithm ? String(input.signatureAlgorithm).trim().toLowerCase() : input.signatureAlgorithm,
  };
}

/**
 * Refuse a portal hostname that ANOTHER tenant has already claimed, for ANY
 * protocol.
 *
 * The unique index is per (lower(host_hint), protocol), which is right for the
 * legitimate case — one tenant owning both the SAML and the OIDC row for its own
 * host — but it leaves a cross-tenant hole the index cannot express: tenant B can
 * claim tenant A's portal hostname for the protocol A does not use. Nothing
 * conflicts, yet resolveSsoForRequest then sees TWO tenants for that host and
 * (correctly) refuses to guess, so A's users stop being routed to A's IdP and
 * land on the default tenant instead. That is a login outage for A caused
 * entirely by B — a cross-tenant denial of service — so the claim is checked at
 * write time as well.
 *
 * The message never names the other tenant: which customers exist in an MSSP
 * deployment is not something one customer's admin gets to enumerate.
 */
/**
 * Hostnames no tenant may claim as a host_hint: the platform's own public
 * hostname (PUBLIC_BASE_URL) and its first DNS label. resolveSsoForRequest
 * matches host_hint against both, and every login on the shared portal resolves
 * through it — so a tenant admin who stored the portal hostname re-pointed
 * /api/auth/saml and the login page's IdP button for EVERY tenant at their IdP
 * (a login outage for the others and a phishing-shaped IdP swap).
 */
export function reservedSsoHostHints(): Set<string> {
  const out = new Set<string>();
  const base = (process.env.PUBLIC_BASE_URL || "").trim();
  if (!base) return out;
  try {
    const host = new URL(base).hostname.toLowerCase();
    if (host) {
      out.add(host);
      if (host.includes(".")) out.add(host.split(".")[0]);
    }
  } catch { /* not a URL — nothing to reserve */ }
  return out;
}

async function assertHostHintAvailable(hostHint: string, tenantId: string): Promise<void> {
  const host = String(hostHint).trim().toLowerCase();
  if (!host) return;
  if (reservedSsoHostHints().has(host)) {
    throw new SsoConfigConflictError(
      "That hostname is the platform's own portal address (PUBLIC_BASE_URL) and cannot be claimed by a tenant — host-based login routing on it would capture every tenant's sign-in. Use a tenant-specific hostname.",
    );
  }
  const taken = rowsOf(await db.execute(sql`
    SELECT 1 FROM sso_configs
    WHERE lower(host_hint) = ${host} AND tenant_id <> ${tenantId}
    LIMIT 1
  `));
  if (taken.length > 0) {
    throw new SsoConfigConflictError(
      "That portal hostname is already claimed by another tenant — host-based login routing must resolve to exactly one tenant. Use a different hostname, or have the platform operator release the existing claim.",
    );
  }
}

export async function createSsoConfig(input: SsoConfigInput, actor?: string, opts: { id?: string } = {}): Promise<SsoConfig> {
  await ensureSsoConfigSchema();
  // A caller-chosen id lets the connector wizard show the exact redirect URI
  // (/api/auth/sso/<id>/callback) BEFORE the admin has the client id and
  // secret, which they only get by registering that URI with the provider.
  if (opts.id !== undefined && !isUuid(opts.id)) throw new Error("id must be a UUID");
  const cfg = normalizeInput(input);
  if (!cfg.tenantId) throw new Error("tenantId is required");
  if (cfg.protocol !== "saml" && cfg.protocol !== "oidc") throw new Error("protocol must be 'saml' or 'oidc'");

  // Explicit pre-check gives a precise 409 message; the unique index below is the
  // actual race-safe guarantee (the catch turns its 23505 into the same error).
  const existing = rowsOf(await db.execute(sql`
    SELECT id FROM sso_configs WHERE tenant_id = ${cfg.tenantId} AND protocol = ${cfg.protocol} LIMIT 1
  `));
  if (existing.length > 0) {
    throw new SsoConfigConflictError(`A ${cfg.protocol.toUpperCase()} configuration already exists for this tenant — update it instead of creating a second one.`);
  }
  if (cfg.hostHint) await assertHostHintAvailable(cfg.hostHint, cfg.tenantId);

  try {
    const rows = rowsOf(await db.execute(sql`
      INSERT INTO sso_configs (
        id, tenant_id, protocol, enabled, display_name, host_hint, callback_url,
        entry_point, issuer, idp_cert, want_assertions_signed, signature_algorithm,
        sp_private_key, name_id_format, attribute_mapping,
        issuer_url, client_id, client_secret, scopes, discovery_url,
        allowed_email_domains, jit_provisioning, allow_email_auto_link, default_role, group_to_role_map,
        created_by, updated_by
      ) VALUES (
        COALESCE(${opts.id ? opts.id.trim().toLowerCase() : null}::uuid, gen_random_uuid()),
        ${cfg.tenantId}, ${cfg.protocol}, ${cfg.enabled === true}, ${cfg.displayName ?? null},
        ${cfg.hostHint ?? null}, ${cfg.callbackUrl ?? null},
        ${cfg.entryPoint ?? null}, ${cfg.issuer ?? null}, ${cfg.idpCert ?? null},
        ${cfg.wantAssertionsSigned !== false}, ${cfg.signatureAlgorithm ?? "sha256"},
        ${encryptSecret(cfg.spPrivateKey)}, ${cfg.nameIdFormat ?? null},
        ${JSON.stringify(cfg.attributeMapping ?? {})}::jsonb,
        ${cfg.issuerUrl ?? null}, ${cfg.clientId ?? null}, ${encryptSecret(cfg.clientSecret)},
        ${JSON.stringify(cfg.scopes ?? [])}::jsonb, ${cfg.discoveryUrl ?? null},
        ${JSON.stringify(cfg.allowedEmailDomains ?? [])}::jsonb, ${cfg.jitProvisioning === true},
        ${cfg.allowEmailAutoLink !== false},
        ${cfg.defaultRole ?? "viewer"}, ${JSON.stringify(cfg.groupToRoleMap ?? {})}::jsonb,
        ${actor ?? null}, ${actor ?? null}
      ) RETURNING *
    `));
    invalidateSsoConfigCache(cfg.tenantId, cfg.protocol);
    if (rows.length === 0) {
      // RETURNING * with no row back means a driver/result-shape surprise, not a
      // failed insert — the row may well exist. Say exactly that instead of
      // dereferencing undefined and reporting a generic 500 the operator would
      // reasonably read as "nothing was created".
      throw new Error("SSO configuration was written but the database returned no row — reload the list to confirm before retrying (a retry will report a duplicate).");
    }
    return rowToSsoConfig(rows[0]);
  } catch (err: any) {
    if (err?.code === "23505") {
      throw new SsoConfigConflictError(
        /host/i.test(String(err?.constraint ?? ""))
          ? "Another tenant already uses that portal hostname for this protocol — host-based login routing must be unambiguous."
          : `A ${cfg.protocol.toUpperCase()} configuration already exists for this tenant.`,
      );
    }
    throw err;
  }
}

/**
 * Update a config. Only the fields present in `patch` are written, so a partial
 * form submit cannot blank a column it never rendered. The tenant predicate is
 * part of the WHERE clause — an id belonging to another tenant updates 0 rows
 * and returns null, it never silently succeeds.
 */
export async function updateSsoConfig(
  id: string,
  tenantId: string,
  patch: Partial<SsoConfigInput>,
  actor?: string,
): Promise<SsoConfig | null> {
  if (!isUuid(id) || !tenantId) return null;
  await ensureSsoConfigSchema();
  const cfg = normalizeInput({ ...(patch as SsoConfigInput), tenantId, protocol: (patch.protocol ?? "saml") as SsoProtocol });
  // Same cross-tenant hostname claim guard as create (see assertHostHintAvailable):
  // an UPDATE that moves host_hint onto another tenant's portal hostname breaks
  // that tenant's host-based login routing just as effectively as a create would.
  if (patch.hostHint !== undefined && cfg.hostHint) await assertHostHintAvailable(cfg.hostHint, tenantId);
  const sets: string[] = [];
  const vals: unknown[] = [];
  const push = (frag: string, v: unknown) => { sets.push(frag.replace("$?", `$${vals.push(v)}`)); };

  if (patch.enabled !== undefined)              push("enabled = $?", patch.enabled === true);
  if (patch.displayName !== undefined)          push("display_name = $?", cfg.displayName);
  if (patch.hostHint !== undefined)             push("host_hint = $?", cfg.hostHint);
  if (patch.callbackUrl !== undefined)          push("callback_url = $?", patch.callbackUrl ?? null);
  if (patch.entryPoint !== undefined)           push("entry_point = $?", patch.entryPoint ?? null);
  if (patch.issuer !== undefined)               push("issuer = $?", patch.issuer ?? null);
  if (patch.idpCert !== undefined)              push("idp_cert = $?", patch.idpCert ?? null);
  if (patch.wantAssertionsSigned !== undefined) push("want_assertions_signed = $?", patch.wantAssertionsSigned !== false);
  if (patch.signatureAlgorithm !== undefined)   push("signature_algorithm = $?", cfg.signatureAlgorithm ?? "sha256");
  if (patch.spPrivateKey !== undefined)         push("sp_private_key = $?", encryptSecret(patch.spPrivateKey));
  if (patch.nameIdFormat !== undefined)         push("name_id_format = $?", patch.nameIdFormat ?? null);
  if (patch.attributeMapping !== undefined)     push("attribute_mapping = $?::jsonb", JSON.stringify(patch.attributeMapping ?? {}));
  if (patch.issuerUrl !== undefined)            push("issuer_url = $?", patch.issuerUrl ?? null);
  if (patch.clientId !== undefined)             push("client_id = $?", patch.clientId ?? null);
  if (patch.clientSecret !== undefined)         push("client_secret = $?", encryptSecret(patch.clientSecret));
  if (patch.scopes !== undefined)               push("scopes = $?::jsonb", JSON.stringify(cfg.scopes ?? []));
  if (patch.discoveryUrl !== undefined)         push("discovery_url = $?", patch.discoveryUrl ?? null);
  if (patch.allowedEmailDomains !== undefined)  push("allowed_email_domains = $?::jsonb", JSON.stringify(cfg.allowedEmailDomains ?? []));
  if (patch.jitProvisioning !== undefined)      push("jit_provisioning = $?", patch.jitProvisioning === true);
  if (patch.allowEmailAutoLink !== undefined)   push("allow_email_auto_link = $?", patch.allowEmailAutoLink !== false);
  if (patch.defaultRole !== undefined)          push("default_role = $?", patch.defaultRole ?? "viewer");
  if (patch.groupToRoleMap !== undefined)       push("group_to_role_map = $?::jsonb", JSON.stringify(patch.groupToRoleMap ?? {}));
  // `protocol` is deliberately NOT updatable: flipping it would leave the row
  // half-configured for the new protocol (SAML columns populated, OIDC columns
  // empty) and silently break the tenant's login. Delete and recreate instead.

  if (sets.length === 0) return getSsoConfigById(id, tenantId);
  push("updated_by = $?", actor ?? null);
  sets.push("updated_at = now()");

  const idParam = vals.push(id);
  const tenantParam = vals.push(tenantId);
  let result;
  try {
    result = await pool.query(
      `UPDATE sso_configs SET ${sets.join(", ")} WHERE id = $${idParam}::uuid AND tenant_id = $${tenantParam} RETURNING *`,
      vals,
    );
  } catch (err: any) {
    if (err?.code === "23505") {
      throw new SsoConfigConflictError("Another tenant already uses that portal hostname for this protocol — host-based login routing must be unambiguous.");
    }
    throw err;
  }
  const rows: Record<string, unknown>[] = result.rows ?? [];
  if (rows.length === 0) return null;
  const updated = rowToSsoConfig(rows[0]);
  invalidateSsoConfigCache(updated.tenantId, updated.protocol);
  return updated;
}

export async function deleteSsoConfig(id: string, tenantId: string): Promise<SsoConfig | null> {
  if (!isUuid(id) || !tenantId) return null;
  await ensureSsoConfigSchema();
  const rows = rowsOf(await db.execute(sql`
    DELETE FROM sso_configs WHERE id = ${id}::uuid AND tenant_id = ${tenantId} RETURNING *
  `));
  if (rows.length === 0) return null;
  const deleted = rowToSsoConfig(rows[0]);
  invalidateSsoConfigCache(deleted.tenantId, deleted.protocol);
  return deleted;
}

// ── HTTP surface (tenant-scoped, admin-only) ──────────────────────────────────

export interface SsoRouterDeps {
  isAuthenticated?: RequestHandler;
  enforceTenantIsolation?: RequestHandler;
  requireAdmin?: RequestHandler;
  apiLimiter?: RequestHandler;
}

/**
 * server/auth.ts is imported LAZILY (per request) rather than at module load.
 * auth.ts throws at import time when SESSION_SECRET is unset and it also imports
 * a large slice of the app; keeping it out of this module's static import graph
 * means samlAuth.ts / auth.ts can import THIS module for config resolution
 * without creating a cycle.
 */
const lazyIsAuthenticated: RequestHandler = (req, res, next) => {
  import("./auth")
    .then((m) => m.isAuthenticated(req, res, next))
    .catch((err) => next(err));
};

/** The role/id we attribute an audit record to. */
function actorOf(req: Request): string | undefined {
  const u = (req as any).user;
  return u?.id || u?.claims?.sub || undefined;
}

/**
 * The tenant this request may act on. ALWAYS the server-controlled session value
 * (set by enforceTenantIsolation from the DB-resolved user), NEVER req.body.
 *
 * A body-supplied tenantId is rejected outright when it disagrees: for a normal
 * user enforceTenantIsolation has already 403'd, but this router must be safe
 * even if it is ever mounted without that middleware — configuring another
 * tenant's IdP is a complete takeover of that tenant, so the check is repeated
 * here rather than assumed.
 */
function requestTenant(req: Request, res: Response): string | null {
  const sessionTenant: string | null = (req as any).tenantId ?? (req as any).user?.tenantId ?? null;
  const bodyTenant = typeof (req as any).body?.tenantId === "string" ? (req as any).body.tenantId.trim() : "";
  const isSuper = (req as any).isSuperAdmin === true || (req as any).user?.role === "superadmin";

  if (!sessionTenant) {
    // A superadmin viewing "all tenants" has tenantId=null. Mutating or reading a
    // specific IdP needs a concrete target — guessing one would be worse.
    res.status(400).json({
      message: isSuper
        ? "Select a specific tenant (X-Selected-Tenant header or ?tenantId=) before managing its SSO configuration."
        : "No tenant is associated with your account.",
    });
    return null;
  }
  if (bodyTenant && bodyTenant !== sessionTenant) {
    auditLog(SecurityEvents.TENANT_ISOLATION_VIOLATION, {
      action: "sso_config_cross_tenant_attempt",
      attemptedTenantId: bodyTenant,
      sessionTenantId: sessionTenant,
      path: req.path,
    }, req);
    res.status(403).json({ message: "Access denied: you cannot configure another tenant's identity provider." });
    return null;
  }
  return sessionTenant;
}

/** Coerce request-body JSON into an SsoConfigInput patch. Unknown keys are dropped. */
function bodyToPatch(body: any): Partial<SsoConfigInput> {
  const b = body ?? {};
  const patch: Partial<SsoConfigInput> = {};
  const str = (v: any) => (v === null ? null : v === undefined ? undefined : String(v));
  if (b.enabled !== undefined)              patch.enabled = b.enabled === true || b.enabled === "true";
  if (b.displayName !== undefined)          patch.displayName = str(b.displayName) ?? null;
  if (b.hostHint !== undefined)             patch.hostHint = str(b.hostHint) ?? null;
  if (b.callbackUrl !== undefined)          patch.callbackUrl = str(b.callbackUrl) ?? null;
  if (b.entryPoint !== undefined)           patch.entryPoint = str(b.entryPoint) ?? null;
  if (b.issuer !== undefined)               patch.issuer = str(b.issuer) ?? null;
  if (b.idpCert !== undefined)              patch.idpCert = str(b.idpCert) ?? null;
  if (b.wantAssertionsSigned !== undefined) patch.wantAssertionsSigned = b.wantAssertionsSigned === true || b.wantAssertionsSigned === "true";
  if (b.signatureAlgorithm !== undefined)   patch.signatureAlgorithm = str(b.signatureAlgorithm) ?? null;
  if (b.spPrivateKey !== undefined)         patch.spPrivateKey = str(b.spPrivateKey) ?? null;
  if (b.nameIdFormat !== undefined)         patch.nameIdFormat = str(b.nameIdFormat) ?? null;
  if (b.attributeMapping !== undefined)     patch.attributeMapping = asObject(b.attributeMapping) as SsoAttributeMapping;
  if (b.issuerUrl !== undefined)            patch.issuerUrl = str(b.issuerUrl) ?? null;
  if (b.clientId !== undefined)             patch.clientId = str(b.clientId) ?? null;
  if (b.clientSecret !== undefined)         patch.clientSecret = str(b.clientSecret) ?? null;
  if (b.scopes !== undefined)               patch.scopes = asStringArray(b.scopes);
  if (b.discoveryUrl !== undefined)         patch.discoveryUrl = str(b.discoveryUrl) ?? null;
  if (b.allowedEmailDomains !== undefined)  patch.allowedEmailDomains = asStringArray(b.allowedEmailDomains);
  if (b.jitProvisioning !== undefined)      patch.jitProvisioning = b.jitProvisioning === true || b.jitProvisioning === "true";
  if (b.allowEmailAutoLink !== undefined)   patch.allowEmailAutoLink = b.allowEmailAutoLink === true || b.allowEmailAutoLink === "true";
  if (b.defaultRole !== undefined)          patch.defaultRole = str(b.defaultRole) ?? null;
  if (b.groupToRoleMap !== undefined)       patch.groupToRoleMap = asObject(b.groupToRoleMap) as Record<string, string>;
  return patch;
}

/**
 * Restore secrets the client echoed back as the mask sentinel.
 *
 * The UI renders "***" for a stored secret; submitting the form unchanged would
 * otherwise PERSIST the literal "***" as the client secret / SP key — i.e. a
 * round-trip through the edit form would silently destroy the credential and
 * break every login for that tenant. Deleting the key leaves the stored value
 * untouched (the field is simply not in the patch).
 */
function dropMaskedSecrets(patch: Partial<SsoConfigInput>): void {
  for (const field of SSO_SECRET_FIELDS) {
    if (patch[field] === SSO_MASK) delete patch[field];
  }
}

/** Only the field NAMES are audited — never the values (they are credentials). */
function changedFieldNames(patch: Partial<SsoConfigInput>): string[] {
  return Object.keys(patch).filter((k) => k !== "tenantId");
}

/**
 * Tenant-scoped, ADMIN-ONLY SSO configuration CRUD.
 *
 * Mount at a base path, e.g. app.use("/api/sso/configs", createSsoConfigRouter()).
 * (`/api/sso` is already reserved in apiKeyService's read:config / manage:config
 * scope map, so API-key access to this surface is scope-gated as well.)
 *
 * Routes:
 *   GET    /            list this tenant's configs (masked)
 *   POST   /            create
 *   POST   /test        test an unsaved payload
 *   POST   /validate    validate an unsaved payload (no network calls)
 *   GET    /:id         read one (masked)
 *   PUT    /:id         update (PATCH is an alias)
 *   DELETE /:id         delete
 *   POST   /:id/test    test a stored config using its stored secrets
 *
 * EVERY mutation emits an audit event: changing a tenant's IdP is an
 * authentication-boundary change — whoever can do it can decide who is an admin
 * of that tenant tomorrow — so it belongs in the same trail as user and role
 * changes, not in a log file.
 */
export function createSsoConfigRouter(deps: SsoRouterDeps = {}): Router {
  const router = Router();
  const isAuthenticated = deps.isAuthenticated ?? lazyIsAuthenticated;
  const tenantIsolation = deps.enforceTenantIsolation ?? defaultEnforceTenantIsolation;
  const admin = deps.requireAdmin ?? defaultRequireAdmin;
  const limiter = deps.apiLimiter ?? defaultApiLimiter;

  // Order matters: authenticate → resolve tenant → require admin. requireAdmin
  // reads req.user.role, which auth.ts re-stamps from the DB on every request,
  // so an IdP-supplied "role" claim can never reach this surface.
  const guard: RequestHandler[] = [limiter, isAuthenticated, tenantIsolation, admin];

  const fail = (res: Response, status: number, message: string, extra?: Record<string, unknown>) =>
    res.status(status).json({ message, ...(extra ?? {}) });

  router.get("/", ...guard, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenant(req, res);
      if (!tenantId) return;
      const rows = await listSsoConfigs(tenantId);
      const masked = rows.map(describeSsoConfig);

      // Surface the env fallback explicitly so an operator can SEE that a tenant
      // with no row is still served by the legacy process-wide config — the most
      // confusing thing about a fallback is one you can't observe.
      const fallback: SsoConfig[] = [];
      for (const protocol of ["saml", "oidc"] as SsoProtocol[]) {
        if (rows.some((r) => r.protocol === protocol)) continue;
        const env = envSsoConfig(tenantId, protocol);
        if (env) fallback.push(maskSsoConfig(env));
      }
      // The origin a new connector's redirect URI will use (PUBLIC_BASE_URL), so
      // the wizard can show it before anything is saved. Empty when unset: the
      // wizard then uses the address the admin is browsing on.
      res.json({ configs: masked, envFallback: fallback, publicOrigin: ssoPublicOrigin({ callbackUrl: null }) });
    } catch (err: any) {
      if (isMissingTableError(err)) {
        // The table could not be created (restricted grants / read-only replica).
        // An EMPTY list would read as "this tenant has no SSO configured", which
        // is a different and much more comforting statement than the truth, so
        // report the storage failure explicitly alongside the env fallback that
        // is actually serving logins right now.
        log.warn(`GET sso configs: sso_configs table unavailable — ${err?.message ?? String(err)}`);
        const fallback: SsoConfig[] = [];
        for (const protocol of ["saml", "oidc"] as SsoProtocol[]) {
          const env = envSsoConfig((req as any).tenantId ?? "", protocol);
          if (env) fallback.push(maskSsoConfig(env));
        }
        return res.status(503).json({
          message: "The SSO configuration table is unavailable, so stored configurations cannot be read or written. Logins are being served by the SAML_*/OIDC_* environment configuration (if any).",
          configs: [],
          envFallback: fallback,
          schemaError: ssoSchemaFailureReason() ?? (err?.message ?? String(err)),
        });
      }
      log.error(`GET sso configs failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      fail(res, 500, "Failed to list SSO configurations");
    }
  });

  router.post("/validate", ...guard, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenant(req, res);
      if (!tenantId) return;
      const patch = bodyToPatch(req.body);
      dropMaskedSecrets(patch);
      const protocol = (req.body?.protocol === "oidc" ? "oidc" : "saml") as SsoProtocol;
      const result = await validateSsoConfig({ ...patch, tenantId, protocol } as SsoConfigInput);
      res.json(result);
    } catch (err: any) {
      log.error(`POST sso validate failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      fail(res, 500, "Validation failed");
    }
  });

  router.post("/test", ...guard, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenant(req, res);
      if (!tenantId) return;
      const protocol = req.body?.protocol;
      if (protocol !== "saml" && protocol !== "oidc") return fail(res, 400, "protocol must be 'saml' or 'oidc'");
      const patch = bodyToPatch(req.body);
      // A masked secret in a pre-save test means the operator is testing an
      // EXISTING config from the edit form: pull the stored secret rather than
      // testing with the literal "***" (which would fail confusingly).
      if (patch.clientSecret === SSO_MASK || patch.spPrivateKey === SSO_MASK) {
        const stored = await getSsoConfig(tenantId, protocol);
        if (stored) {
          if (patch.clientSecret === SSO_MASK) patch.clientSecret = stored.clientSecret;
          if (patch.spPrivateKey === SSO_MASK) patch.spPrivateKey = stored.spPrivateKey;
        } else {
          dropMaskedSecrets(patch);
        }
      }
      const result = await testSsoConfig({ ...patch, tenantId, protocol } as SsoConfigInput);
      res.json(result);
    } catch (err: any) {
      log.error(`POST sso test failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      fail(res, 500, "SSO test failed");
    }
  });

  router.post("/", ...guard, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenant(req, res);
      if (!tenantId) return;
      const protocol = req.body?.protocol;
      if (protocol !== "saml" && protocol !== "oidc") return fail(res, 400, "protocol must be 'saml' or 'oidc'");

      const requestedId = req.body?.id;
      if (requestedId !== undefined && requestedId !== null && !isUuid(String(requestedId))) {
        return fail(res, 400, "id must be a UUID");
      }

      const patch = bodyToPatch(req.body);
      dropMaskedSecrets(patch); // nothing to restore on create — a literal mask is never a secret
      const input: SsoConfigInput = { ...patch, tenantId, protocol };

      const validation = await validateSsoConfig(input);
      if (!validation.valid) {
        return fail(res, 400, "SSO configuration is invalid", { errors: validation.errors, warnings: validation.warnings });
      }

      const created = await createSsoConfig(input, actorOf(req), requestedId ? { id: String(requestedId) } : {});

      // A stored row SHADOWS the env fallback even when it is disabled (see THE
      // FALLBACK CONTRACT). So saving a half-finished, disabled draft silently
      // switches this tenant's SSO OFF if the deployment was relying on
      // SAML_*/OIDC_*. That is an authentication outage produced by an action that
      // otherwise reads as "I only created a draft" — say it out loud, in the
      // response the admin is looking at and in the audit trail.
      const shadowedEnv = envSsoConfig(tenantId, created.protocol);
      const responseWarnings = [...validation.warnings];
      if (!created.enabled) {
        responseWarnings.push(
          shadowedEnv
            ? `Saved DISABLED. A stored configuration takes precedence over the deployment-wide ${created.protocol.toUpperCase()} environment variables, so ${created.protocol.toUpperCase()} SSO is now OFF for this tenant — it was previously served by the environment configuration. Set enabled=true to activate this IdP, or delete this row to go back to the environment configuration.`
            : `Saved DISABLED — this IdP will not be offered at login until you set enabled=true.`,
        );
      }

      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "sso_config_created",
        resourceType: "sso_config",
        resourceId: created.id,
        tenantId,
        protocol: created.protocol,
        enabled: created.enabled,
        displayName: created.displayName,
        // Credential VALUES never appear in the audit record — only whether one is set.
        hasClientSecret: !!created.clientSecret,
        hasSpPrivateKey: !!created.spPrivateKey,
        // Did creating this row take the tenant off the env-configured IdP?
        shadowsEnvFallback: !!shadowedEnv,
        suppressedEnvSso: !!shadowedEnv && !created.enabled,
        description: `SSO ${created.protocol.toUpperCase()} configuration created for tenant ${tenantId}`,
      }, req);

      res.status(201).json({ config: describeSsoConfig(created), warnings: responseWarnings });
    } catch (err: any) {
      if (err instanceof SsoConfigConflictError) return fail(res, 409, err.message);
      log.error(`POST sso config failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      fail(res, 500, "Failed to create SSO configuration");
    }
  });

  router.get("/:id", ...guard, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenant(req, res);
      if (!tenantId) return;
      const cfg = await getSsoConfigById(req.params.id, tenantId);
      // 404 (not 403) for another tenant's id: the response must not confirm that
      // the id exists somewhere else in the deployment.
      if (!cfg) return fail(res, 404, "SSO configuration not found");
      res.json({ config: describeSsoConfig(cfg) });
    } catch (err: any) {
      log.error(`GET sso config failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      fail(res, 500, "Failed to load SSO configuration");
    }
  });

  const updateHandler: RequestHandler = async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenant(req, res);
      if (!tenantId) return;
      const existing = await getSsoConfigById(req.params.id, tenantId);
      if (!existing) return fail(res, 404, "SSO configuration not found");

      const patch = bodyToPatch(req.body);
      dropMaskedSecrets(patch);
      // OIDC sends clientSecret to the token endpoint the issuer/discovery URL
      // names: moving either while keeping the stored secret would hand it to the
      // new IdP at the next login. Enter it again (server/lib/credentialDestination.ts).
      const movedSecret = credentialMustBeReentered(
        movedDestination([["issuerUrl", patch.issuerUrl, existing.issuerUrl], ["discoveryUrl", patch.discoveryUrl, existing.discoveryUrl]]),
        [{ field: "clientSecret", stored: existing.clientSecret, incoming: patch.clientSecret }]);
      if (movedSecret) return fail(res, 400, movedSecret);
      if (req.body?.protocol && req.body.protocol !== existing.protocol) {
        return fail(res, 400, "protocol cannot be changed — delete this configuration and create one for the other protocol");
      }

      // Validate the RESULT of the merge, not the patch: a patch that clears a
      // required field is only detectable against the merged config.
      const merged: SsoConfigInput = {
        ...(existing as unknown as SsoConfigInput),
        ...patch,
        tenantId,
        protocol: existing.protocol,
      };
      const validation = await validateSsoConfig(merged);
      if (!validation.valid) {
        return fail(res, 400, "SSO configuration is invalid", { errors: validation.errors, warnings: validation.warnings });
      }

      const updated = await updateSsoConfig(req.params.id, tenantId, { ...patch, protocol: existing.protocol }, actorOf(req));
      if (!updated) return fail(res, 404, "SSO configuration not found");

      // Disabling a row does NOT hand the tenant back to the env configuration —
      // the row still wins (that is the point of the contract: disabling must not
      // silently re-enable a deployment-wide IdP). An admin who expects a fallback
      // would otherwise discover SSO is simply off, at the next login attempt.
      const responseWarnings = [...validation.warnings];
      if (existing.enabled && !updated.enabled) {
        responseWarnings.push(
          `${updated.protocol.toUpperCase()} SSO is now OFF for this tenant. Disabling a stored configuration does NOT fall back to the deployment-wide ${updated.protocol === "saml" ? "SAML_*" : "OIDC_*"} environment configuration — the stored row remains authoritative. Delete this configuration if you want the environment configuration to take over.`,
        );
      }

      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "sso_config_updated",
        resourceType: "sso_config",
        resourceId: updated.id,
        tenantId,
        protocol: updated.protocol,
        enabled: updated.enabled,
        // Field NAMES only. `enabledChanged` is called out because enabling or
        // disabling a tenant's IdP is the highest-impact edit on this surface.
        changedFields: changedFieldNames(patch),
        enabledChanged: existing.enabled !== updated.enabled,
        secretRotated: patch.clientSecret !== undefined || patch.spPrivateKey !== undefined,
        // A host_hint change re-points which portal hostname routes to this
        // tenant's IdP — a login-routing change, worth its own audit field.
        hostHintChanged: patch.hostHint !== undefined && patch.hostHint !== existing.hostHint,
        description: `SSO ${updated.protocol.toUpperCase()} configuration updated for tenant ${tenantId}`,
      }, req);

      res.json({ config: describeSsoConfig(updated), warnings: responseWarnings });
    } catch (err: any) {
      if (err instanceof SsoConfigConflictError) return fail(res, 409, err.message);
      log.error(`PUT sso config failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      fail(res, 500, "Failed to update SSO configuration");
    }
  };
  router.put("/:id", ...guard, updateHandler);
  router.patch("/:id", ...guard, updateHandler);

  router.delete("/:id", ...guard, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenant(req, res);
      if (!tenantId) return;
      const deleted = await deleteSsoConfig(req.params.id, tenantId);
      if (!deleted) return fail(res, 404, "SSO configuration not found");

      // Deleting the row does NOT disable SSO if the deployment still sets
      // SAML_*/OIDC_* — the tenant reverts to the env fallback. Say so in both
      // the audit record and the response instead of letting the admin believe
      // they turned SSO off.
      const fallback = envSsoConfig(tenantId, deleted.protocol);
      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "sso_config_deleted",
        resourceType: "sso_config",
        resourceId: deleted.id,
        tenantId,
        protocol: deleted.protocol,
        revertsToEnvFallback: !!fallback,
        description: `SSO ${deleted.protocol.toUpperCase()} configuration deleted for tenant ${tenantId}`,
      }, req);

      res.json({
        message: "SSO configuration deleted",
        revertedToEnvFallback: !!fallback,
        ...(fallback
          ? { note: `This tenant now falls back to the deployment-wide ${deleted.protocol.toUpperCase()} environment configuration. To disable SSO entirely, unset the ${deleted.protocol === "saml" ? "SAML_*" : "OIDC_*"} environment variables or create a disabled configuration instead.` }
          : {}),
      });
    } catch (err: any) {
      log.error(`DELETE sso config failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      fail(res, 500, "Failed to delete SSO configuration");
    }
  });

  router.post("/:id/test", ...guard, async (req: Request, res: Response) => {
    try {
      const tenantId = requestTenant(req, res);
      if (!tenantId) return;
      const cfg = await getSsoConfigById(req.params.id, tenantId);
      if (!cfg) return fail(res, 404, "SSO configuration not found");
      const result = await testSsoConfig(cfg);
      // A test is a read, but it makes the SERVER talk to a tenant-supplied
      // endpoint, so it is worth an audit line (without the result payload).
      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "sso_config_tested",
        resourceType: "sso_config",
        resourceId: cfg.id,
        tenantId,
        protocol: cfg.protocol,
        success: result.success,
        outcome: result.success ? "success" : "failure",
        description: `SSO ${cfg.protocol.toUpperCase()} configuration tested for tenant ${tenantId}`,
      }, req);
      res.json(result);
    } catch (err: any) {
      log.error(`POST sso config test failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      fail(res, 500, "SSO test failed");
    }
  });

  return router;
}

/** Ready-to-mount router using the standard middleware stack. */
export const ssoConfigRouter: Router = createSsoConfigRouter();

export default ssoConfigRouter;
