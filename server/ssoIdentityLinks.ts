/**
 * SSO identity links — how an IdP identity is bound to an ExSIEM account
 * (review D-06), shared by the SAML verify callbacks (samlAuth.ts) and the
 * per-tenant OIDC verify (ssoLogin.ts).
 *
 * THE BINDING RULE
 * ----------------
 * An SSO login identifies itself by (config, subject): the sso_configs row it
 * arrived through (or "env:saml" / "env:oidc" for the process-wide env
 * configuration) and the IdP's stable identifier — the SAML NameID or the OIDC
 * `sub`. The first successful login through a config writes that pair into
 * `sso_identity_links`; every later login binds BY THAT PAIR and never by
 * e-mail again. So an e-mail edited at the IdP can no longer be pointed at a
 * different ExSIEM account, and an account's e-mail can change at the IdP
 * without the user being provisioned twice.
 *
 * The e-mail is consulted exactly once — on a FIRST login with no link — and
 * only within a policy that fails closed:
 *   - never onto a password-based account (the historical guard, kept);
 *   - never onto a superadmin (cross-tenant authority is not something a
 *     tenant's directory administrator gets to capture);
 *   - for a stored (per-tenant) config additionally: the config must permit
 *     e-mail auto-link, the account must belong to the config's tenant, and
 *     its role must be at or below what the config could have provisioned by
 *     itself (provisionableCeiling) — an IdP may only take over accounts it
 *     could have created.
 *
 * The env-configured platform IdP keeps its historical e-mail behaviour apart
 * from the superadmin refusal, which applies everywhere: it is the one case in
 * the review's finding, and a superadmin always has the native login.
 *
 * #StumpIndustriesLLC;)
 */
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { provisionableCeiling, roleWithinCeiling, type SsoConfig } from "./ssoConfig";

const log = createChildLogger("sso-links");

/** Link "config id" for the process-wide SAML_* / OIDC_* env configuration. */
export const ENV_SAML_LINK_CONFIG_ID = "env:saml";
export const ENV_OIDC_LINK_CONFIG_ID = "env:oidc";

/**
 * A transient NameID is minted per login by design, so it can never identify
 * the same person twice; binding on it would create a dead link per login and
 * never match one. Such an assertion falls back to the (policy-gated) e-mail
 * path on every login. Operators wanting subject binding configure a
 * persistent / emailAddress / unspecified NameID format at the IdP.
 */
const TRANSIENT_NAMEID = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
const MAX_SUBJECT_LEN = 1024;

/** The subject to bind on, or null when this identity carries no bindable subject. */
export function bindableSubject(subject: unknown, format?: unknown): string | null {
  const s = typeof subject === "string" ? subject.trim() : "";
  if (!s || s.length > MAX_SUBJECT_LEN) return null;
  if (typeof format === "string" && format.trim() === TRANSIENT_NAMEID) return null;
  return s;
}

// ── Table (created at boot in server/index.ts and by shared/schema.ts; this
// lazy guard covers an install whose boot DDL was refused) ───────────────────
let _tableReady: Promise<void> | null = null;
let _tableFailedAt = 0;
const TABLE_RETRY_COOLDOWN_MS = 60_000;

function ensureTable(): Promise<void> {
  if (_tableReady) return _tableReady;
  if (_tableFailedAt && Date.now() - _tableFailedAt < TABLE_RETRY_COOLDOWN_MS) {
    return Promise.reject(new Error("sso_identity_links table unavailable (retry cooldown)"));
  }
  const p = (async () => {
    await db.execute(sql`CREATE TABLE IF NOT EXISTS sso_identity_links (
      id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
      config_id text NOT NULL,
      tenant_id varchar NOT NULL,
      protocol text NOT NULL,
      subject text NOT NULL,
      user_id varchar NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at timestamp DEFAULT now(),
      last_login_at timestamp
    )`);
    await db.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_links_config_subject_uniq ON sso_identity_links (config_id, subject)`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS sso_identity_links_user_idx ON sso_identity_links (user_id)`);
  })().catch((e: any) => {
    _tableReady = null;
    _tableFailedAt = Date.now();
    throw e;
  });
  _tableReady = p;
  return p;
}

function rowsOf(result: unknown): Record<string, unknown>[] {
  if (Array.isArray(result)) return result as Record<string, unknown>[];
  const r = (result as any)?.rows;
  return Array.isArray(r) ? r : [];
}

/**
 * The user this (config, subject) is bound to, or null. Throws on a storage
 * failure: a caller that cannot tell whether a link exists must not fall
 * through to the e-mail path (which would let a transient DB blip turn a
 * subject-bound login into an e-mail-bound one).
 */
export async function findLinkedUserId(configId: string, subject: string): Promise<string | null> {
  await ensureTable();
  const rows = rowsOf(await db.execute(sql`
    SELECT user_id FROM sso_identity_links WHERE config_id = ${configId} AND subject = ${subject} LIMIT 1
  `));
  return rows.length ? String(rows[0].user_id) : null;
}

/**
 * Persist (config, subject) → user. Returns false — and writes nothing — when
 * the subject is ALREADY bound to a different user: a stored binding is never
 * silently re-pointed, not even by a login that passed every other check.
 */
export async function recordSsoLink(link: {
  configId: string; tenantId: string; protocol: "saml" | "oidc"; subject: string; userId: string;
}): Promise<boolean> {
  await ensureTable();
  const rows = rowsOf(await db.execute(sql`
    INSERT INTO sso_identity_links (config_id, tenant_id, protocol, subject, user_id, last_login_at)
    VALUES (${link.configId}, ${link.tenantId}, ${link.protocol}, ${link.subject}, ${link.userId}, now())
    ON CONFLICT (config_id, subject) DO UPDATE
      SET last_login_at = now()
      WHERE sso_identity_links.user_id = EXCLUDED.user_id
    RETURNING user_id
  `));
  if (rows.length === 0) {
    log.warn("SSO subject is already bound to a different account — refusing to re-point the link", { configId: link.configId });
    return false;
  }
  return true;
}

// ── Policy ────────────────────────────────────────────────────────────────────

interface AccountLike {
  id?: string;
  role?: string | null;
  tenantId?: string | null;
  passwordHash?: string | null;
  isActive?: boolean | null;
}

/**
 * Why a login bound BY SUBJECT to `user` must still be refused, or null.
 * `cfg` is the stored per-tenant config, or null for the env configuration.
 */
export function linkedLoginRefusal(cfg: SsoConfig | null, user: AccountLike | null | undefined): string | null {
  if (!user || !user.id) return "The account linked to this SSO identity no longer exists";
  if (cfg && cfg.source === "database") {
    if ((user.tenantId ?? null) !== cfg.tenantId) return "This account is no longer part of this organization";
    // A tenant's IdP never mints a platform-superadmin session, linked or not:
    // superadmin is cross-tenant authority and a per-tenant directory must not
    // be the thing that decides when it is exercised.
    if (user.role === "superadmin") return "A per-tenant identity provider cannot sign in a platform superadmin";
  }
  return null;
}

/**
 * Why a FIRST login may not bind, by e-mail, onto the existing account
 * `existing` — or null when the auto-link is permitted. `cfg` is the stored
 * per-tenant config, or null for the env configuration (which keeps its
 * historical e-mail behaviour apart from the superadmin refusal).
 */
export function emailAutoLinkRefusal(cfg: SsoConfig | null, existing: AccountLike): string | null {
  if (existing.passwordHash) return "This email belongs to a password-based account; SSO auto-link is not permitted";
  if (existing.role === "superadmin") return "A superadmin account is never bound to an SSO identity by email";
  if (cfg && cfg.source === "database") {
    if (cfg.allowEmailAutoLink === false) return "Linking an existing account by email is disabled for this organization's SSO; ask an administrator to link it";
    if ((existing.tenantId ?? null) !== cfg.tenantId) return "This account is not part of this organization";
    const ceiling = provisionableCeiling(cfg);
    if (!roleWithinCeiling(existing.role, ceiling)) {
      return `This account holds a role (${existing.role}) above what this identity provider may provision (${ceiling}); SSO auto-link is not permitted`;
    }
  }
  return null;
}
