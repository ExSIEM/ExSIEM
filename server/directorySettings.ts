/**
 * Deployment-wide directory settings, kept in the database instead of the
 * server's environment: the on-premises LDAP connection and the SCIM switch.
 *
 * WHY. Both used to be environment-only. The Sign-in page showed a table of
 * LDAP_* names to put in .env and told the admin to restart, and SCIM said the
 * same about SCIM_ENABLED. That table was also wrong — it listed LDAP_BIND_PW
 * and LDAP_ENABLED, neither of which anything reads — so following the page
 * left the bind password empty. Settings saved here take effect on the next
 * request, on every node, with no restart.
 *
 * THE ENVIRONMENT STILL WORKS. LDAP_* is the fallback when nothing is saved,
 * and SCIM_ENABLED=true still turns SCIM on (the operator's choice in .env is
 * not something a screen can overrule).
 *
 * THE BIND PASSWORD. Encrypted at rest (security.encryptField), never returned
 * by any read, and only ever sent to the host, port and bind DN it was saved
 * with: change any of the three and the password has to be entered again.
 * That is the same rule /api/ldap/sync already applies to LDAP_BIND_PASSWORD,
 * and the reason is the same — otherwise anyone who can edit the target can
 * point the directory's service account at a server they control.
 *
 * Both settings are deployment-wide (one directory, one SCIM surface per
 * install), so the routes that change them are superadmin-only.
 */
import { eq } from "drizzle-orm";
import { db } from "./db";
import { systemSettings } from "@shared/schema";
import { encryptField, decryptField } from "./security";
import type { LdapConfig } from "./ldapSync";

export const LDAP_SETTINGS_KEY = "directory.ldap";
export const SCIM_SETTINGS_KEY = "directory.scim.enabled";
const BIND_PASSWORD_CONTEXT = "system_settings:directory.ldap:bindPassword";

/** Everything about the LDAP connection except the password. */
export interface LdapSettings {
  host: string;
  port: number;
  useSsl: boolean;
  baseDn: string;
  bindDn: string;
  userFilter: string;
  emailAttr: string;
  firstNameAttr: string;
  lastNameAttr: string;
  groupAttr: string;
  adminGroupDn: string;
  analystGroupDn: string;
}

export type DirectorySource = "database" | "env" | "none";

export const LDAP_DEFAULTS: Omit<LdapSettings, "host" | "baseDn" | "bindDn"> = {
  port: 389,
  useSsl: false,
  userFilter: "(objectClass=user)",
  emailAttr: "mail",
  firstNameAttr: "givenName",
  lastNameAttr: "sn",
  groupAttr: "memberOf",
  adminGroupDn: "",
  analystGroupDn: "",
};

interface StoredLdap extends LdapSettings {
  bindPasswordEnc: string;
  updatedBy?: string;
}

// ── Validation ────────────────────────────────────────────────────────────────

const ATTR_RE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;

function balancedFilter(f: string): boolean {
  if (!f.startsWith("(") || !f.endsWith(")") || f.length > 512 || f.includes("\x00")) return false;
  let depth = 0;
  for (const ch of f) {
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    if (depth < 0) return false;
  }
  return depth === 0;
}

/**
 * Normalise what the form sent and say, in the admin's terms, what is wrong
 * with it. Blank optional fields take the defaults; nothing is invented for the
 * three required ones.
 */
export function validateLdapSettings(input: Record<string, unknown>): { settings: LdapSettings; errors: string[] } {
  const str = (v: unknown) => (typeof v === "string" ? v.trim() : "");
  const useSsl = input.useSsl === true;
  const portRaw = input.port === undefined || input.port === "" || input.port === null ? (useSsl ? 636 : 389) : Number(input.port);
  const settings: LdapSettings = {
    host: str(input.host).replace(/^ldaps?:\/\//i, "").replace(/\/+$/, ""),
    port: portRaw,
    useSsl,
    baseDn: str(input.baseDn),
    bindDn: str(input.bindDn),
    userFilter: str(input.userFilter) || LDAP_DEFAULTS.userFilter,
    emailAttr: str(input.emailAttr) || LDAP_DEFAULTS.emailAttr,
    firstNameAttr: str(input.firstNameAttr) || LDAP_DEFAULTS.firstNameAttr,
    lastNameAttr: str(input.lastNameAttr) || LDAP_DEFAULTS.lastNameAttr,
    groupAttr: str(input.groupAttr) || LDAP_DEFAULTS.groupAttr,
    adminGroupDn: str(input.adminGroupDn),
    analystGroupDn: str(input.analystGroupDn),
  };
  const errors: string[] = [];
  if (!settings.host) errors.push("Enter the directory server's host name, for example dc01.corp.example.com.");
  else if (settings.host.length > 253 || /[\s/@]/.test(settings.host)) errors.push("The host must be a host name or address only, with no spaces, path or user name.");
  if (!Number.isInteger(settings.port) || settings.port < 1 || settings.port > 65535) errors.push("The port must be a whole number from 1 to 65535 (389 for LDAP, 636 for LDAPS).");
  if (!settings.baseDn) errors.push("Enter the base DN to search for people, for example DC=corp,DC=example,DC=com.");
  if (!settings.bindDn) errors.push("Enter the DN of the service account ExSIEM signs in to the directory as.");
  for (const [k, v] of [["base DN", settings.baseDn], ["bind DN", settings.bindDn], ["admin group DN", settings.adminGroupDn], ["analyst group DN", settings.analystGroupDn]] as const) {
    if (v.length > 1024) errors.push(`The ${k} is too long (1024 characters at most).`);
  }
  if (!balancedFilter(settings.userFilter)) errors.push("The user filter must be one LDAP filter in parentheses, for example (objectClass=user).");
  for (const [k, v] of [["email", settings.emailAttr], ["first name", settings.firstNameAttr], ["last name", settings.lastNameAttr], ["group", settings.groupAttr]] as const) {
    if (!ATTR_RE.test(v)) errors.push(`The ${k} attribute must be a single attribute name, such as mail.`);
  }
  return { settings, errors };
}

// ── LDAP: reading ─────────────────────────────────────────────────────────────

function ldapFromEnv(): { settings: LdapSettings; bindPassword: string } | null {
  // Each variable is read by its full name, not through an alias: that is how
  // the env inventory (tests/env-reference-ratchet.test.ts) finds settings.
  if (!process.env.LDAP_HOST) return null;
  return {
    settings: {
      host: process.env.LDAP_HOST,
      port: parseInt(process.env.LDAP_PORT || "389", 10),
      useSsl: process.env.LDAP_USE_SSL === "true",
      baseDn: process.env.LDAP_BASE_DN || "",
      bindDn: process.env.LDAP_BIND_DN || "",
      userFilter: process.env.LDAP_USER_FILTER || LDAP_DEFAULTS.userFilter,
      emailAttr: process.env.LDAP_EMAIL_ATTR || LDAP_DEFAULTS.emailAttr,
      firstNameAttr: process.env.LDAP_FIRST_NAME_ATTR || LDAP_DEFAULTS.firstNameAttr,
      lastNameAttr: process.env.LDAP_LAST_NAME_ATTR || LDAP_DEFAULTS.lastNameAttr,
      groupAttr: process.env.LDAP_GROUP_ATTR || LDAP_DEFAULTS.groupAttr,
      adminGroupDn: process.env.LDAP_ADMIN_GROUP_DN || "",
      analystGroupDn: process.env.LDAP_ANALYST_GROUP_DN || "",
    },
    bindPassword: process.env.LDAP_BIND_PASSWORD || "",
  };
}

async function readStoredLdap(): Promise<StoredLdap | null> {
  const [row] = await db.select().from(systemSettings).where(eq(systemSettings.key, LDAP_SETTINGS_KEY)).limit(1);
  if (!row?.value) return null;
  try { return JSON.parse(row.value) as StoredLdap; } catch { return null; }
}

function stripStored(s: StoredLdap): LdapSettings {
  const { bindPasswordEnc: _p, updatedBy: _u, ...settings } = s;
  return { ...LDAP_DEFAULTS, ...settings } as LdapSettings;
}

/**
 * The LDAP connection in force, for display: where it comes from, its settings
 * and whether a password is set. The password itself is never part of this.
 */
export async function describeLdap(): Promise<{ source: DirectorySource; settings: LdapSettings | null; bindPasswordSet: boolean; problem?: string }> {
  const stored = await readStoredLdap();
  if (stored) {
    let problem: string | undefined;
    if (stored.bindPasswordEnc) {
      try { decryptField(stored.bindPasswordEnc, BIND_PASSWORD_CONTEXT); } catch {
        problem = "The saved bind password cannot be decrypted with this server's FIELD_ENCRYPTION_KEY. Enter it again.";
      }
    }
    return { source: "database", settings: stripStored(stored), bindPasswordSet: !!stored.bindPasswordEnc && !problem, problem };
  }
  const env = ldapFromEnv();
  if (env) return { source: "env", settings: env.settings, bindPasswordSet: !!env.bindPassword };
  return { source: "none", settings: null, bindPasswordSet: false };
}

/**
 * The full configuration a sync or test runs with — saved settings first, the
 * LDAP_* environment second — with the password from the SAME source as the
 * target. Null when neither is set, or the saved password cannot be read.
 */
export async function ldapConfigInForce(tenantId: string): Promise<LdapConfig | null> {
  const stored = await readStoredLdap();
  if (stored) {
    let bindPassword: string;
    try { bindPassword = stored.bindPasswordEnc ? decryptField(stored.bindPasswordEnc, BIND_PASSWORD_CONTEXT) : ""; } catch { return null; }
    return { ...stripStored(stored), bindPassword, tenantId };
  }
  const env = ldapFromEnv();
  return env ? { ...env.settings, bindPassword: env.bindPassword, tenantId } : null;
}

// ── LDAP: writing ─────────────────────────────────────────────────────────────

/**
 * Save the LDAP connection. A blank password keeps the saved one only while the
 * host, port and bind DN are unchanged — the password belongs to that target.
 */
export async function saveLdapSettings(
  input: Record<string, unknown>,
  actor: string,
): Promise<{ ok: true; settings: LdapSettings } | { ok: false; errors: string[] }> {
  const { settings, errors } = validateLdapSettings(input);
  const newPassword = typeof input.bindPassword === "string" ? input.bindPassword : "";
  const stored = await readStoredLdap();
  let bindPasswordEnc = "";
  if (newPassword) {
    if (newPassword.length > 1024) errors.push("The bind password is too long.");
    else bindPasswordEnc = encryptField(newPassword, BIND_PASSWORD_CONTEXT);
  } else if (stored?.bindPasswordEnc) {
    const sameTarget = stored.host === settings.host && stored.port === settings.port && stored.bindDn === settings.bindDn;
    if (sameTarget) bindPasswordEnc = stored.bindPasswordEnc;
    else errors.push("You changed the host, port or bind DN, so enter the bind password again. A saved password is only ever sent to the server it was saved for.");
  } else {
    errors.push("Enter the bind password for the service account.");
  }
  if (errors.length) return { ok: false, errors };
  const value: StoredLdap = { ...settings, bindPasswordEnc, updatedBy: actor };
  await db.insert(systemSettings)
    .values({ key: LDAP_SETTINGS_KEY, value: JSON.stringify(value), updatedAt: new Date() })
    .onConflictDoUpdate({ target: systemSettings.key, set: { value: JSON.stringify(value), updatedAt: new Date() } });
  return { ok: true, settings };
}

/** Remove the saved connection; the LDAP_* environment, if any, applies again. */
export async function clearLdapSettings(): Promise<void> {
  await db.delete(systemSettings).where(eq(systemSettings.key, LDAP_SETTINGS_KEY));
}

// ── SCIM switch ───────────────────────────────────────────────────────────────

// Read on every SCIM request, so cached briefly. Short enough that a switch on
// one node reaches every node within seconds; a write here clears it at once.
const SCIM_CACHE_MS = 5000;
let scimCache: { value: boolean; at: number } | null = null;

async function storedScimSwitch(): Promise<boolean> {
  if (scimCache && Date.now() - scimCache.at < SCIM_CACHE_MS) return scimCache.value;
  let value: boolean;
  try {
    const [row] = await db.select().from(systemSettings).where(eq(systemSettings.key, SCIM_SETTINGS_KEY)).limit(1);
    value = row?.value === "true";
  } catch {
    // An unreachable database keeps SCIM off rather than guessing it on.
    value = false;
  }
  scimCache = { value, at: Date.now() };
  return value;
}

/** Whether SCIM answers: SCIM_ENABLED=true in the environment, or switched on here. */
export async function scimIsOn(): Promise<{ enabled: boolean; source: DirectorySource }> {
  if (process.env.SCIM_ENABLED === "true") return { enabled: true, source: "env" };
  const on = await storedScimSwitch();
  return { enabled: on, source: on ? "database" : "none" };
}

export async function setScimSwitch(enabled: boolean): Promise<void> {
  await db.insert(systemSettings)
    .values({ key: SCIM_SETTINGS_KEY, value: String(enabled), updatedAt: new Date() })
    .onConflictDoUpdate({ target: systemSettings.key, set: { value: String(enabled), updatedAt: new Date() } });
  scimCache = null;
}

/** Test seam: forget the cached switch. */
export function _resetScimCacheForTests(): void { scimCache = null; }
