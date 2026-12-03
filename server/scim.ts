/**
 * SCIM 2.0 (RFC 7643 / RFC 7644) — the pure half of user provisioning.
 *
 * Everything here is a function of its arguments: filter parsing, PatchOp
 * application, the User resource shape, the role ceiling and token generation.
 * server/scimRoutes.ts owns the HTTP surface, the bearer authentication and
 * the database; keeping this half free of both lets the invariants be stated
 * (and tested) without a server.
 *
 * Security decisions that live here:
 *
 *   - The role an IdP asks for is CLAMPED to the token's ceiling, and the
 *     ceiling itself is never above `admin`. `superadmin` is cross-tenant
 *     authority and is refused outright — an IdP attribute the customer's
 *     directory admin (and in some IdPs the user) controls must never be able
 *     to escape its tenancy. Mirrors the SAML/OIDC provisioning ceiling in
 *     server/ssoConfig.ts (PROVISIONABLE_ROLES).
 *   - `userName` IS the account email. `emails` is accepted and ignored so an
 *     Entra mapping of `emails[type eq "work"].value` cannot swap a login
 *     identity behind the IdP's back.
 *   - A SCIM User resource is built from an explicit field list; there is no
 *     spread of the database row, so passwordHash / mfaSecret / backupCodes
 *     cannot leak by omission.
 *
 * #StumpIndustriesLLC;)
 */
import { createHash, randomBytes } from "crypto";
import { BRAND_SUPPORT_URL } from "@shared/brand";

export const SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
export const SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
export const SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
export const SCIM_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";
export const SCIM_SPC_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
export const SCIM_RESOURCE_TYPE_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
export const SCIM_SCHEMA_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema";
export const SCIM_CONTENT_TYPE = "application/scim+json";

/** Bearer token shape: a recognisable prefix + 256 bits of entropy. */
export const SCIM_TOKEN_PREFIX = "exsiem_scim_";
export const SCIM_TOKEN_RE = /^exsiem_scim_[0-9a-f]{64}$/;

/** Hard cap on what a SCIM token may provision. `superadmin` is cross-tenant. */
export const SCIM_PROVISIONABLE_ROLES = ["viewer", "analyst", "content_developer", "admin"] as const;
export type ScimRole = (typeof SCIM_PROVISIONABLE_ROLES)[number];
export const SCIM_DEFAULT_ROLE: ScimRole = "viewer";
export const SCIM_DEFAULT_MAX_ROLE: ScimRole = "analyst";

const RANK: Record<string, number> = { viewer: 0, analyst: 1, content_developer: 2, admin: 3, superadmin: 4 };

export function isScimRole(v: unknown): v is ScimRole {
  return typeof v === "string" && (SCIM_PROVISIONABLE_ROLES as readonly string[]).includes(v);
}

/** Is `role` at or below `ceiling` on the ladder? Unknown roles are never "below". */
export function roleWithinCeiling(role: string | null | undefined, ceiling: string): boolean {
  const r = RANK[String(role ?? "viewer")];
  const c = RANK[ceiling];
  return r !== undefined && c !== undefined && r <= c;
}

export class ScimError extends Error {
  constructor(readonly status: number, readonly detail: string, readonly scimType?: string) {
    super(detail);
    this.name = "ScimError";
  }
}

/** RFC 7644 §3.12 error body. */
export function scimErrorBody(status: number, detail: string, scimType?: string) {
  return {
    schemas: [SCIM_ERROR_SCHEMA],
    status: String(status),
    ...(scimType ? { scimType } : {}),
    detail,
  };
}

// ── Tokens ───────────────────────────────────────────────────────────────────

export interface GeneratedScimToken { rawToken: string; tokenHash: string; tokenPrefix: string; }

export function generateScimToken(): GeneratedScimToken {
  const rawToken = `${SCIM_TOKEN_PREFIX}${randomBytes(32).toString("hex")}`;
  return { rawToken, tokenHash: hashScimToken(rawToken), tokenPrefix: scimTokenPrefixOf(rawToken) };
}

export function hashScimToken(rawToken: string): string {
  return createHash("sha256").update(rawToken).digest("hex");
}

/** Enough to tell tokens apart in a list (and to key the rate limiter), never enough to use. */
export function scimTokenPrefixOf(rawToken: string): string {
  return rawToken.slice(0, SCIM_TOKEN_PREFIX.length + 8) + "…";
}

// ── Role ceiling ─────────────────────────────────────────────────────────────

/**
 * The role a provisioning request ends up with. `requested` comes from the
 * IdP (core `roles[].value`); `undefined` means the IdP said nothing and the
 * default applies. Anything above the token's ceiling is clamped DOWN to it —
 * an IdP mapping that asks for admin under an analyst token gets an analyst,
 * and the caller is told (`clamped`) so it can be audited. `superadmin` is
 * refused rather than clamped: a request for cross-tenant authority is not a
 * misconfiguration to smooth over.
 */
export function resolveScimRole(requested: unknown, maxRole: string): { role: ScimRole; clamped: boolean } {
  const ceiling: ScimRole = isScimRole(maxRole) ? maxRole : SCIM_DEFAULT_MAX_ROLE;
  if (requested === undefined || requested === null || requested === "") {
    return { role: roleWithinCeiling(SCIM_DEFAULT_ROLE, ceiling) ? SCIM_DEFAULT_ROLE : ceiling, clamped: false };
  }
  if (typeof requested !== "string") throw new ScimError(400, "roles[].value must be a string", "invalidValue");
  if (requested === "superadmin") throw new ScimError(400, "superadmin cannot be provisioned via SCIM", "invalidValue");
  if (!isScimRole(requested)) {
    throw new ScimError(400, `unknown role '${requested}' — one of ${SCIM_PROVISIONABLE_ROLES.join(", ")}`, "invalidValue");
  }
  if (roleWithinCeiling(requested, ceiling)) return { role: requested, clamped: false };
  return { role: ceiling, clamped: true };
}

// ── Filters ──────────────────────────────────────────────────────────────────

export type ScimFilter = { attr: "userName" | "externalId"; value: string };

/**
 * The two filters Okta and Entra actually send when they look a user up:
 * `userName eq "x"` and `externalId eq "x"`. Anything else is refused with
 * `invalidFilter` rather than silently returning the whole directory — an IdP
 * that receives an unfiltered list for a lookup would link the wrong account.
 */
export function parseScimFilter(raw: unknown): ScimFilter | null {
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw !== "string" || raw.length > 512) throw new ScimError(400, "unsupported filter", "invalidFilter");
  const m = raw.trim().match(/^(userName|externalId)\s+eq\s+"((?:[^"\\]|\\.)*)"$/i);
  if (!m) throw new ScimError(400, 'unsupported filter — only userName eq "…" and externalId eq "…" are supported', "invalidFilter");
  const attr = m[1].toLowerCase() === "username" ? "userName" : "externalId";
  const value = m[2].replace(/\\(.)/g, "$1");
  if (!value) throw new ScimError(400, "filter value must not be empty", "invalidFilter");
  return { attr, value };
}

/** startIndex is 1-based per RFC 7644 §3.4.2.4; count is capped so a list cannot be a dump. */
export function parseScimPage(q: Record<string, unknown>, maxCount = 200): { startIndex: number; count: number } {
  const si = Number(q.startIndex);
  const c = Number(q.count);
  const startIndex = Number.isFinite(si) && si >= 1 ? Math.floor(si) : 1;
  const count = Number.isFinite(c) && c >= 0 ? Math.min(Math.floor(c), maxCount) : Math.min(100, maxCount);
  return { startIndex, count };
}

// ── Resource shape ───────────────────────────────────────────────────────────

/** The columns a SCIM User is built from — an allowlist, never the row. */
export interface ScimUserRow {
  id: string;
  email: string | null;
  firstName: string | null;
  lastName: string | null;
  role: string | null;
  isActive: boolean | null;
  scimExternalId: string | null;
  scimManaged: boolean | null;
  createdAt: Date | string | null;
  updatedAt: Date | string | null;
}

function iso(v: Date | string | null | undefined): string | undefined {
  if (!v) return undefined;
  const d = v instanceof Date ? v : new Date(v);
  return isNaN(d.getTime()) ? undefined : d.toISOString();
}

export function toScimUser(row: ScimUserRow, baseUrl: string) {
  const givenName = row.firstName ?? undefined;
  const familyName = row.lastName ?? undefined;
  const formatted = [givenName, familyName].filter(Boolean).join(" ") || undefined;
  const email = row.email ?? "";
  return {
    schemas: [SCIM_USER_SCHEMA],
    id: row.id,
    ...(row.scimExternalId ? { externalId: row.scimExternalId } : {}),
    userName: email,
    name: { ...(formatted ? { formatted } : {}), ...(givenName ? { givenName } : {}), ...(familyName ? { familyName } : {}) },
    ...(formatted ? { displayName: formatted } : {}),
    emails: email ? [{ value: email, type: "work", primary: true }] : [],
    active: row.isActive !== false,
    roles: [{ value: row.role ?? SCIM_DEFAULT_ROLE, primary: true }],
    meta: {
      resourceType: "User",
      ...(iso(row.createdAt) ? { created: iso(row.createdAt) } : {}),
      ...(iso(row.updatedAt) ? { lastModified: iso(row.updatedAt) } : {}),
      location: `${baseUrl}/Users/${row.id}`,
    },
  };
}

/** Keys that must never appear anywhere in a SCIM response, at any depth. */
export const SCIM_FORBIDDEN_KEYS = new Set([
  "passwordHash", "password_hash", "mfaSecret", "mfa_secret", "backupCodes", "backup_codes",
  "tokenHash", "token_hash", "password",
]);

// ── Request bodies ───────────────────────────────────────────────────────────

/** What a POST / PUT body resolves to, before the role ceiling is applied. */
export interface ScimUserInput {
  userName: string;
  givenName?: string | null;
  familyName?: string | null;
  active?: boolean;
  externalId?: string | null;
  /** `undefined` = the IdP said nothing about roles. */
  role?: string;
}

const EMAIL_RE = /^[^\s@]{1,200}@[^\s@]{1,253}$/;

function asOptString(v: unknown, field: string, max = 200): string | null | undefined {
  if (v === undefined) return undefined;
  if (v === null) return null;
  if (typeof v !== "string") throw new ScimError(400, `${field} must be a string`, "invalidValue");
  const t = v.trim().slice(0, max);
  return t === "" ? null : t;
}

/** Booleans arrive as `true`, `"True"`, `"false"` … (Entra sends strings). */
export function asScimBool(v: unknown, field: string): boolean {
  if (typeof v === "boolean") return v;
  if (typeof v === "string") {
    const s = v.trim().toLowerCase();
    if (s === "true") return true;
    if (s === "false") return false;
  }
  throw new ScimError(400, `${field} must be a boolean`, "invalidValue");
}

function roleFromRoles(v: unknown): string | undefined {
  if (v === undefined) return undefined;
  if (typeof v === "string") return v;
  if (!Array.isArray(v)) throw new ScimError(400, "roles must be an array", "invalidValue");
  if (v.length === 0) return undefined;
  const primary = v.find((r: any) => r && typeof r === "object" && (r.primary === true || String(r.primary).toLowerCase() === "true")) ?? v[0];
  if (typeof primary === "string") return primary;
  if (primary && typeof primary === "object" && typeof primary.value === "string") return primary.value;
  throw new ScimError(400, "roles[].value must be a string", "invalidValue");
}

export function parseScimUserBody(body: unknown): ScimUserInput {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new ScimError(400, "request body must be a SCIM User object", "invalidSyntax");
  const b = body as Record<string, unknown>;
  const userName = asOptString(b.userName, "userName", 254);
  if (!userName) throw new ScimError(400, "userName is required", "invalidValue");
  if (!EMAIL_RE.test(userName)) throw new ScimError(400, "userName must be the user's email address", "invalidValue");
  const name = (b.name && typeof b.name === "object" && !Array.isArray(b.name)) ? (b.name as Record<string, unknown>) : {};
  const out: ScimUserInput = {
    userName,
    givenName: asOptString(name.givenName, "name.givenName", 100),
    familyName: asOptString(name.familyName, "name.familyName", 100),
    externalId: asOptString(b.externalId, "externalId", 256),
    role: roleFromRoles(b.roles),
  };
  if (b.active !== undefined) out.active = asScimBool(b.active, "active");
  return out;
}

// ── PatchOp ──────────────────────────────────────────────────────────────────

/** The attribute changes a PATCH resolves to; a key present with `null` clears it. */
export interface ScimPatchChanges {
  userName?: string;
  givenName?: string | null;
  familyName?: string | null;
  active?: boolean;
  externalId?: string | null;
  role?: string;
}

function normalisePath(path: string): string {
  // Strip the schema URN prefix Entra sometimes sends and any filter brackets.
  let p = path.trim();
  if (p.toLowerCase().startsWith(SCIM_USER_SCHEMA.toLowerCase() + ":")) p = p.slice(SCIM_USER_SCHEMA.length + 1);
  return p;
}

function applyAttr(changes: ScimPatchChanges, attr: string, value: unknown, remove: boolean): void {
  const a = normalisePath(attr);
  const key = a.toLowerCase();
  const str = (field: string, max: number) => (remove ? null : asOptString(value, field, max));
  if (key === "active") {
    if (remove) throw new ScimError(400, "active cannot be removed", "invalidValue");
    changes.active = asScimBool(value, "active");
  } else if (key === "username") {
    if (remove) throw new ScimError(400, "userName cannot be removed", "mutability");
    const u = asOptString(value, "userName", 254);
    if (!u || !EMAIL_RE.test(u)) throw new ScimError(400, "userName must be the user's email address", "invalidValue");
    changes.userName = u;
  } else if (key === "externalid") {
    changes.externalId = str("externalId", 256);
  } else if (key === "name.givenname") {
    changes.givenName = str("name.givenName", 100);
  } else if (key === "name.familyname") {
    changes.familyName = str("name.familyName", 100);
  } else if (key === "name") {
    if (remove) { changes.givenName = null; changes.familyName = null; return; }
    if (!value || typeof value !== "object") throw new ScimError(400, "name must be an object", "invalidValue");
    const n = value as Record<string, unknown>;
    if (n.givenName !== undefined) changes.givenName = asOptString(n.givenName, "name.givenName", 100);
    if (n.familyName !== undefined) changes.familyName = asOptString(n.familyName, "name.familyName", 100);
  } else if (key === "roles") {
    if (remove) return; // removing every role → the default applies at the ceiling step; nothing to record
    const r = roleFromRoles(value);
    if (r !== undefined) changes.role = r;
  } else if (/^roles\[/.test(key)) {
    // roles[primary eq "True"].value (Entra expression mapping)
    if (remove) return;
    if (typeof value !== "string") throw new ScimError(400, "roles[].value must be a string", "invalidValue");
    changes.role = value;
  } else if (key === "displayname" || key === "name.formatted" || key === "emails" || /^emails\[/.test(key) || key === "emails.value"
    || key === "title" || key === "nickname" || key === "locale" || key === "timezone" || key === "preferredlanguage"
    || key === "phonenumbers" || /^phonenumbers\[/.test(key) || key === "addresses" || /^addresses\[/.test(key)
    || key === "usertype" || key === "profileurl" || key.startsWith("urn:ietf:params:scim:schemas:extension:enterprise:2.0:user")) {
    // Accepted and ignored: attributes ExSIEM has no column for. `emails` in
    // particular is ignored ON PURPOSE — userName is the login identity.
    return;
  } else {
    throw new ScimError(400, `unsupported attribute path '${attr}'`, "invalidPath");
  }
}

/**
 * Resolve an RFC 7644 §3.5.2 PatchOp body to attribute changes. Operation names
 * are case-insensitive (Entra sends `Replace`), `value` may be a whole object
 * when `path` is absent, and `remove` clears the named attribute.
 */
export function applyScimPatch(body: unknown): ScimPatchChanges {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new ScimError(400, "request body must be a PatchOp", "invalidSyntax");
  const ops = (body as any).Operations ?? (body as any).operations;
  if (!Array.isArray(ops) || ops.length === 0) throw new ScimError(400, "PatchOp requires a non-empty Operations array", "invalidSyntax");
  if (ops.length > 50) throw new ScimError(400, "too many operations", "tooMany");
  const changes: ScimPatchChanges = {};
  for (const op of ops) {
    if (!op || typeof op !== "object") throw new ScimError(400, "each operation must be an object", "invalidSyntax");
    const kind = String(op.op ?? "").toLowerCase();
    if (kind !== "replace" && kind !== "add" && kind !== "remove") throw new ScimError(400, `unsupported op '${op.op}'`, "invalidValue");
    const remove = kind === "remove";
    const path = op.path === undefined || op.path === null ? "" : String(op.path);
    if (path) {
      applyAttr(changes, path, op.value, remove);
      continue;
    }
    if (remove) throw new ScimError(400, "remove requires a path", "noTarget");
    if (!op.value || typeof op.value !== "object" || Array.isArray(op.value)) throw new ScimError(400, "value must be an object when path is absent", "invalidValue");
    for (const [k, v] of Object.entries(op.value as Record<string, unknown>)) applyAttr(changes, k, v, false);
  }
  return changes;
}

// ── Discovery documents ──────────────────────────────────────────────────────

export function serviceProviderConfig(baseUrl: string) {
  return {
    schemas: [SCIM_SPC_SCHEMA],
    // An IdP FETCHES this document and shows the link to the administrator
    // wiring up provisioning, so a link that does not open is a 404 on their
    // configuration screen. It first named `StumpIndustries/ExSIEM`, a
    // repository that has never existed under any owner; then a /blob/ link
    // into ExSIEM's own repository — which was private during the beta, so that
    // was a 404 too for anyone without access. It is the support site now, and
    // omitted (RFC 7643 §5: documentationUri is OPTIONAL) when there is none.
    ...(BRAND_SUPPORT_URL ? { documentationUri: BRAND_SUPPORT_URL } : {}),
    patch: { supported: true },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: 200 },
    changePassword: { supported: false },
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [{
      type: "oauthbearertoken",
      name: "OAuth Bearer Token",
      description: "Authentication scheme using a SCIM bearer token minted by an ExSIEM tenant admin (POST /api/scim/tokens)",
      primary: true,
    }],
    meta: { resourceType: "ServiceProviderConfig", location: `${baseUrl}/ServiceProviderConfig` },
  };
}

export function userResourceType(baseUrl: string) {
  return {
    schemas: [SCIM_RESOURCE_TYPE_SCHEMA],
    id: "User",
    name: "User",
    endpoint: "/Users",
    description: "ExSIEM user account",
    schema: SCIM_USER_SCHEMA,
    schemaExtensions: [],
    meta: { resourceType: "ResourceType", location: `${baseUrl}/ResourceTypes/User` },
  };
}

export function userSchemaDocument(baseUrl: string) {
  const attr = (name: string, type: string, extra: Record<string, unknown> = {}) => ({
    name, type, multiValued: false, required: false, caseExact: false, mutability: "readWrite", returned: "default", uniqueness: "none", ...extra,
  });
  return {
    schemas: [SCIM_SCHEMA_SCHEMA],
    id: SCIM_USER_SCHEMA,
    name: "User",
    description: "ExSIEM user account. userName is the login email; roles[].value is the ExSIEM role, clamped to the token's ceiling.",
    attributes: [
      attr("userName", "string", { required: true, uniqueness: "server" }),
      attr("externalId", "string", { caseExact: true }),
      { ...attr("name", "complex"), subAttributes: [attr("givenName", "string"), attr("familyName", "string"), attr("formatted", "string", { mutability: "readOnly" })] },
      attr("displayName", "string", { mutability: "readOnly" }),
      attr("active", "boolean"),
      { ...attr("emails", "complex", { multiValued: true, mutability: "readOnly" }), subAttributes: [attr("value", "string"), attr("type", "string"), attr("primary", "boolean")] },
      { ...attr("roles", "complex", { multiValued: true }), subAttributes: [attr("value", "string", { canonicalValues: [...SCIM_PROVISIONABLE_ROLES] }), attr("primary", "boolean")] },
    ],
    meta: { resourceType: "Schema", location: `${baseUrl}/Schemas/${SCIM_USER_SCHEMA}` },
  };
}
