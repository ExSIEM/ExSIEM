/**
 * Content packs — detection rules and custom parsers as a file one install
 * exports and another imports.
 *
 * The tenant hierarchy already shares content DOWN a tree: a parent marks a
 * rule or parser as applying to its children and it is evaluated for them from
 * one row (server/inheritedContent.ts). That does nothing for two tenants with
 * no link between them, for two installs, or for an MSSP handing a customer's
 * detections to another MSSP. Until this file the only way across was to
 * retype the rule. (Playbooks had an export; rules and parsers did not.)
 *
 * A PACK is one JSON document: the rules and parsers, a digest over them, and
 * a signature by the exporting install.
 *
 *   {
 *     "format": "exsiem-content-pack", "formatVersion": 1,
 *     "name": "...", "description": "...", "createdAt": "...",
 *     "rules":   [ { name, description, ruleType, isEnabled, severity, category,
 *                    conditions, timeWindow, ruleLogic, mitreTechniqueIds, … } ],
 *     "parsers": [ { name, description, priority, detectRegex, fieldRules, … } ],
 *     "digest": "sha256:<hex>",
 *     "signature": { "algorithm": "ed25519", "keyId", "publicKey", "value" }
 *   }
 *
 * WHAT A PACK NEVER CARRIES. Ids, tenant ids, authors, trigger and match
 * counters, the hierarchy flags (applies_to_children / child_may_disable are a
 * decision about the IMPORTER's children, not something to inherit from a
 * file), and a rule's suppression state.
 *
 * WHAT IMPORT DOES. Every item goes through exactly what the editor's own
 * create route puts a typed-in rule or parser through
 * (server/correlationRuleCreate.ts, validateNewCustomParser): the schema, the
 * engine's refusals, regex safety. An item that would be refused there is
 * refused here, by name, with the same reason; the rest are imported. Content
 * arrives DISABLED unless the importer asks otherwise — a pack is reviewed
 * before it detects or parses anything. A name the tenant already has is
 * skipped, or imported under a new name when asked; nothing existing is ever
 * overwritten or removed. One request can import into many tenants: each
 * target is checked against what the caller may manage, and a target that is
 * not theirs is refused before anything is written anywhere.
 *
 * THE SIGNATURE. Ed25519, by a key derived from the install's master secret
 * under a label of its own (the pattern of server/agentSigning.ts), so every
 * node of a cluster signs alike and nothing is stored. The digest is checked
 * on every import and a pack that does not match it is refused outright — an
 * edited pack is not the pack that was exported. A signature that does not
 * verify is refused the same way. A pack that is unsigned, or signed by a key
 * this tenant has not marked as trusted, is not refused but is not imported
 * silently either: the caller has to say so (acceptUnverified), and the
 * preview says who signed it. This install's own key is always trusted.
 *
 * #StumpIndustriesLLC;)
 */
import { createHash, createPrivateKey, createPublicKey, hkdfSync, sign as edSign, verify as edVerify, type KeyObject } from "crypto";
import { and, eq, inArray, sql } from "drizzle-orm";
import { db } from "./db";
import { correlationRules, customParsers } from "@shared/schema";
import { prepareCorrelationRuleInsert } from "./correlationRuleCreate";
import { validateNewCustomParser } from "./routes/featureRoutes";
import { isEd25519PublicKeyBase64 } from "./agentSigning";
import { createChildLogger } from "./logger";

const log = createChildLogger("content-pack");

export const PACK_FORMAT = "exsiem-content-pack";
export const PACK_FORMAT_VERSION = 1;
/** HKDF label of the pack-signing key. Changing it changes every install's key. */
export const PACK_SIGNING_KEY_INFO = "exsiem-content-pack-signing-ed25519-v1";
/** What the signature is over: this line, then the digest. */
export const PACK_SIGNATURE_PREFIX = "exsiem-content-pack-v1\n";
export const PACK_MAX_RULES = 5_000;
export const PACK_MAX_PARSERS = 1_000;
export const PACK_MAX_TARGETS = 1_000;

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

// ── The signing key ──────────────────────────────────────────────────────────

interface PackKey { privateKey: KeyObject; publicKeyBase64: string; keyId: string; from: string }
let cachedKey: PackKey | null = null;

/** Sixteen hex characters of sha256 over the public key's DER bytes — what a person compares. */
export function packKeyIdOf(publicKeyBase64: string): string {
  return createHash("sha256").update(Buffer.from(publicKeyBase64, "base64")).digest("hex").slice(0, 16);
}

function packKey(): PackKey {
  const secret = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
  if (!secret) throw new Error("FIELD_ENCRYPTION_KEY or SESSION_SECRET must be set to sign a content pack");
  const from = createHash("sha256").update(secret).digest("hex");
  if (cachedKey && cachedKey.from === from) return cachedKey;
  const seed = Buffer.from(hkdfSync("sha256", secret, "", PACK_SIGNING_KEY_INFO, 32));
  const privateKey = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  const publicKeyBase64 = createPublicKey(privateKey).export({ type: "spki", format: "der" }).toString("base64");
  cachedKey = { privateKey, publicKeyBase64, keyId: packKeyIdOf(publicKeyBase64), from };
  return cachedKey;
}

/** This install's pack-signing PUBLIC key — what another install adds to its trusted list. */
export function packSigningKey(): { algorithm: "ed25519"; keyId: string; publicKey: string } {
  const k = packKey();
  return { algorithm: "ed25519", keyId: k.keyId, publicKey: k.publicKeyBase64 };
}

// ── Canonical form and digest ────────────────────────────────────────────────

/** JSON with every object's keys in order, so the same content always hashes alike. */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(",")}}`;
}

/** The digest of a pack's CONTENT: its version, name, description, rules and parsers — not its date, digest or signature. */
export function packDigest(pack: { formatVersion?: unknown; name?: unknown; description?: unknown; rules?: unknown; parsers?: unknown }): string {
  const content = { formatVersion: pack.formatVersion, name: pack.name ?? "", description: pack.description ?? "", rules: pack.rules ?? [], parsers: pack.parsers ?? [] };
  return `sha256:${createHash("sha256").update(canonicalJson(content)).digest("hex")}`;
}

// ── Export ───────────────────────────────────────────────────────────────────

/** Keys of rule_logic that are this tenant's state, not the rule's logic. */
const RULE_LOGIC_LOCAL = /^suppress/i;

/** A stored rule as a pack carries it: the body the create route accepts, and nothing that names where it came from. */
export function ruleToPackItem(row: any): Record<string, unknown> {
  const logic = row.ruleLogic && typeof row.ruleLogic === "object"
    ? Object.fromEntries(Object.entries(row.ruleLogic as Record<string, unknown>).filter(([k, v]) => !RULE_LOGIC_LOCAL.test(k) && v !== null && v !== undefined))
    : undefined;
  const item: Record<string, unknown> = {
    name: row.name,
    description: row.description ?? undefined,
    ruleType: row.ruleType,
    isEnabled: row.isEnabled !== false,
    severity: row.outputSeverity ?? "medium",
    category: row.outputCategory ?? "threat_detection",
    conditions: Array.isArray(row.conditions) ? row.conditions : [],
    timeWindow: row.timeWindowMinutes ?? 5,
    mitreTechniqueIds: Array.isArray(row.mitreTechniqueIds) ? row.mitreTechniqueIds : [],
  };
  if (logic && Object.keys(logic).length > 0) item.ruleLogic = { ...logic, timeWindow: row.timeWindowMinutes ?? (logic as any).timeWindow ?? 5 };
  if (typeof row.alertTitle === "string" && row.alertTitle) item.alertTitle = row.alertTitle;
  if (Array.isArray(row.mitreTactics) && row.mitreTactics.length > 0) item.mitreTactics = row.mitreTactics;
  return item;
}

const PARSER_PACK_FIELDS = ["name", "description", "priority", "detectRegex", "detectContains", "fieldRules", "defaultSource", "defaultCategory", "defaultLevel", "timestampField", "timestampFormat", "overridesBuiltIn"] as const;

/** A stored parser as a pack carries it. */
export function parserToPackItem(row: any): Record<string, unknown> {
  const item: Record<string, unknown> = { isEnabled: row.isEnabled !== false };
  for (const k of PARSER_PACK_FIELDS) if (row[k] !== null && row[k] !== undefined) item[k] = row[k];
  return item;
}

export interface ContentPack {
  format: string; formatVersion: number; name: string; description: string; createdAt: string;
  exportedBy?: { product: string; version?: string };
  rules: Record<string, unknown>[]; parsers: Record<string, unknown>[];
  digest: string;
  signature?: { algorithm: string; keyId: string; publicKey: string; value: string };
}

/** Assemble and sign a pack from items already in pack form. */
export function buildPack(input: { name: string; description?: string; rules: Record<string, unknown>[]; parsers: Record<string, unknown>[]; version?: string }): ContentPack {
  const base = { format: PACK_FORMAT, formatVersion: PACK_FORMAT_VERSION, name: input.name, description: input.description ?? "", rules: input.rules, parsers: input.parsers };
  const digest = packDigest(base);
  const k = packKey();
  const value = edSign(null, Buffer.from(PACK_SIGNATURE_PREFIX + digest, "utf8"), k.privateKey).toString("base64");
  return {
    ...base,
    createdAt: new Date().toISOString(),
    exportedBy: { product: "ExSIEM", ...(input.version ? { version: input.version } : {}) },
    digest,
    signature: { algorithm: "ed25519", keyId: k.keyId, publicKey: k.publicKeyBase64, value },
  };
}

/** Export the named rules and parsers of ONE tenant. Ids that are not that tenant's own rows are reported, not exported. */
export async function exportPack(tenantId: string, input: { name: string; description?: string; ruleIds: string[]; parserIds: string[]; version?: string }): Promise<{ pack: ContentPack; missing: { rules: string[]; parsers: string[] } }> {
  const ruleIds = [...new Set(input.ruleIds)], parserIds = [...new Set(input.parserIds)];
  const rules = ruleIds.length ? await db.select().from(correlationRules).where(and(eq(correlationRules.tenantId, tenantId), inArray(correlationRules.id, ruleIds))) : [];
  const parsers = parserIds.length ? await db.select().from(customParsers).where(and(eq(customParsers.tenantId, tenantId), inArray(customParsers.id, parserIds))) : [];
  const byName = (a: any, b: any) => String(a.name).localeCompare(String(b.name));
  const pack = buildPack({
    name: input.name, description: input.description, version: input.version,
    rules: [...rules].sort(byName).map(ruleToPackItem), parsers: [...parsers].sort(byName).map(parserToPackItem),
  });
  const haveR = new Set(rules.map((r: any) => String(r.id))), haveP = new Set(parsers.map((p: any) => String(p.id)));
  return { pack, missing: { rules: ruleIds.filter((id) => !haveR.has(id)), parsers: parserIds.filter((id) => !haveP.has(id)) } };
}

// ── Trusted signers ──────────────────────────────────────────────────────────

let ensured: Promise<void> | null = null;
/** The table of signers a tenant trusts. Created at start and before first use. */
export function ensureContentPackTables(): Promise<void> {
  ensured ??= (async () => {
    await db.execute(sql.raw(`
      CREATE TABLE IF NOT EXISTS content_pack_trusted_signers (
        tenant_id varchar NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        key_id text NOT NULL,
        public_key text NOT NULL,
        label text NOT NULL,
        added_by varchar,
        added_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, key_id)
      )`));
    // Signers every tenant on this server trusts — an MSSP's own content team.
    // Trusting one used to mean adding it to each tenant, one at a time.
    await db.execute(sql.raw(`
      CREATE TABLE IF NOT EXISTS content_pack_platform_signers (
        key_id text PRIMARY KEY,
        public_key text NOT NULL,
        label text NOT NULL,
        added_by varchar,
        added_at timestamptz NOT NULL DEFAULT now()
      )`));
  })().catch((e: any) => { ensured = null; throw e; });
  return ensured;
}

export interface TrustedSigner { keyId: string; publicKey: string; label: string; addedAt: string | null; addedBy: string | null; /** "platform": trusted by every tenant on this server. */ scope: "tenant" | "platform" }

const signerOf = (x: any, scope: "tenant" | "platform"): TrustedSigner => ({ keyId: x.key_id, publicKey: x.public_key, label: x.label, addedBy: x.added_by ?? null, addedAt: x.added_at ? new Date(x.added_at).toISOString() : null, scope });

/** Signers trusted by every tenant on this server. */
export async function listPlatformSigners(): Promise<TrustedSigner[]> {
  await ensureContentPackTables();
  const r: any = await db.execute(sql`SELECT key_id, public_key, label, added_by, added_at FROM content_pack_platform_signers ORDER BY label, key_id`);
  return ((r.rows ?? r) as any[]).map((x) => signerOf(x, "platform"));
}

/** The signers a tenant trusts: its own, then the platform's (a key in both is listed once, as the tenant's). */
export async function listTrustedSigners(tenantId: string): Promise<TrustedSigner[]> {
  await ensureContentPackTables();
  const r: any = await db.execute(sql`SELECT key_id, public_key, label, added_by, added_at FROM content_pack_trusted_signers WHERE tenant_id = ${tenantId} ORDER BY label, key_id`);
  const own = ((r.rows ?? r) as any[]).map((x) => signerOf(x, "tenant"));
  const have = new Set(own.map((s) => s.keyId));
  return own.concat((await listPlatformSigners()).filter((s) => !have.has(s.keyId)));
}

/** Trust a signer for every tenant. Returns null when the key is not an Ed25519 public key. */
export async function addPlatformSigner(publicKey: string, label: string, userId: string | null): Promise<TrustedSigner | null> {
  if (!isEd25519PublicKeyBase64(publicKey)) return null;
  await ensureContentPackTables();
  const keyId = packKeyIdOf(publicKey);
  await db.execute(sql`
    INSERT INTO content_pack_platform_signers (key_id, public_key, label, added_by) VALUES (${keyId}, ${publicKey}, ${label}, ${userId})
    ON CONFLICT (key_id) DO UPDATE SET label = EXCLUDED.label`);
  return (await listPlatformSigners()).find((s) => s.keyId === keyId) ?? null;
}

export async function removePlatformSigner(keyId: string): Promise<boolean> {
  await ensureContentPackTables();
  const r: any = await db.execute(sql`DELETE FROM content_pack_platform_signers WHERE key_id = ${keyId}`);
  return Number(r.rowCount ?? 0) > 0;
}

/** Trust a signer in this tenant. Returns null when the key is not an Ed25519 public key. */
export async function addTrustedSigner(tenantId: string, publicKey: string, label: string, userId: string | null): Promise<TrustedSigner | null> {
  if (!isEd25519PublicKeyBase64(publicKey)) return null;
  await ensureContentPackTables();
  const keyId = packKeyIdOf(publicKey);
  await db.execute(sql`
    INSERT INTO content_pack_trusted_signers (tenant_id, key_id, public_key, label, added_by) VALUES (${tenantId}, ${keyId}, ${publicKey}, ${label}, ${userId})
    ON CONFLICT (tenant_id, key_id) DO UPDATE SET label = EXCLUDED.label`);
  return (await listTrustedSigners(tenantId)).find((s) => s.keyId === keyId && s.scope === "tenant") ?? null;
}

export async function removeTrustedSigner(tenantId: string, keyId: string): Promise<boolean> {
  await ensureContentPackTables();
  const r: any = await db.execute(sql`DELETE FROM content_pack_trusted_signers WHERE tenant_id = ${tenantId} AND key_id = ${keyId}`);
  return Number(r.rowCount ?? 0) > 0;
}

// ── Verification ─────────────────────────────────────────────────────────────

export type PackVerification =
  | { ok: false; reason: string }
  | { ok: true; signed: boolean; trusted: boolean; own: boolean; keyId: string | null; signerLabel: string | null; digest: string };

/** Is this a pack, is it intact, and who signed it? `trusted` is the list of the tenant doing the import. */
export function verifyPack(pack: any, trusted: ReadonlyArray<{ keyId: string; publicKey: string; label: string }>): PackVerification {
  if (!pack || typeof pack !== "object" || Array.isArray(pack)) return { ok: false, reason: "This is not a content pack: it is not a JSON object." };
  if (pack.format !== PACK_FORMAT) return { ok: false, reason: `This is not a content pack: "format" is not "${PACK_FORMAT}".` };
  if (pack.formatVersion !== PACK_FORMAT_VERSION) return { ok: false, reason: `This pack is format version ${JSON.stringify(pack.formatVersion)}; this server reads version ${PACK_FORMAT_VERSION}.` };
  if (typeof pack.name !== "string" || !pack.name.trim() || pack.name.length > 200) return { ok: false, reason: "The pack has no name (or one over 200 characters)." };
  if (pack.description !== undefined && (typeof pack.description !== "string" || pack.description.length > 4000)) return { ok: false, reason: "The pack's description is not text (or is over 4,000 characters)." };
  const isItems = (a: unknown) => Array.isArray(a) && a.every((x) => x && typeof x === "object" && !Array.isArray(x));
  if (!isItems(pack.rules ?? []) || !isItems(pack.parsers ?? [])) return { ok: false, reason: "\"rules\" and \"parsers\" must each be a list of objects." };
  const nRules = (pack.rules ?? []).length, nParsers = (pack.parsers ?? []).length;
  if (nRules + nParsers === 0) return { ok: false, reason: "The pack holds no rules and no parsers." };
  if (nRules > PACK_MAX_RULES || nParsers > PACK_MAX_PARSERS) return { ok: false, reason: `A pack holds at most ${PACK_MAX_RULES} rules and ${PACK_MAX_PARSERS} parsers; this one has ${nRules} and ${nParsers}.` };
  const digest = packDigest(pack);
  if (pack.digest !== digest) return { ok: false, reason: "The pack's contents do not match its digest — it was changed after it was exported, or is incomplete. Export it again." };
  const sig = pack.signature;
  if (sig === undefined || sig === null) return { ok: true, signed: false, trusted: false, own: false, keyId: null, signerLabel: null, digest };
  if (typeof sig !== "object" || sig.algorithm !== "ed25519" || !isEd25519PublicKeyBase64(sig.publicKey) || typeof sig.value !== "string") {
    return { ok: false, reason: "The pack's signature is malformed. A pack is either unsigned or carries a valid Ed25519 signature." };
  }
  const good = ((): boolean => {
    try {
      const key = createPublicKey({ key: Buffer.from(sig.publicKey, "base64"), format: "der", type: "spki" });
      return edVerify(null, Buffer.from(PACK_SIGNATURE_PREFIX + digest, "utf8"), key, Buffer.from(sig.value, "base64"));
    } catch { return false; }
  })();
  if (!good) return { ok: false, reason: "The pack's signature does not verify — it was not signed by the key it names. It is refused, not imported as unsigned." };
  const keyId = packKeyIdOf(sig.publicKey);
  const own = ((): boolean => { try { return packKey().publicKeyBase64 === sig.publicKey; } catch { return false; } })();
  const listed = trusted.find((t) => t.publicKey === sig.publicKey);
  return { ok: true, signed: true, trusted: own || !!listed, own, keyId, signerLabel: own ? "this server" : listed?.label ?? null, digest };
}

// ── Checking items ───────────────────────────────────────────────────────────

export interface CheckedItem { kind: "rule" | "parser"; index: number; name: string; ok: boolean; reason?: string; values?: Record<string, any> }

const reasonOf = (body: Record<string, unknown>): string => {
  const first = Array.isArray((body as any).details) ? (body as any).details[0] : null;
  const where = first?.path?.length ? ` (${first.path.join(".")}: ${first.message})` : "";
  return String((body as any).message ?? (body as any).error ?? "refused") + where;
};

/** Every item of a pack, checked the way the create routes check a body. Tenant-independent: done once per import. */
export function checkPackItems(pack: ContentPack): CheckedItem[] {
  const out: CheckedItem[] = [];
  const seen = { rule: new Set<string>(), parser: new Set<string>() };
  const dup = (kind: "rule" | "parser", name: string) => { const k = name.toLowerCase(); if (seen[kind].has(k)) return true; seen[kind].add(k); return false; };
  (pack.rules ?? []).forEach((raw: any, index) => {
    const name = typeof raw?.name === "string" ? raw.name : `(rule ${index + 1})`;
    // The hierarchy flags are the importer's decision, never the file's.
    const { alertTitle, mitreTactics, appliesToChildren: _a, childMayDisable: _c, ...body } = raw ?? {};
    const prepared = prepareCorrelationRuleInsert(body);
    if (!prepared.ok) { out.push({ kind: "rule", index, name, ok: false, reason: reasonOf(prepared.body) }); return; }
    if (dup("rule", name)) { out.push({ kind: "rule", index, name, ok: false, reason: "The pack holds another rule with this name." }); return; }
    if (alertTitle !== undefined && (typeof alertTitle !== "string" || alertTitle.length > 500)) { out.push({ kind: "rule", index, name, ok: false, reason: "alertTitle must be text of at most 500 characters." }); return; }
    if (mitreTactics !== undefined && !(Array.isArray(mitreTactics) && mitreTactics.length <= 50 && mitreTactics.every((t: unknown) => typeof t === "string" && t.length <= 100))) {
      out.push({ kind: "rule", index, name, ok: false, reason: "mitreTactics must be a list of at most 50 short names." }); return;
    }
    const values = { ...prepared.values, appliesToChildren: false, childMayDisable: false, ...(alertTitle ? { alertTitle } : {}), ...(mitreTactics?.length ? { mitreTactics } : {}) };
    out.push({ kind: "rule", index, name, ok: true, values });
  });
  (pack.parsers ?? []).forEach((raw: any, index) => {
    const name = typeof raw?.name === "string" ? raw.name : `(parser ${index + 1})`;
    const { scope: _s, confirmGlobal: _g, appliesToChildren: _a, childMayDisable: _c, ...body } = raw ?? {};
    const checked = validateNewCustomParser(body);
    if (!checked.ok) { out.push({ kind: "parser", index, name, ok: false, reason: reasonOf(checked.body) }); return; }
    if (dup("parser", name)) { out.push({ kind: "parser", index, name, ok: false, reason: "The pack holds another parser with this name." }); return; }
    // A pack never creates a platform-global parser: that takes a superadmin's explicit act in the editor.
    const { scope: _s2, confirmGlobal: _g2, ...data } = checked.data;
    out.push({ kind: "parser", index, name, ok: true, values: { ...data, appliesToChildren: false, childMayDisable: false } });
  });
  return out;
}

// ── Import ───────────────────────────────────────────────────────────────────

export interface TenantImportResult {
  tenantId: string;
  rules: { imported: string[]; skipped: string[]; renamed: Array<{ from: string; to: string }>; replaced: string[] };
  parsers: { imported: string[]; skipped: string[]; renamed: Array<{ from: string; to: string }>; replaced: string[] };
  error?: string;
  /** Rows as stored, for the caller's version history and audit — not sent to the client. */
  createdRules?: any[];
  /** Rules that were updated in place, as they are now — likewise for the caller only. */
  replacedRules?: any[];
}

export type PackConflictChoice = "skip" | "rename" | "replace";

const freeName = (name: string, taken: Set<string>): string => {
  for (let n = 1; n < 1000; n++) {
    const candidate = n === 1 ? `${name} (imported)` : `${name} (imported ${n})`;
    if (!taken.has(candidate.toLowerCase())) return candidate;
  }
  return `${name} (imported ${Date.now()})`;
};

/** Names a pack's items would collide with in one tenant, without writing. */
export async function conflictsIn(tenantId: string, items: CheckedItem[]): Promise<{ rules: string[]; parsers: string[] }> {
  const good = items.filter((i) => i.ok);
  const ruleNames = good.filter((i) => i.kind === "rule").map((i) => i.name), parserNames = good.filter((i) => i.kind === "parser").map((i) => i.name);
  const have = async (table: "correlation_rules" | "custom_parsers", names: string[]): Promise<string[]> => {
    if (names.length === 0) return [];
    const r: any = await db.execute(sql`SELECT name FROM ${sql.raw(table)} WHERE tenant_id = ${tenantId} AND lower(name) IN (SELECT lower(jsonb_array_elements_text(${JSON.stringify(names)}::jsonb)))`);
    const got = new Set(((r.rows ?? r) as any[]).map((x) => String(x.name).toLowerCase()));
    return names.filter((n) => got.has(n.toLowerCase()));
  };
  return { rules: await have("correlation_rules", ruleNames), parsers: await have("custom_parsers", parserNames) };
}

/** Import the checked items into ONE tenant, in one transaction: all of that tenant's, or none. */
/**
 * Import a pack's items into one tenant.
 *
 * `onConflict` decides what happens to an item whose name the tenant already has:
 *   skip     leave the existing one (the default)
 *   rename   import beside it as "… (imported)"
 *   replace  update the existing one in place — the way a content team ships a
 *            corrected rule to tenants that already have it. The existing
 *            row keeps its id (so alerts, history and references still point
 *            at it), who created it, and whether it is enabled: an update
 *            does not switch on a rule the tenant had switched off, or off one
 *            it relies on. When more than one existing item shares the name it
 *            is ambiguous which is meant, and the item is skipped.
 */
export async function importInto(tenantId: string, items: CheckedItem[], opts: { enable: boolean; onConflict: PackConflictChoice; userId: string | null }): Promise<TenantImportResult> {
  const empty = (): TenantImportResult => ({ tenantId, rules: { imported: [], skipped: [], renamed: [], replaced: [] }, parsers: { imported: [], skipped: [], renamed: [], replaced: [] }, createdRules: [], replacedRules: [] });
  const result = empty();
  const good = items.filter((i) => i.ok && i.values);
  try {
    await db.transaction(async (tx: any) => {
      // One import at a time per tenant, so two imports of one pack cannot both find the name free.
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${"exsiem:content_pack_import:" + tenantId}))`);
      for (const kind of ["rule", "parser"] as const) {
        const table = kind === "rule" ? correlationRules : customParsers;
        const bucket = kind === "rule" ? result.rules : result.parsers;
        const existing: any[] = await tx.select({ id: table.id, name: table.name }).from(table).where(eq(table.tenantId, tenantId));
        const taken = new Set(existing.map((r) => String(r.name).toLowerCase()));
        for (const item of good.filter((i) => i.kind === kind)) {
          let name = item.name;
          if (taken.has(name.toLowerCase())) {
            if (opts.onConflict === "skip") { bucket.skipped.push(name); continue; }
            if (opts.onConflict === "replace") {
              const same = existing.filter((r) => String(r.name).toLowerCase() === name.toLowerCase());
              if (same.length !== 1) { bucket.skipped.push(name); continue; }
              // What the pack carries, minus what belongs to the row it lands on.
              const { id: _id, tenantId: _t, createdBy: _c, createdAt: _at, isEnabled: _e, ...carried } = item.values as any;
              const stamp = "updatedAt" in table ? { updatedAt: new Date() } : {};
              const [row] = await tx.update(table).set({ ...carried, name: same[0].name, ...stamp } as any)
                .where(and(eq(table.id, same[0].id), eq(table.tenantId, tenantId))).returning();
              bucket.replaced.push(String(same[0].name));
              if (kind === "rule" && row) result.replacedRules!.push(row);
              continue;
            }
            name = freeName(item.name, taken);
            bucket.renamed.push({ from: item.name, to: name });
          }
          taken.add(name.toLowerCase());
          const values = { ...item.values, name, tenantId, createdBy: opts.userId, isEnabled: opts.enable ? item.values!.isEnabled !== false : false };
          const [row] = await tx.insert(table).values(values as any).returning();
          bucket.imported.push(name);
          if (kind === "rule") result.createdRules!.push(row);
        }
      }
    });
  } catch (e: any) {
    log.error(`content-pack import into ${tenantId} failed and was rolled back: ${e?.message ?? String(e)}`, { stack: e?.stack });
    return { ...empty(), createdRules: undefined, replacedRules: undefined, error: "The import into this tenant failed and nothing was written to it." };
  }
  return result;
}
