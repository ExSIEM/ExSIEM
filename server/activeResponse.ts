/**
 * Active Response — signature + parameter validation helpers.
 *
 * Kept pure and dependency-light (crypto + zod only) so the route layer and
 * the unit tests can share exactly the same canonicalization/validation code.
 *
 * TRUST MODEL (honest): the agent authenticates every request with its Bearer
 * API key over TLS — that authenticated channel is the real trust boundary.
 * The HMAC `signature` is defence-in-depth integrity, NOT a second
 * authentication factor: the endpoint agent does not hold the server secret,
 * so it cannot itself verify the HMAC. The SERVER re-verifies the signature
 * when the agent reports a result, which detects tampering/replay of the
 * action row between enqueue and completion. See agent/exsiem-actions.js for
 * the agent-side structural validation that complements this.
 *
 * #StumpIndustriesLLC;)
 */

import { createHmac, timingSafeEqual, hkdfSync } from "crypto";
import { isIP } from "net";
import { z } from "zod";
import { AGENT_ACTION_TYPES, type AgentActionType } from "@shared/schema";

// Same key resolution the rest of the server uses for HMAC signing
// (forensicExporter, federatedSearch): FIELD_ENCRYPTION_KEY, else SESSION_SECRET.
function signKey(): string {
  const k = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
  if (!k) throw new Error("FIELD_ENCRYPTION_KEY or SESSION_SECRET must be set to sign agent actions");
  return k;
}

/**
 * HMAC-SHA256 a payload with the SAME server secret used to sign agent actions
 * (FIELD_ENCRYPTION_KEY, else SESSION_SECRET). Shared so the signed agent
 * self-upgrade manifest (server/agentVersion.ts) uses the identical trust
 * anchor as active-response signatures — one server secret, one signing path.
 */
export function agentSecretHmac(payload: string): string {
  return createHmac("sha256", signKey()).update(payload, "utf8").digest("hex");
}

/**
 * HMAC-SHA256 for the agent self-upgrade and add-ons MANIFESTS specifically.
 *
 * The agent can only verify a manifest if it holds the signing key, and the
 * documented way to give it one was to copy FIELD_ENCRYPTION_KEY (or
 * SESSION_SECRET) into the config file on every endpoint. That one value is
 * also the master key for every credential stored at rest, the audit-seal
 * HMAC, the active-response signing key and — when FIELD_ENCRYPTION_KEY is
 * unset — the cookie-signing secret. One compromised endpoint then decrypted
 * every integration secret in a database dump and could forge audit
 * checkpoints, containment orders and a fleet-wide "upgrade".
 *
 * AGENT_MANIFEST_SIGNING_KEY is a DEDICATED secret for the manifests: the only
 * one that ever leaves the server. It falls back to the shared key so an
 * existing deployment keeps verifying until the operator sets it, and the
 * fallback is logged once so the sharing is a known state rather than a
 * silent one.
 */
let _manifestKeyFallbackWarned = false;
export function agentManifestHmac(payload: string): string {
  const dedicated = (process.env.AGENT_MANIFEST_SIGNING_KEY ?? "").trim();
  if (dedicated) return createHmac("sha256", dedicated).update(payload, "utf8").digest("hex");
  if (!_manifestKeyFallbackWarned) {
    _manifestKeyFallbackWarned = true;
    console.warn(
      "[agent] AGENT_MANIFEST_SIGNING_KEY is not set — agent upgrade/add-on manifests are signed with a key " +
      "DERIVED from FIELD_ENCRYPTION_KEY (never the master itself). Set AGENT_MANIFEST_SIGNING_KEY " +
      "(openssl rand -hex 32) and give agents THAT value as UPDATE_VERIFY_TOKEN; until then agents need the " +
      "derived value, readable via GET /api/agents/manifest-key (superadmin).",
    );
  }
  return createHmac("sha256", derivedManifestKey()).update(payload, "utf8").digest("hex");
}

/**
 * The fallback used to be the master key itself, and the upgrade-abort text
 * told operators to hand it to every endpoint: one compromised agent then
 * yielded the at-rest field-encryption key, the action/query signing key and
 * the AIS identity seed. HKDF with a fixed label gives a verify-only key that
 * is safe to distribute.
 */
export const MANIFEST_KEY_INFO = "exsiem-agent-manifest-v1";
export function derivedManifestKey(): string {
  return Buffer.from(hkdfSync("sha256", signKey(), "", MANIFEST_KEY_INFO, 32)).toString("hex");
}
/** What an agent must hold as UPDATE_VERIFY_TOKEN to verify this server's manifests. */
export function effectiveManifestVerifyToken(): string {
  const dedicated = (process.env.AGENT_MANIFEST_SIGNING_KEY ?? "").trim();
  return dedicated || derivedManifestKey();
}

/** True when a dedicated manifest key is configured (what docs and /api/agents/version report). */
export function manifestSigningKeyIsDedicated(): boolean {
  return !!(process.env.AGENT_MANIFEST_SIGNING_KEY ?? "").trim();
}

/** Deterministically stringify params with sorted keys (stable across hosts). */
export function canonicalizeParams(params: Record<string, any>): string {
  const sorted: Record<string, any> = {};
  for (const key of Object.keys(params || {}).sort()) sorted[key] = params[key];
  return JSON.stringify(sorted);
}

export interface ActionSignatureInput {
  agentId: string;
  actionType: string;
  params: Record<string, any>;
  createdAt: string | Date; // ISO string or Date — normalized to ISO
  ttlSecs: number;
}

/** Canonical payload string that the HMAC is computed over. */
export function canonicalActionPayload(input: ActionSignatureInput): string {
  const createdAt = input.createdAt instanceof Date
    ? input.createdAt.toISOString()
    : String(input.createdAt);
  return [
    input.agentId,
    input.actionType,
    canonicalizeParams(input.params),
    createdAt,
    String(input.ttlSecs),
  ].join("|");
}

export function computeActionSignature(input: ActionSignatureInput): string {
  return createHmac("sha256", signKey()).update(canonicalActionPayload(input), "utf8").digest("hex");
}

/** Constant-time signature comparison. */
export function verifyActionSignature(input: ActionSignatureInput, signature: string | null | undefined): boolean {
  if (!signature) return false;
  let expected: string;
  try {
    expected = computeActionSignature(input);
  } catch {
    return false;
  }
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(signature), "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

// ── Parameter validation ──────────────────────────────────────────────────────
// Server-side allowlisting of the action shape. The agent enforces its own
// (stricter, safety-critical) guardrails again at execution time.

// IPv4 or IPv6 — validated with Node's net.isIP (handles compressed forms).
export function isValidIp(ip: string): boolean {
  return typeof ip === "string" && isIP(ip) !== 0;
}

const ipSchema = z.string().refine(isValidIp, "must be a valid IPv4 or IPv6 address");
// Usernames / process names: sane, shell-safe charset only. No spaces, no
// shell metacharacters — the agent still never interpolates these into a
// shell, but rejecting them early is defence-in-depth.
//
// The leading `(?!-)` is critical: `-` is allowed inside the name (real names
// contain hyphens) but a value STARTING with `-` (e.g. "-rf", "--force",
// "--config=/x") is argument/flag injection — passed as a positional arg to
// usermod/net-user/pkill it is parsed as an OPTION, not data, changing the
// invoked command's behaviour even though no shell is involved. A legitimate
// username / process name never begins with a dash. (`\`, `$`, `@` remain
// allowed non-leading for Windows DOMAIN\user / user@domain / MACHINE$.)
const nameSchema = z.string().min(1).max(256).regex(/^(?!-)[A-Za-z0-9._\-\\$@]+$/, "contains disallowed characters");
const pidSchema = z.number().int().positive().max(4294967295);

/**
 * An absolute path on the endpoint.
 *
 * Refuses a relative path (which would resolve against whatever directory the
 * agent happens to be in), any `..` segment, and the NUL byte that truncates a
 * path in a C API while looking harmless in JSON. It deliberately does NOT try
 * to decide which paths are safe to touch — that needs to know the platform and
 * the machine, so the AGENT decides it, at execution time, where the answer is
 * actually knowable.
 */
const absPathSchema = z.string().min(2).max(4096)
  .refine((p) => !p.includes("\0"), "must not contain a NUL byte")
  .refine((p) => /^([a-zA-Z]:[\\/]|\\\\|\/)/.test(p), "must be an absolute path")
  .refine((p) => !p.split(/[\\/]+/).includes(".."), "must not contain a '..' segment");

const PARAM_SCHEMAS: Record<AgentActionType, z.ZodTypeAny> = {
  block_ip: z.object({ ip: ipSchema }).strict(),
  unblock_ip: z.object({ ip: ipSchema }).strict(),
  kill_process: z.object({ pid: pidSchema.optional(), processName: nameSchema.optional() })
    .strict()
    .refine((v) => v.pid !== undefined || v.processName !== undefined, "pid or processName is required"),
  disable_user: z.object({ username: nameSchema }).strict(),
  isolate_host: z.object({}).strict().optional().transform((v) => v ?? {}),
  unisolate_host: z.object({}).strict().optional().transform((v) => v ?? {}),
  // No parameters. The agent upgrades to whatever the SIGNED manifest at
  // /api/agents/version advertises; there is deliberately no "install this
  // version" or "fetch from this URL" here, because either would turn an
  // operator's console into a way to point an agent's root-privileged
  // self-replacement at something the server did not sign.
  upgrade_agent: z.object({}).strict().optional().transform((v) => v ?? {}),
  // No parameters, for the same reason as upgrade_agent: a console must not be
  // able to aim an endpoint's self-removal at a path of its choosing.
  uninstall_agent: z.object({}).strict().optional().transform((v) => v ?? {}),
  // An absolute path, and only that. The agent applies its own, stricter rules
  // at execution time (exsiem-files.js) — this is the first of two gates, not
  // the only one, exactly as for kill_process and disable_user.
  collect_file: z.object({ path: absPathSchema }).strict(),
  quarantine_file: z.object({ path: absPathSchema }).strict(),
  // Either the artifact row the quarantine produced, or the original path. One
  // of the two, never both: two ways to name the same file is two ways for the
  // console and the endpoint to disagree about which file is being restored.
  restore_file: z.object({ artifactId: z.string().uuid().optional(), path: absPathSchema.optional() })
    .strict()
    .refine((v) => Boolean(v.artifactId) !== Boolean(v.path), "exactly one of artifactId or path is required"),
  collect_diagnostics: z.object({}).strict().optional().transform((v) => v ?? {}),
  // No parameters. "Restart yourself" has nothing to choose.
  restart_agent: z.object({}).strict().optional().transform((v) => v ?? {}),
  // A bounded delay and nothing else. Not a command, not a shutdown: a console
  // that could power a host OFF could leave a fleet dark with nobody near the
  // power buttons, and that is not a thing the response channel should be able
  // to do. 0 means now; the agent defaults to 60s so somebody sitting at the
  // machine gets a warning.
  restart_host: z.object({ delaySecs: z.number().int().min(0).max(3600).optional() })
    .strict().optional().transform((v) => v ?? {}),
  // The EXACT identifier the agent minted for an autorun it saw, and nothing
  // resembling a path. `surface` is one of the persistence monitor's own surface
  // names; `id` is the opaque identifier from that same record. The agent
  // re-enumerates and removes only an entry it can still see with both fields
  // matching exactly — see agent/exsiem-persist-remove.js. This is the first of
  // two gates, and deliberately the weaker one: the agent's allowlist of
  // removable surfaces (which refuses winlogon, Windows services and whole-file
  // records) is what actually keeps a console from bricking a host.
  remove_persistence: z.object({
    surface: z.string().min(2).max(64).regex(/^[a-z][a-z0-9-]*$/, "must be a persistence surface name"),
    id: z.string().min(2).max(1024).refine((v) => !v.includes("\0"), "must not contain a NUL byte"),
  }).strict(),
};

export function isValidActionType(t: any): t is AgentActionType {
  return typeof t === "string" && (AGENT_ACTION_TYPES as readonly string[]).includes(t);
}

export interface ValidatedAction {
  ok: boolean;
  actionType?: AgentActionType;
  params?: Record<string, any>;
  error?: string;
}

/** Validate an incoming action request. Returns normalized params on success. */
export function validateAction(actionType: any, params: any): ValidatedAction {
  if (!isValidActionType(actionType)) {
    return { ok: false, error: `Unsupported actionType. Allowed: ${AGENT_ACTION_TYPES.join(", ")}` };
  }
  const schema = PARAM_SCHEMAS[actionType];
  const parsed = schema.safeParse(params ?? {});
  if (!parsed.success) {
    return { ok: false, error: parsed.error.errors.map((e) => `${e.path.join(".") || "params"}: ${e.message}`).join("; ") };
  }
  return { ok: true, actionType, params: parsed.data as Record<string, any> };
}
