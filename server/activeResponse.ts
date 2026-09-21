/**
 * Active Response — signature + parameter validation helpers.
 *
 * Kept pure and dependency-light (crypto + zod only) so the route layer and
 * the unit tests can share exactly the same canonicalization/validation code.
 *
 * TRUST MODEL: the agent authenticates every request with its Bearer API key
 * over TLS. Every action then carries TWO signatures over ONE canonical string
 * (canonicalActionPayload — agentId | actionType | sorted params | createdAt |
 * ttlSecs):
 *   - `signature` — HMAC-SHA256 under the server secret. The agent does not
 *     hold that secret and cannot verify it; the SERVER re-verifies it when
 *     the agent reports a result, which detects tampering/replay of the action
 *     row between enqueue and completion.
 *   - `sigEd25519` — Ed25519 under the server's agent signing key
 *     (server/agentSigning.ts), which the agent VERIFIES LOCALLY against the
 *     public key it pins as `serverSigningKey`. A pinned agent refuses an
 *     action without a valid one and reports that refusal as a failed result.
 * See agent/exsiem-actions.js for the agent-side verification and the
 * structural validation that complements this.
 *
 * #StumpIndustriesLLC;)
 */

import { createHmac, timingSafeEqual, hkdfSync } from "crypto";
import { isIP } from "net";
import { z } from "zod";
import { AGENT_ACTION_TYPES, type AgentActionType } from "@shared/schema";
import { signAgentPayload } from "./agentSigning";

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

/**
 * The Ed25519 signature an agent verifies locally — over the EXACT string the
 * HMAC covers, so the two can never disagree about what was signed. Computed
 * at delivery time (GET /api/agents/actions/pending) from the stored row:
 * Ed25519 is deterministic, so every redelivery carries the same value and
 * nothing new needs a column.
 */
export function computeActionSigEd25519(input: ActionSignatureInput): string {
  return signAgentPayload(canonicalActionPayload(input));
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

// The hash a quarantined file is filed under on the endpoint
// (<quarantine dir>/<sha256>.quarantined). Lowercase hex only, exactly as the
// agent emits it: the value becomes a path component, so anything looser is a
// path-traversal vector dressed as a checksum.
const sha256Schema = z.string().regex(/^[0-9a-f]{64}$/, "must be a 64-character lowercase hex sha256");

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
  // What the CONSOLE may send: the id of the quarantine record, or the sha256
  // the file was quarantined under together with its original path. One form
  // or the other, never a mix — two ways to name the same file is two ways for
  // the console and the endpoint to disagree about which file is being
  // restored.
  //
  // This is NOT what gets signed. The endpoint locates a quarantined file by
  // its hash (<quarantine dir>/<sha256>.quarantined) and needs the original
  // path to put it back; an artifact id means nothing to it, and a bare path
  // is the destination, not the locator. The previous shape accepted exactly
  // those two — {artifactId} or {path} — so every restore the server signed was
  // one the agent could not execute, and the feature's whole justification
  // ("every quarantine engine eventually quarantines something it should not
  // have") failed closed. The route resolves either form into
  // RESTORE_FILE_CANONICAL params (see canonicalRestoreParams) BEFORE signing.
  restore_file: z.object({
    artifactId: z.string().uuid().optional(),
    sha256: sha256Schema.optional(),
    path: absPathSchema.optional(),
  }).strict().superRefine((v, ctx) => {
    const byRecord = v.artifactId !== undefined;
    const direct = v.sha256 !== undefined || v.path !== undefined;
    if (byRecord && direct) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "artifactId names the quarantine record; do not also send sha256 or path" });
    } else if (!byRecord && !direct) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "artifactId, or sha256 together with path, is required" });
    } else if (!byRecord && (v.sha256 === undefined || v.path === undefined)) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "sha256 and path are both required when restoring without an artifactId — the hash locates the quarantined copy, the path is where it goes back" });
    }
  }),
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

// ── restore_file: the canonical signed payload ───────────────────────────────

/**
 * What the endpoint recorded when it quarantined a file — the agent's
 * quarantine_file result, or the agent_artifacts row the server wrote from it.
 */
export interface QuarantineRecord {
  sha256: string;
  sourcePath: string;
  quarantinePath?: string | null;
  size?: number;
  filename?: string;
}

/** The ONE shape a restore_file action is signed and stored with. */
export interface RestoreFileCanonicalParams {
  sha256: string;
  path: string;
  quarantinePath?: string;
}

/**
 * Read the agent's quarantine_file result into a record the server can later
 * build a restore from. Null when it does not carry one — a result is DATA from
 * an authenticated endpoint, and a row that will one day be turned into a
 * signed instruction back to that endpoint is validated on the way in, not
 * trusted because of who sent it.
 */
export function quarantineRecordFromResult(result: unknown): QuarantineRecord | null {
  const r = (result && typeof result === "object") ? result as Record<string, unknown> : null;
  if (!r) return null;
  const sha256 = typeof r.sha256 === "string" ? r.sha256 : "";
  const sourcePath = typeof r.sourcePath === "string" ? r.sourcePath : "";
  const quarantinePath = typeof r.quarantinePath === "string" ? r.quarantinePath : undefined;
  if (!sha256Schema.safeParse(sha256).success || !absPathSchema.safeParse(sourcePath).success) return null;
  if (quarantinePath !== undefined && !absPathSchema.safeParse(quarantinePath).success) return null;
  const size = typeof r.size === "number" && Number.isFinite(r.size) && r.size >= 0 ? Math.floor(r.size) : undefined;
  const filename = typeof r.filename === "string" && r.filename.length > 0 ? r.filename.slice(0, 255) : undefined;
  return { sha256, sourcePath, quarantinePath, size, filename };
}

/**
 * Turn a quarantine record into the params that get SIGNED: the hash the
 * endpoint filed the copy under, the absolute original path it goes back to,
 * and — when the record has it — the exact locator the endpoint reported, so a
 * restore does not depend on the quarantine directory never having moved.
 *
 * Every field passes the same schemas the direct form is held to. A record the
 * database has held for a year is no more trusted than a request body.
 */
export function canonicalRestoreParams(rec: QuarantineRecord): { ok: true; params: RestoreFileCanonicalParams } | { ok: false; error: string } {
  const sha = sha256Schema.safeParse(rec.sha256);
  if (!sha.success) return { ok: false, error: "the recorded sha256 is not a lowercase 64-hex digest" };
  const path = absPathSchema.safeParse(rec.sourcePath);
  if (!path.success) return { ok: false, error: `the recorded original path is unusable: ${path.error.errors[0]?.message ?? "invalid"}` };
  const params: RestoreFileCanonicalParams = { sha256: sha.data, path: path.data };
  if (rec.quarantinePath) {
    const q = absPathSchema.safeParse(rec.quarantinePath);
    if (!q.success) return { ok: false, error: `the recorded quarantine path is unusable: ${q.error.errors[0]?.message ?? "invalid"}` };
    params.quarantinePath = q.data;
  }
  return { ok: true, params };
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
