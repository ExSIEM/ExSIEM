/**
 * Live Query — signature + parameter validation helpers.
 *
 * Kept pure and dependency-light (crypto + zod only) so the route layer and
 * the unit tests can share exactly the same canonicalization/validation code.
 * This is the direct analog of server/activeResponse.ts, reusing the SAME
 * server signing secret (agentSecretHmac) so live-query signatures share one
 * trust anchor with active-response and the signed self-upgrade manifest.
 *
 * TRUST MODEL: the agent authenticates every request with its Bearer API key
 * over TLS. Every query then carries TWO signatures over ONE canonical string
 * (canonicalQueryPayload — agentId | queryType | sorted params | createdAt |
 * ttlSecs), exactly as actions do (server/activeResponse.ts):
 *   - `signature` — HMAC-SHA256 under the server secret. The endpoint agent
 *     does not hold that secret and cannot verify it; the SERVER re-verifies
 *     it when the agent reports a result, which detects tampering/replay of
 *     the query row between enqueue and completion.
 *   - `sigEd25519` — Ed25519 under the server's agent signing key
 *     (server/agentSigning.ts), which the agent VERIFIES LOCALLY against the
 *     public key it pins as `serverSigningKey`, bound to its OWN agent id. A
 *     pinned agent refuses a query without a valid one BEFORE running it and
 *     reports the refusal as a failed result. Until 2.1336.0 a live query was
 *     one of the two instruction channels (with the config document) that
 *     reached a pinned agent with nothing it could check.
 * See agent/exsiem-livequery.js for the agent-side verification, structural
 * validation and read-only allowlist that complement this.
 *
 * SAFETY BOUNDARY: every query type is READ-ONLY and allowlisted. There is NO
 * arbitrary command execution — the agent maps each queryType to one fixed
 * collector and refuses anything else.
 *
 * #StumpIndustriesLLC;)
 */

import { timingSafeEqual } from "crypto";
import { z } from "zod";
import { agentSecretHmac } from "./activeResponse";
import { signAgentPayload } from "./agentSigning";
import { AGENT_QUERY_TYPES, type AgentQueryType } from "@shared/schema";

/** Deterministically stringify params with sorted keys (stable across hosts). */
export function canonicalizeQueryParams(params: Record<string, any>): string {
  const sorted: Record<string, any> = {};
  for (const key of Object.keys(params || {}).sort()) sorted[key] = params[key];
  return JSON.stringify(sorted);
}

export interface QuerySignatureInput {
  agentId: string;
  queryType: string;
  params: Record<string, any>;
  createdAt: string | Date; // ISO string or Date — normalized to ISO
  ttlSecs: number;
}

/** Canonical payload string that the HMAC is computed over. */
export function canonicalQueryPayload(input: QuerySignatureInput): string {
  const createdAt = input.createdAt instanceof Date
    ? input.createdAt.toISOString()
    : String(input.createdAt);
  return [
    input.agentId,
    input.queryType,
    canonicalizeQueryParams(input.params),
    createdAt,
    String(input.ttlSecs),
  ].join("|");
}

/** HMAC-SHA256 the canonical payload with the shared server secret. */
export function computeQuerySignature(input: QuerySignatureInput): string {
  return agentSecretHmac(canonicalQueryPayload(input));
}

/**
 * The Ed25519 signature an agent verifies locally — over the EXACT string the
 * HMAC covers, so the two can never disagree about what was signed. Computed
 * at delivery time (GET /api/agents/queries/pending) from the stored row:
 * Ed25519 is deterministic, so every redelivery carries the same value and
 * nothing new needs a column. The agent rebuilds the string from the wire
 * fields (agent/exsiem-livequery.js canonicalQueryPayload) with its own id in
 * the agentId slot, so a query signed for another endpoint does not verify
 * there.
 */
export function computeQuerySigEd25519(input: QuerySignatureInput): string {
  return signAgentPayload(canonicalQueryPayload(input));
}

/** Constant-time signature comparison. */
export function verifyQuerySignature(input: QuerySignatureInput, signature: string | null | undefined): boolean {
  if (!signature) return false;
  let expected: string;
  try {
    expected = computeQuerySignature(input);
  } catch {
    return false;
  }
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(signature), "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

// ── Parameter validation ──────────────────────────────────────────────────────
// Server-side allowlisting of the query shape. The agent enforces its own
// (stricter) structural guardrails again at execution time.

// Package / service names: sane, shell-safe charset only. The agent never
// interpolates these into a shell, but rejecting weird names early is
// defence-in-depth.
const nameSchema = z.string().min(1).max(256).regex(/^[A-Za-z0-9._@+\-]+$/, "contains disallowed characters");
// File paths: bounded length, must not contain NUL/newlines. find_file dir must
// be absolute; a file path may be relative or absolute but is size-bounded.
const pathSchema = z.string().min(1).max(4096).regex(/^[^\0\r\n]+$/, "contains disallowed characters");
const absDirSchema = pathSchema.refine(
  (p) => p.startsWith("/") || /^[A-Za-z]:[\\/]/.test(p),
  "dir must be an absolute path",
);
// A filename glob-ish pattern for find_file: letters, digits, dot, dash,
// underscore, and the '*'/'?' wildcards only. No path separators (search is
// scoped to the given dir tree, not arbitrary paths).
// A filename glob is compiled and matched against EVERY filename the agent walks.
// The charset alone is not enough: it permits up to 256 wildcards, and the agent
// used to turn each `*` into an unbounded regex quantifier — a catastrophic
// backtracking construction that wedged the root agent's event loop for tens of
// seconds per filename (measured: 20 stars + a 14-char name = 44.5 s). The agent
// now uses a linear matcher, and BOTH sides cap the wildcard count so an absurd
// pattern is rejected at the door rather than merely survived.
const MAX_NAME_PATTERN_WILDCARDS = 8;
const namePatternSchema = z.string().min(1).max(256)
  .regex(/^[A-Za-z0-9._*?\-]+$/, "namePattern has disallowed characters")
  .refine((p) => (p.match(/[*?]/g) || []).length <= MAX_NAME_PATTERN_WILDCARDS,
    `namePattern may contain at most ${MAX_NAME_PATTERN_WILDCARDS} wildcards`);

const PARAM_SCHEMAS: Record<AgentQueryType, z.ZodTypeAny> = {
  processes: z.object({}).strict().optional().transform((v) => v ?? {}),
  connections: z.object({}).strict().optional().transform((v) => v ?? {}),
  listening_ports: z.object({}).strict().optional().transform((v) => v ?? {}),
  users: z.object({}).strict().optional().transform((v) => v ?? {}),
  kernel_modules: z.object({}).strict().optional().transform((v) => v ?? {}),
  installed_package: z.object({ name: nameSchema }).strict(),
  service_status: z.object({ name: nameSchema }).strict(),
  file: z.object({ path: pathSchema }).strict(),
  find_file: z.object({ dir: absDirSchema, namePattern: namePatternSchema }).strict(),
};

export function isValidQueryType(t: any): t is AgentQueryType {
  return typeof t === "string" && (AGENT_QUERY_TYPES as readonly string[]).includes(t);
}

export interface ValidatedQuery {
  ok: boolean;
  queryType?: AgentQueryType;
  params?: Record<string, any>;
  error?: string;
}

/** Validate an incoming query request. Returns normalized params on success. */
export function validateQuery(queryType: any, params: any): ValidatedQuery {
  if (!isValidQueryType(queryType)) {
    return { ok: false, error: `Unsupported queryType. Allowed: ${AGENT_QUERY_TYPES.join(", ")}` };
  }
  const schema = PARAM_SCHEMAS[queryType];
  const parsed = schema.safeParse(params ?? {});
  if (!parsed.success) {
    return { ok: false, error: parsed.error.errors.map((e) => `${e.path.join(".") || "params"}: ${e.message}`).join("; ") };
  }
  return { ok: true, queryType, params: (parsed.data ?? {}) as Record<string, any> };
}

// Result-size caps applied server-side on the result callback (defence in depth
// on top of the agent's own caps). Oversized results are truncated with a note.
export const MAX_RESULT_ROWS = 5000;
export const MAX_RESULT_BYTES = 2 * 1024 * 1024; // 2 MiB of serialized rows

export interface BoundedResult {
  rows: any[];
  rowCount: number;
  truncated: boolean;
  note?: string;
}

/** Cap rows + serialized bytes; returns a bounded copy with a truncation note. */
export function boundResult(rows: any[]): BoundedResult {
  const safe = Array.isArray(rows) ? rows : [];
  let truncated = false;
  let out = safe;
  if (out.length > MAX_RESULT_ROWS) {
    out = out.slice(0, MAX_RESULT_ROWS);
    truncated = true;
  }
  // Byte-bound: drop rows from the tail until the serialized size fits.
  while (out.length > 0 && Buffer.byteLength(JSON.stringify(out), "utf8") > MAX_RESULT_BYTES) {
    out = out.slice(0, Math.max(1, Math.floor(out.length / 2)));
    truncated = true;
    if (out.length === 1 && Buffer.byteLength(JSON.stringify(out), "utf8") > MAX_RESULT_BYTES) {
      // A single row itself exceeds the cap — keep it but flag.
      break;
    }
  }
  const result: BoundedResult = { rows: out, rowCount: out.length, truncated };
  if (truncated) result.note = `result truncated to ${out.length} rows to respect size caps (max ${MAX_RESULT_ROWS} rows / ${MAX_RESULT_BYTES} bytes)`;
  return result;
}
