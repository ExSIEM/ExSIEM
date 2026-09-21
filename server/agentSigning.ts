/**
 * Agent signing key — the asymmetric half of everything the server tells an
 * endpoint agent to ACT on.
 *
 * Three things reach an agent as instructions rather than data: the upgrade
 * manifest (server/agentVersion.ts), the add-on manifest (server/agentAddons.ts)
 * and active-response actions (server/activeResponse.ts + the /pending route).
 * Each carried an HMAC. An HMAC is symmetric, so the agent could verify it only
 * by holding the server's key — which meant copying the manifest key onto every
 * endpoint (one compromised endpoint then signs for the fleet), and the action
 * key could not leave the server at all, so the agent never verified actions.
 *
 * This module signs the SAME canonical strings with an Ed25519 key whose PUBLIC
 * half is pinned on agents (agent-config.json `serverSigningKey`, baked in by
 * the installer or pinned on first contact). The agent verifies locally; no
 * server secret leaves the server; the HMAC fields stay beside the new ones so
 * older agents keep working.
 *
 * KEY DERIVATION. The pair is derived deterministically — the same pattern as
 * the AIS key in server/agentIdentityService.ts (seed → PKCS8 DER → KeyObject)
 * — so every manager in a cluster derives the identical pair from the secret
 * they already share and no operator step is added. The input keying material
 * is AGENT_SIGNING_SEED when set, else the server's master secret
 * (FIELD_ENCRYPTION_KEY, else SESSION_SECRET); either way it goes through one
 * HKDF under a label of its own. It is deliberately NOT derived from
 * AGENT_MANIFEST_SIGNING_KEY or the derived manifest key: those are the values
 * the HMAC scheme hands to agents as UPDATE_VERIFY_TOKEN, and a private key
 * computable from a value that sits on every endpoint would be the symmetric
 * weakness again with extra steps.
 *
 * ROTATION. Without AGENT_SIGNING_SEED the key follows the master secret, so
 * rotating the master secret rotated the signing key — and every pinned agent
 * then refused the server until someone edited agent-config.json on each one.
 * AGENT_SIGNING_SEED decouples the two: set it and the signing key rotates
 * while the master secret stays; leave it and nothing changes. To rotate
 * WITHOUT touching endpoints, the operator keeps the previous input for a
 * window as AGENT_SIGNING_PREVIOUS_SEED (the previous AGENT_SIGNING_SEED, or
 * the master secret the previous key was derived from). While it is set, the
 * descriptor handed to agents carries `continuity`: the previous key's id and
 * a signature the PREVIOUS private key made over a canonical string binding
 * the new key (agent/exsiem-keypin.js spells it; this module requires it from
 * there so both sides use one string). An agent that pins the previous key
 * verifies that signature with the key it already trusts and rotates its pin
 * (agent/exsiem-keypin.js evaluateOfferedKey); an agent that ignores
 * `continuity` behaves exactly as before. Once every agent has rotated, the
 * operator removes AGENT_SIGNING_PREVIOUS_SEED and the descriptor is back to
 * {publicKey, keyId, algorithm}.
 *
 * Neither private key is exported by anything here: the current one lives in
 * the process-local cache, the previous one only long enough to sign the
 * continuity string.
 *
 * #StumpIndustriesLLC;)
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  sign as edSign,
  verify as edVerify,
  type KeyObject,
} from "crypto";
import { existsSync } from "fs";
import { createRequire } from "module";
import { dirname, resolve } from "path";
import { fileURLToPath } from "url";

/** HKDF info label. Changing it is a key rotation for every agent. */
export const AGENT_SIGNING_KEY_INFO = "exsiem-agent-signing-ed25519-v1";

// Ed25519 PKCS8 prefix: the 32-byte seed appended to this is a DER private key.
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/** Bytes an Ed25519 SPKI DER public key has, and its fixed prefix. */
export const ED25519_SPKI_LENGTH = 44;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** What a rotation window adds to the descriptor: the id of the key being
 *  retired and its signature over the continuity string for the new key. */
export interface AgentSigningContinuity {
  previousKeyId: string;
  signature: string;
}

/** What the register/heartbeat responses and GET /api/agents/signing-key hand
 *  an agent. `continuity` is present only during a rotation window. */
export interface AgentSigningKeyDescriptor {
  publicKey: string;
  keyId: string;
  algorithm: "ed25519";
  continuity?: AgentSigningContinuity;
}

interface DerivedPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
  publicKeyBase64: string;
  keyId: string;
}

interface SigningKeyPair extends DerivedPair {
  /** sha256 over the inputs the pair (and its continuity) were derived from,
   *  so a changed environment (the tests toggle it) re-derives instead of
   *  serving a stale pair. */
  secretFingerprint: string;
  /** Present while AGENT_SIGNING_PREVIOUS_SEED names a different key. */
  continuity: AgentSigningContinuity | null;
}

let cache: SigningKeyPair | null = null;

// Same rule as activeResponse.ts signKey(): FIELD_ENCRYPTION_KEY, else
// SESSION_SECRET. Repeated rather than imported so this module stays a leaf that
// activeResponse.ts can import for the action signature without a cycle.
function serverSecret(): string {
  const k = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
  if (!k) throw new Error("FIELD_ENCRYPTION_KEY or SESSION_SECRET must be set to derive the agent signing key");
  return k;
}

// Each setting is read as a literal property of process.env (not through a
// helper that takes the name) so tests/env-reference-ratchet.test.ts sees it
// and holds docs/CONFIGURATION.md to an entry for it.
function trimmed(v: string | undefined): string | null {
  return typeof v === "string" && v.trim() ? v.trim() : null;
}

/** The input keying material of the CURRENT key: the dedicated seed when set,
 *  else the master secret. */
function signingSecret(): string {
  return trimmed(process.env.AGENT_SIGNING_SEED) ?? serverSecret();
}

/** The input keying material of the PREVIOUS key, during a rotation window. */
function previousSigningSecret(): string | null {
  return trimmed(process.env.AGENT_SIGNING_PREVIOUS_SEED);
}

/** First 8 hex characters of sha256 over the SPKI DER bytes — what an agent
 *  reports when it says which key signed, and what `signingKeyId` carries. */
export function signingKeyIdOf(publicKeyBase64: string): string {
  return createHash("sha256").update(Buffer.from(publicKeyBase64, "base64")).digest("hex").slice(0, 8);
}

/** True when the string is a base64 Ed25519 SPKI public key (44 DER bytes with
 *  the Ed25519 OID prefix). Shared by the route and the installer. */
export function isEd25519PublicKeyBase64(value: unknown): value is string {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]+=*$/.test(value)) return false;
  const der = Buffer.from(value, "base64");
  if (der.length !== ED25519_SPKI_LENGTH || !der.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)) return false;
  // Canonical encoding only: a value that re-encodes differently is not the
  // same string an agent would pin.
  return der.toString("base64") === value;
}

// ── The one spelling of the continuity string ────────────────────────────────
// agent/exsiem-keypin.js is CommonJS and requires the agent's crypto helpers,
// which the ESM server bundle cannot carry statically (the same reason
// server/lib/egressProxy.ts loads exsiem-proxy.js at run time). It is loaded
// from the agent directory that ships beside the server — ../agent from
// server/ under tsx and from dist/ in production — and only when a rotation
// window needs it, so a server with no window configured never touches it.
interface KeypinModule {
  CONTINUITY_CANONICAL_PREFIX: string;
  continuityCanonical(keyId: string, publicKeyBase64: string): string;
}
let keypinModule: KeypinModule | null = null;
function keypin(): KeypinModule {
  if (keypinModule) return keypinModule;
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "..", "agent", "exsiem-keypin.js"),
    resolve(process.cwd(), "agent", "exsiem-keypin.js"),
  ];
  const found = candidates.find((p) => existsSync(p));
  if (!found) {
    throw new Error(`AGENT_SIGNING_PREVIOUS_SEED is set but agent/exsiem-keypin.js — the one spelling of the continuity string — is not beside the server (looked in ${candidates.join(", ")})`);
  }
  keypinModule = createRequire(import.meta.url)(found) as KeypinModule;
  return keypinModule;
}

/** The string the previous key signs to vouch for a new one. Spelled in
 *  agent/exsiem-keypin.js; this is the server's view of it. */
export function continuityCanonical(keyId: string, publicKeyBase64: string): string {
  return keypin().continuityCanonical(keyId, publicKeyBase64);
}

/** seed → PKCS8 DER → KeyObject, for the current key and (during a window)
 *  the previous one. The hkdf call is the pin tests/security-regression.test.ts
 *  reads: one label, one derivation, whichever secret is the input. */
function deriveKeyPair(secret: string): DerivedPair {
  const seed = Buffer.from(hkdfSync("sha256", secret, "", AGENT_SIGNING_KEY_INFO, 32));
  const privateKey = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const publicKeyBase64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  return { privateKey, publicKey, publicKeyBase64, keyId: signingKeyIdOf(publicKeyBase64) };
}

// Said once per window (keyed on the pair of ids), not once per derivation:
// the cache re-derives whenever the environment changes.
let rotationWindowLogged: string | null = null;

function keyPair(): SigningKeyPair {
  const secret = signingSecret();
  const previous = previousSigningSecret();
  const secretFingerprint = createHash("sha256").update(secret, "utf8").update("\0", "utf8").update(previous ?? "", "utf8").digest("hex");
  if (cache && cache.secretFingerprint === secretFingerprint) return cache;
  const current = deriveKeyPair(secret);

  let continuity: AgentSigningContinuity | null = null;
  if (previous !== null) {
    // The previous private key exists only inside this block: it signs the
    // continuity string and is dropped. Nothing keeps it, nothing exports it.
    const prev = deriveKeyPair(previous);
    if (prev.publicKeyBase64 === current.publicKeyBase64) {
      if (rotationWindowLogged !== `${prev.keyId}=${current.keyId}`) {
        rotationWindowLogged = `${prev.keyId}=${current.keyId}`;
        console.warn(`[agent-signing] AGENT_SIGNING_PREVIOUS_SEED derives the same key as the current one (${current.keyId}); there is no rotation to vouch for, so no continuity is advertised — set AGENT_SIGNING_SEED to the NEW seed, or remove the previous one`);
      }
    } else {
      const signature = edSign(null, Buffer.from(continuityCanonical(current.keyId, current.publicKeyBase64), "utf8"), prev.privateKey).toString("base64");
      continuity = { previousKeyId: prev.keyId, signature };
      if (rotationWindowLogged !== `${prev.keyId}>${current.keyId}`) {
        rotationWindowLogged = `${prev.keyId}>${current.keyId}`;
        console.log(`[agent-signing] rotation window: previous key ${prev.keyId} vouches for ${current.keyId}; agents pinning ${prev.keyId} rotate on their next register/heartbeat and report signing-key-rotated. Remove AGENT_SIGNING_PREVIOUS_SEED once every agent has.`);
      }
    }
  }

  cache = { ...current, secretFingerprint, continuity };
  return cache;
}

/** SPKI base64 of this server's agent signing public key. */
export function agentSigningPublicKeyBase64(): string {
  return keyPair().publicKeyBase64;
}

/** The key id agents use to say which key signed a manifest or action. */
export function agentSigningKeyId(): string {
  return keyPair().keyId;
}

/** The continuity block of the current rotation window, or null outside one. */
export function agentSigningContinuity(): AgentSigningContinuity | null {
  const c = keyPair().continuity;
  return c ? { ...c } : null;
}

/**
 * What the register/heartbeat responses and GET /api/agents/signing-key hand an
 * agent: the public key, its id and the algorithm — plus `continuity` during a
 * rotation window, and then only that. Never anything private.
 */
export function agentSigningKeyDescriptor(): AgentSigningKeyDescriptor {
  const kp = keyPair();
  return {
    publicKey: kp.publicKeyBase64,
    keyId: kp.keyId,
    algorithm: "ed25519",
    ...(kp.continuity ? { continuity: { ...kp.continuity } } : {}),
  };
}

/** Ed25519 signature (base64) over a canonical string — the SAME string the
 *  HMAC beside it covers, so nothing is ever signed twice differently. */
export function signAgentPayload(canonical: string): string {
  return edSign(null, Buffer.from(canonical, "utf8"), keyPair().privateKey).toString("base64");
}

/**
 * Verify a base64 Ed25519 signature over a canonical string. Defaults to this
 * server's own public key; a caller (the gate) can pass another key to prove a
 * signature from a different key is refused. Never throws — a malformed key or
 * signature is a failed verification.
 */
export function verifyAgentPayload(canonical: string, signatureBase64: string | null | undefined, publicKeyBase64?: string): boolean {
  if (typeof signatureBase64 !== "string" || !signatureBase64) return false;
  try {
    const key = publicKeyBase64 === undefined
      ? keyPair().publicKey
      : createPublicKey({ key: Buffer.from(publicKeyBase64, "base64"), format: "der", type: "spki" });
    const sig = Buffer.from(signatureBase64, "base64");
    if (sig.length !== 64) return false;
    return edVerify(null, Buffer.from(canonical, "utf8"), key, sig);
  } catch {
    return false;
  }
}
