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
 * they already share and no operator step is added. The seed is an HKDF of the
 * server's master secret (FIELD_ENCRYPTION_KEY, else SESSION_SECRET) under a
 * label of its own. It is deliberately NOT derived from AGENT_MANIFEST_SIGNING_KEY
 * or the derived manifest key: those are the values the HMAC scheme hands to
 * agents as UPDATE_VERIFY_TOKEN, and a private key computable from a value that
 * sits on every endpoint would be the symmetric weakness again with extra steps.
 * Rotation therefore follows the master secret (see the README for the agent
 * side: a pinned key changes only by editing agent-config.json or reinstalling).
 *
 * The private key is process-local and never exported by anything here.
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

/** HKDF info label. Changing it is a key rotation for every agent. */
export const AGENT_SIGNING_KEY_INFO = "exsiem-agent-signing-ed25519-v1";

// Ed25519 PKCS8 prefix: the 32-byte seed appended to this is a DER private key.
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/** Bytes an Ed25519 SPKI DER public key has, and its fixed prefix. */
export const ED25519_SPKI_LENGTH = 44;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

interface SigningKeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
  publicKeyBase64: string;
  keyId: string;
  /** sha256 of the secret the pair was derived from, so a changed environment
   *  (the tests toggle it) re-derives instead of serving a stale pair. */
  secretFingerprint: string;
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

function keyPair(): SigningKeyPair {
  const secret = serverSecret();
  const secretFingerprint = createHash("sha256").update(secret, "utf8").digest("hex");
  if (cache && cache.secretFingerprint === secretFingerprint) return cache;
  const seed = Buffer.from(hkdfSync("sha256", secret, "", AGENT_SIGNING_KEY_INFO, 32));
  const privateKey = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const publicKeyBase64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  cache = { privateKey, publicKey, publicKeyBase64, keyId: signingKeyIdOf(publicKeyBase64), secretFingerprint };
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

/**
 * What the register/heartbeat responses and GET /api/agents/signing-key hand an
 * agent: the public key, its id and the algorithm. Never anything private.
 */
export function agentSigningKeyDescriptor(): { publicKey: string; keyId: string; algorithm: "ed25519" } {
  const kp = keyPair();
  return { publicKey: kp.publicKeyBase64, keyId: kp.keyId, algorithm: "ed25519" };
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
