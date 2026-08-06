/**
 * ExSIEM — instance key pairs and signing for the agent identity system.
 *
 * Layer 2 of the four-layer identity in `aiAgentContract.ts` is the INSTANCE: one
 * running agent, with its own Ed25519 key pair, minted at spawn and dead at
 * expiry. This module owns those key pairs. The private half is held in a
 * process-local Map, is never returned to a caller, never serialised, never
 * logged, and never written to the database — the AIS stores only the public key.
 *
 * ── WHAT A SIGNATURE FROM HERE PROVES ───────────────────────────────────────
 * Exactly the first two clauses of `ATTESTATION_SCOPE.proves` in the contract:
 * the bytes were signed by the private key of a registered instance, and (via
 * `canonicalRequest()`, which folds in `bindingHash()`) the action, its arguments
 * and all four identity layers are committed to inside that signature. That is
 * real non-repudiation ACROSS A BOUNDARY — a verifier holding only the public key
 * can tell that a request came from THAT instance and was not forged by another
 * component, by another tenant's agent, or replayed with different params, a
 * different session or a different token.
 *
 * ── WHAT IT DOES NOT PROVE ──────────────────────────────────────────────────
 * It is NOT runtime attestation, and this file must never be described as such.
 * See `ATTESTATION_SCOPE.doesNotProve`, re-exported below as `KEY_SCOPE` so the
 * caveat travels with the code rather than living only in a comment. The concrete
 * reason, measured rather than hypothetical: the private key lives in the SAME
 * Node process as the verifier that checks it. Any code executing in this process
 * — including a compromised agent runtime, or a plan steered by attacker-authored
 * text pasted into a query — can call `signAsInstance()` for any live instance and
 * get a signature that verifies perfectly. `privateKeyRef` is a NAME for a slot in
 * the store, not a capability that gates access to it; holding it confers nothing
 * extra, and not holding it withholds nothing. Separating those trust domains
 * needs a key this process cannot mint (an HSM, a separate signer process, a TEE),
 * which this deployment does not have.
 *
 * For agents that live OUTSIDE this process, that separation IS available and is
 * implemented in server/agentIdentityService.ts: the external agent generates its
 * own key pair at spawn and registers only the public half, so ExSIEM never mints
 * or holds the private key and a verified signature there authenticates the
 * instance rather than merely establishing that something in this process signed.
 * The two systems are complementary — this one for ExSIEM's own in-process
 * agents (/api/ai-agent/*), that one for external agents (/api/ais/*) — and the
 * dividing question is simply who generated the private key. Nothing here should
 * be read as offering that stronger property.
 *
 * ── BOUNDED BY CONSTRUCTION ─────────────────────────────────────────────────
 * The store is capped at MAX_LIVE_INSTANCE_KEYS. A spawn loop — accidental or
 * hostile — evicts the OLDEST key rather than growing the heap without limit. An
 * eviction is a real availability event, not a tidy-up: the evicted instance can
 * no longer sign anything, so every verification it attempts afterwards fails
 * closed. That is why each eviction is logged at warn with the instance id.
 */
import {
  generateKeyPairSync,
  createPublicKey,
  randomUUID,
  sign as edSign,
  verify as edVerify,
  type KeyObject,
} from "crypto";
import { createChildLogger } from "./logger";
import {
  ATTESTATION_SCOPE,
  INSTANCE_TTL_SECS,
  canonicalRequest,
  type InstanceIdentity,
  type VerificationRequest,
} from "./aiAgentContract";

const log = createChildLogger("ai-agent-keys");

/**
 * The scope statement for the identity system AS A WHOLE, re-exported from the
 * contract so a consumer of this module cannot pick up the signing API without
 * the `doesNotProve` caveat. Deliberately the contract's object verbatim — the
 * regression gate pins it — which is why it is not narrowed here.
 *
 * Read it with that in mind: only the FIRST TWO entries of `proves` are anything
 * this module establishes. Clauses 3 and 4 (token issuance/expiry/policy match,
 * and non-revocation at decision time) are established by `aiAgentService.ts` and
 * `aiAgentRevocation.ts`, checked by `aiAgentGateway.ts`. A signature produced
 * here proves NEITHER of them: `signAsInstance()` will happily sign for an
 * instance whose token expired ten minutes ago and whose principal is revoked.
 */
export const KEY_SCOPE = ATTESTATION_SCOPE;

/** Ed25519 signatures are always 64 bytes; anything else is malformed input. */
const ED25519_SIG_BYTES = 64;

/**
 * Cap on live private keys. 10k instances at ~a few hundred bytes of KeyObject
 * state each is bounded memory; the number is chosen to be far above any real
 * concurrent-investigation count on this platform, so hitting it means something
 * is wrong rather than that the system is busy.
 */
export const MAX_LIVE_INSTANCE_KEYS = 10_000;
let maxLiveKeys = MAX_LIVE_INSTANCE_KEYS;

interface StoredKey {
  /** Never leaves this module. No accessor returns it, and it is not enumerable
   *  from any exported value. */
  privateKey: KeyObject;
  publicKey: string;
  createdAtMs: number;
}

/**
 * Process-local. Map preserves insertion order, which is what makes "evict the
 * oldest" an O(1) lookup of the first entry instead of a scan.
 */
const store = new Map<string, StoredKey>();

let generatedCount = 0;
let evictedCount = 0;
let droppedCount = 0;

// ── base64url helpers ───────────────────────────────────────────────────────

/**
 * Buffer.from(s, "base64url") is lenient: it silently ignores characters it does
 * not understand, so two different strings can decode to the same bytes. On a
 * verification path that is a forgery aid, not a convenience — a round-trip check
 * rejects anything that is not the exact canonical encoding of its own bytes.
 */
function decodeB64Url(s: unknown): Buffer | null {
  if (typeof s !== "string" || s.length === 0 || s.length > 8192) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
  try {
    const buf = Buffer.from(s, "base64url");
    if (buf.length === 0) return null;
    if (buf.toString("base64url") !== s) return null;
    return buf;
  } catch {
    return null;
  }
}

// ── Key generation and lifecycle ────────────────────────────────────────────

export interface InstanceKeyPair {
  instanceId: string;
  /** Ed25519 public key, base64url SPKI DER. Safe to store and to publish. */
  publicKey: string;
  /**
   * An opaque NAME for the private key's slot in the process-local store. It is
   * not the key, not a handle that carries authority, and not a secret: see the
   * header. It exists so callers can hold something they can pass to
   * `dropInstanceKey()` without ever touching key material.
   */
  privateKeyRef: string;
}

/** Evict oldest-first until there is room for one more key. */
function makeRoom(): void {
  while (store.size >= maxLiveKeys) {
    const oldest = store.keys().next();
    if (oldest.done) return;
    store.delete(oldest.value);
    evictedCount++;
    // An evicted instance is silently unable to sign from this moment on. Log it
    // loudly: the symptom downstream is a signature failure with no obvious cause.
    log.warn(
      `instance key evicted at capacity (${maxLiveKeys}) — instance can no longer sign`,
      { instanceId: oldest.value, liveKeys: store.size, evictedTotal: evictedCount },
    );
  }
}

/**
 * Mint a key pair for one instance. Errors are NOT swallowed: if the platform
 * cannot generate a key, the honest outcome is that no instance exists and
 * nothing can be signed, which is what an exception here produces.
 */
export function generateInstanceKeyPair(instanceId: string = randomUUID()): InstanceKeyPair {
  const id = String(instanceId ?? "").trim();
  if (!id) throw new Error("instanceId is required to generate an instance key pair");

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const publicKeyB64 = spki.toString("base64url");

  // Drop any existing entry for this id BEFORE making room. A re-mint reuses a
  // slot rather than needing a new one, so evicting first would throw away an
  // unrelated instance's key — quite possibly another tenant's — to make space
  // that was never required, and would log a spurious "can no longer sign" warn
  // about it. At capacity that turns a respawn loop for one id into a slow wipe
  // of everybody else.
  store.delete(id);
  makeRoom();
  // Re-minting for a known id replaces the old key: the old PRIVATE key is gone,
  // so the instance can no longer produce signatures under it, and
  // getInstancePublicKey() reports the new public key from here on. Signatures
  // already made under the old key still verify for anyone holding that old
  // public key — verification here is a pure function of the key handed to it and
  // never consults this store. Invalidating the old public key is the AIS's job
  // (re-registration), not this module's.
  store.set(id, { privateKey, publicKey: publicKeyB64, createdAtMs: Date.now() });
  generatedCount++;

  return { instanceId: id, publicKey: publicKeyB64, privateKeyRef: `instance-key:${id}` };
}

/**
 * Convenience for the AIS: a fresh key pair packaged as the contract's
 * InstanceIdentity, so key lifetime and registration lifetime are decided in one
 * place from INSTANCE_TTL_SECS rather than drifting apart.
 */
export function newInstanceIdentity(now: Date = new Date()): InstanceIdentity {
  const kp = generateInstanceKeyPair();
  return {
    instanceId: kp.instanceId,
    publicKey: kp.publicKey,
    spawnedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + INSTANCE_TTL_SECS * 1000).toISOString(),
  };
}

/** The public half only. Returns null for an unknown or dropped instance. */
export function getInstancePublicKey(instanceId: string): string | null {
  return store.get(String(instanceId ?? ""))?.publicKey ?? null;
}

/** Forget an instance's private key. Returns false if it was not held. */
export function dropInstanceKey(instanceId: string): boolean {
  const removed = store.delete(String(instanceId ?? ""));
  if (removed) droppedCount++;
  return removed;
}

/** Live private keys held by this process. */
export function instanceKeyCount(): number {
  return store.size;
}

export interface InstanceKeyStats {
  live: number;
  max: number;
  generated: number;
  evicted: number;
  dropped: number;
}

/** Observability. Counters are process-local and reset with the process. */
export function instanceKeyStats(): InstanceKeyStats {
  return {
    live: store.size,
    max: maxLiveKeys,
    generated: generatedCount,
    evicted: evictedCount,
    dropped: droppedCount,
  };
}

/**
 * Drop keys older than the instance TTL. Insertion order is creation order, so
 * the scan stops at the first key still inside the window — bounded work, safe to
 * call on a timer. No timer is started here; wiring is the orchestrator's job.
 */
export function sweepExpiredInstanceKeys(
  ttlSecs: number = INSTANCE_TTL_SECS,
  now: Date = new Date(),
): number {
  // A non-finite ttl or an Invalid Date makes `cutoff` NaN, and every
  // `createdAtMs > NaN` is false — the loop below would then never break and
  // would delete EVERY live key in the process, silently disarming every running
  // agent. `Number(process.env.SOMETHING_UNSET)` is exactly NaN, so this is a
  // config typo away. Refuse the bad input and use the contract's TTL instead.
  const ttl = Number.isFinite(ttlSecs) ? Math.max(0, ttlSecs) : INSTANCE_TTL_SECS;
  const nowMs = now instanceof Date ? now.getTime() : NaN;
  if (!Number.isFinite(nowMs)) {
    log.warn("sweepExpiredInstanceKeys called with an unusable clock — sweeping nothing", {
      liveKeys: store.size,
    });
    return 0;
  }
  if (!Number.isFinite(ttlSecs)) {
    log.warn(`sweepExpiredInstanceKeys called with a non-finite ttl — falling back to ${INSTANCE_TTL_SECS}s`);
  }
  const cutoff = nowMs - ttl * 1000;
  let removed = 0;
  for (const [id, entry] of store) {
    if (entry.createdAtMs > cutoff) break;
    store.delete(id);
    droppedCount++;
    removed++;
  }
  if (removed > 0) log.info(`swept ${removed} expired instance key(s)`, { liveKeys: store.size });
  return removed;
}

// ── Signing ─────────────────────────────────────────────────────────────────

/**
 * Sign arbitrary bytes as an instance. Returns null — never a placeholder, never
 * an empty string, never a throw — when the instance is unknown or its key was
 * evicted or dropped. A caller that treats null as "no signature" fails closed;
 * a caller that forwards a fabricated signature would fail OPEN, which is why no
 * fallback value is produced under any error.
 */
export function signAsInstance(instanceId: string, payload: string): string | null {
  const entry = store.get(String(instanceId ?? ""));
  if (!entry) return null;
  if (typeof payload !== "string") return null;
  try {
    return edSign(null, Buffer.from(payload, "utf8"), entry.privateKey).toString("base64url");
  } catch (err: any) {
    // Log the failure but not the payload: canonical request bytes carry a nonce
    // and a params hash, and the surrounding context can be attacker-influenced.
    log.error(`instance signing failed: ${err?.message ?? String(err)}`, { instanceId: String(instanceId ?? "") });
    return null;
  }
}

/**
 * Verify a detached Ed25519 signature over `payload`.
 *
 * Returns false on ANY malformed input — bad base64url, a non-Ed25519 key, a key
 * that is not valid SPKI or is not that key's one canonical SPKI encoding, a
 * wrong-length signature — rather than throwing, so a
 * verification site can never be turned into a denial of service or, worse, into
 * an exception path that some caller catches and treats as success.
 *
 * On constant time, honestly: nothing secret participates in verification, so
 * there is no secret for a timing side channel to leak here. Ed25519 verification
 * does not reduce to a data-dependent equality check on a secret, and this
 * function deliberately performs no string comparison of signatures. The cheap
 * structural rejections below run before any crypto and are not secret-dependent.
 */
export function verifyInstanceSignature(
  publicKey: string,
  payload: string,
  signature: string,
): boolean {
  if (typeof payload !== "string") return false;

  const sig = decodeB64Url(signature);
  if (!sig || sig.length !== ED25519_SIG_BYTES) return false;

  const key = parsePublicKey(publicKey);
  if (!key) return false;

  try {
    return edVerify(null, Buffer.from(payload, "utf8"), key, sig) === true;
  } catch {
    return false;
  }
}

/**
 * Parsing SPKI DER on every verification is measurable on the gateway hot path,
 * so parsed keys are cached. Public keys are not secrets, and a cache entry only
 * ever maps a key string to the same key object it would have produced, so the
 * cache cannot change a verdict — it can only make an unchanged verdict cheaper.
 * Capped and evicted oldest-first for the same reason the key store is.
 */
const PUBKEY_CACHE_MAX = 1024;
const pubKeyCache = new Map<string, KeyObject>();

function parsePublicKey(publicKey: unknown): KeyObject | null {
  if (typeof publicKey !== "string") return null;
  const cached = pubKeyCache.get(publicKey);
  if (cached) return cached;

  const der = decodeB64Url(publicKey);
  if (!der) return null;
  try {
    const key = createPublicKey({ key: der, format: "der", type: "spki" });
    // A P-256 or RSA key would verify nothing meaningful here and must not be
    // quietly accepted: the contract says instance keys are Ed25519.
    if (key.asymmetricKeyType !== "ed25519") return null;
    // OpenSSL accepts SPKI DER with trailing bytes and ignores them, so
    // `<der>`, `<der>\0`, `<der>\0\0` … all parse to the SAME Ed25519 key while
    // being DIFFERENT base64url strings, each one canonical for its own bytes and
    // so accepted by decodeB64Url. That breaks the assumption the rest of the
    // system rests on: `bindingHash()` commits to the public key as a STRING, and
    // callers compare keys as strings, so one key masquerading as unboundedly
    // many strings is an identity-aliasing bug — and a way to flood this cache
    // with aliases of a single key and evict the real entries. Require the
    // encoding to be the unique canonical SPKI for the key it parsed to.
    const canonical = key.export({ type: "spki", format: "der" }) as Buffer;
    if (!canonical.equals(der)) return null;
    while (pubKeyCache.size >= PUBKEY_CACHE_MAX) {
      const oldest = pubKeyCache.keys().next();
      if (oldest.done) break;
      pubKeyCache.delete(oldest.value);
    }
    pubKeyCache.set(publicKey, key);
    return key;
  } catch {
    return null;
  }
}

// ── The wire-level pair ─────────────────────────────────────────────────────

/**
 * Sign a VerificationRequest with the instance's key, over exactly the bytes
 * `canonicalRequest()` defines. Field order is the contract's, not ours.
 *
 * Refuses (null) if the request does not name THIS instance, or advertises a
 * public key that is not this instance's. Both are fail-closed: signing a request
 * that claims to be someone else would produce a signature that is valid over
 * bytes committing to another identity, which is precisely the confusion the
 * binding exists to prevent.
 */
export function signVerificationRequest(
  instanceId: string,
  req: Omit<VerificationRequest, "signature">,
): string | null {
  const id = String(instanceId ?? "");
  const entry = store.get(id);
  if (!entry) return null;

  const claimed = req?.identity?.instance;
  if (!claimed || claimed.instanceId !== id) return null;
  if (claimed.publicKey !== entry.publicKey) return null;

  let payload: string;
  try {
    payload = canonicalRequest(req);
  } catch {
    // An unserialisable params blob or a half-built identity: no signature.
    return null;
  }
  return signAsInstance(id, payload);
}

/**
 * Verify a VerificationRequest against the public key the AIS has REGISTERED for
 * that instance. The caller must pass the registered key, not one read out of the
 * request — a request carries its own `identity.instance.publicKey`, and trusting
 * that would let anyone sign with a key of their choosing.
 *
 * As a second, cheaper guard this function also requires the two to agree: the
 * canonical bytes commit to `identity.instance.publicKey` via bindingHash, so if
 * it differs from the key we check with, the request is presenting one identity
 * and proving another. Deny.
 */
export function verifyVerificationRequest(
  publicKey: string,
  req: VerificationRequest,
): boolean {
  if (!req || typeof req !== "object") return false;
  if (typeof req.signature !== "string" || req.signature.length === 0) return false;
  if (typeof publicKey !== "string" || publicKey.length === 0) return false;
  if (req.identity?.instance?.publicKey !== publicKey) return false;

  let payload: string;
  try {
    const { signature: _sig, ...rest } = req;
    payload = canonicalRequest(rest);
  } catch {
    return false;
  }
  return verifyInstanceSignature(publicKey, payload, req.signature);
}

// ── Test hooks ──────────────────────────────────────────────────────────────

/**
 * Shrink the cap so eviction can be exercised without generating 10k real key
 * pairs. Applies on the next generation; existing keys over the new cap are left
 * alone until then, so this cannot itself silently disable signing mid-test.
 */
export function __setMaxInstanceKeysForTests(max: number): void {
  // Math.max(1, Math.floor(NaN)) is NaN, and `store.size >= NaN` is false, so a
  // non-numeric argument would switch eviction off entirely and let the store
  // grow without bound — precisely the property the header claims holds by
  // construction. Reject the input rather than quietly removing the cap.
  const n = Math.floor(Number(max));
  if (!Number.isFinite(n)) {
    throw new Error("__setMaxInstanceKeysForTests requires a finite number");
  }
  maxLiveKeys = Math.max(1, Math.min(MAX_LIVE_INSTANCE_KEYS, n));
}

/** Drop every held key and reset counters and caps to their defaults. */
export function __resetInstanceKeysForTests(): void {
  store.clear();
  pubKeyCache.clear();
  maxLiveKeys = MAX_LIVE_INSTANCE_KEYS;
  generatedCount = 0;
  evictedCount = 0;
  droppedCount = 0;
}
