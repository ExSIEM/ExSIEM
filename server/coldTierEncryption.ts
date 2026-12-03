/**
 * Cold-tier encryption-at-rest.
 *
 * AES-256-GCM applied to the Parquet (or NDJSON gzip) blob produced by
 * the tier-transition engine, before it's written to local disk or
 * uploaded to S3/GCS. The matching decryptor runs in the cold-tier
 * reader path so search transparently sees plaintext rows.
 *
 * Threat model
 * ------------
 * Protects log content at rest in the object store. Defends against:
 *   - Bucket misconfiguration (public ACL on S3, Azure container leak)
 *   - Cold-storage backup tape / disk theft
 *   - Cloud-provider insider access to raw storage
 *
 * Does NOT protect against an attacker who has BOTH the master key and
 * the ciphertext — operators must store EXSIEM_COLD_MASTER_KEY in a
 * KMS / Secrets Manager and rotate periodically. Two schemes are supported:
 *   - DIRECT (default): the master key (KEK) encrypts each blob directly.
 *   - ENVELOPE (opt-in, EXSIEM_COLD_ENVELOPE_ENCRYPTION=true): a random
 *     per-file DEK encrypts the blob and is WRAPPED by the KEK, stored in
 *     encryption_key_id. This lets the KEK rotate by re-wrapping only the tiny
 *     DEKs (rewrapColdKey / rewrapColdTierKeys — no multi-GB re-encrypt) and
 *     limits a leaked DEK's blast radius to one file. See the "Envelope
 *     encryption" section below.
 *
 * Algorithm choice: AES-256-GCM
 *   - Authenticated (catches tampering — the auth tag fails on any flip)
 *   - Streaming (no chunking required for multi-GB Parquet files)
 *   - 12-byte IV is the GCM standard; 16-byte auth tag is the GCM default
 *   - Node's `crypto.createCipheriv` ships AES-256-GCM with hardware
 *     acceleration on modern Intel/AMD via AES-NI — measured ~1 GB/s
 *     single-thread on the dev container, so encryption is not the
 *     write-path bottleneck (parquetjs encode is).
 *
 * File layout on disk
 * -------------------
 * The encrypted file is NOT self-describing — IV and auth tag are stored
 * out-of-band in log_object_references (encryption_iv, encryption_auth_tag).
 * This keeps the file byte-identical to "raw blob + nothing", which is
 * what the existing readers expect after decryption.
 *
 * If you ever need to manually decrypt a file outside ExSIEM:
 *   openssl enc -d -aes-256-gcm -K <hex-master-key>
 *               -iv <hex-iv-from-db> -tag <hex-tag-from-db>
 *               -in cold/<tenant>/<date>/<file>.parquet
 *
 * #StumpIndustriesLLC;)
 */
import * as crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { createChildLogger } from "./logger";

const elog = createChildLogger("cold-encryption");

const ALGO = "aes-256-gcm";
// Self-describing marker for blobs that additionally bind their tenant/object
// context as GCM AAD. Stored in encryption_algorithm so the reader knows to
// re-supply the same AAD. Legacy blobs carry plain ALGO and decrypt without AAD.
const ALGO_AAD = "aes-256-gcm-aad";
const IV_BYTES = 12;
const TAG_BYTES = 16;

let _masterKeyCached: Buffer | null = null;
let _masterKeyMissingLogged = false;

/**
 * Resolve the master key for cold-tier encryption.
 *
 * Sources tried in order:
 *   1. EXSIEM_COLD_MASTER_KEY env var, hex-encoded 32 bytes
 *   2. EXSIEM_COLD_MASTER_KEY_FILE path to a file containing the hex key
 *   3. (future) KMS integration
 *
 * Returns null if no key is configured — callers should refuse to encrypt
 * rather than silently falling through to plaintext.
 */
export function getColdMasterKey(): Buffer | null {
  if (_masterKeyCached) return _masterKeyCached;

  let raw = process.env.EXSIEM_COLD_MASTER_KEY;
  if (!raw && process.env.EXSIEM_COLD_MASTER_KEY_FILE) {
    try {
      // An import, not require(): this is an ES module, and in the production
      // bundle `require` does not exist — the call threw, was logged as "failed
      // to read", and a deployment configured with ONLY the key file had no key
      // (review P7). The installer writes exactly that configuration.
      raw = readFileSync(process.env.EXSIEM_COLD_MASTER_KEY_FILE, "utf-8").trim();
    } catch (err: any) {
      elog.error(`failed to read EXSIEM_COLD_MASTER_KEY_FILE: ${err?.message ?? String(err)}`);
    }
  }
  if (!raw) {
    if (!_masterKeyMissingLogged) {
      elog.warn("EXSIEM_COLD_MASTER_KEY not set — cold-tier encryption is unavailable. Buckets with encryptionEnabled=true will fail to write until a key is configured.");
      _masterKeyMissingLogged = true;
    }
    return null;
  }
  let buf: Buffer;
  try {
    buf = Buffer.from(raw, "hex");
  } catch {
    elog.error("EXSIEM_COLD_MASTER_KEY is not valid hex");
    return null;
  }
  if (buf.length !== 32) {
    elog.error(`EXSIEM_COLD_MASTER_KEY must decode to 32 bytes (got ${buf.length}) — generate with:  openssl rand -hex 32`);
    return null;
  }
  _masterKeyCached = buf;
  return buf;
}

export interface EncryptedResult {
  /** The ciphertext (same size as plaintext for GCM). */
  ciphertext: Buffer;
  /** 12-byte initialization vector. Must be unique per (key, file). */
  iv: Buffer;
  /** 16-byte GCM authentication tag. Persisted; needed for decryption. */
  authTag: Buffer;
  /** Algorithm identifier, persisted so future readers can support upgrades. */
  algorithm: string;
}

/**
 * Encrypt a blob with the configured master key.
 *
 * Throws if no master key is configured (we deliberately don't fall back
 * to plaintext — bucket says encrypt, we encrypt or we error).
 */
export function encryptColdBlob(plaintext: Buffer, aad?: string): EncryptedResult {
  const key = getColdMasterKey();
  if (!key) {
    throw new Error("cold-tier encryption requested but EXSIEM_COLD_MASTER_KEY is not configured");
  }
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGO, key, iv);
  // Bind the blob to its tenant/object context as GCM AAD. All blobs share the
  // one master key, so without this an attacker with metadata-store write access
  // could move a (ciphertext, iv, authTag) triple into another tenant's
  // log_object_references row and have it decrypt cleanly — a cross-tenant swap.
  // With AAD, a relocated blob fails the auth-tag check on read.
  let algorithm = ALGO;
  if (aad) {
    cipher.setAAD(Buffer.from(aad, "utf8"));
    algorithm = ALGO_AAD; // self-describing: reader re-supplies the same AAD
  }
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return { ciphertext, iv, authTag, algorithm };
}

/**
 * Decrypt a blob. Throws on auth-tag mismatch (tampering or wrong key).
 *
 * `algorithm` is read for forward-compat — current code only knows
 * `aes-256-gcm`; future versions might add `chacha20-poly1305` etc.
 */
export function decryptColdBlob(
  ciphertext: Buffer,
  iv: Buffer,
  authTag: Buffer,
  algorithm: string = ALGO,
  aad?: string,
): Buffer {
  const key = getColdMasterKey();
  if (!key) {
    throw new Error("cold-tier encryption read requested but EXSIEM_COLD_MASTER_KEY is not configured");
  }
  if (algorithm !== ALGO && algorithm !== ALGO_AAD) {
    throw new Error(`unsupported cold-tier algorithm: ${algorithm}`);
  }
  // Reject a wrong-length GCM tag before use: Node accepts 12–16-byte tags, and a
  // short tag weakens forgery resistance. Our writer always emits a full 16-byte
  // tag, so anything else means a truncated/tampered metadata row — fail closed.
  if (!Buffer.isBuffer(authTag) || authTag.length !== 16) {
    throw new Error(`invalid cold-tier GCM auth tag length: ${authTag?.length ?? "none"} (expected 16)`);
  }
  if (algorithm === ALGO_AAD && !aad) throw new Error("cold-tier blob requires AAD context but none was supplied");
  // Try the primary key, then every retired key in the ring. Direct blobs are
  // the default write mode, yet after a documented rotation (new primary, old
  // key in EXSIEM_COLD_MASTER_KEY_RING) only envelope-wrapped DEKs consulted
  // the ring — every direct blob failed GCM authentication until the old
  // primary was reinstated. The tag says which key is right; a wrong key
  // fails closed exactly as before.
  if (!Buffer.isBuffer(authTag) || authTag.length !== 16) {
    throw new Error(`invalid cold-tier GCM auth tag length: ${authTag?.length ?? "none"} (expected 16)`);
  }
  const candidates: Buffer[] = [key];
  const ring = getColdKeyring();
  if (ring) for (const k of ring.keys.values()) if (!k.equals(key)) candidates.push(k);
  let lastErr: unknown;
  for (const k of candidates) {
    try {
      const decipher = crypto.createDecipheriv(ALGO, k, iv, { authTagLength: 16 });
      decipher.setAuthTag(authTag);
      // AAD-marked blobs (new) must be decrypted with the same tenant/object AAD;
      // legacy ALGO blobs predate AAD and decrypt without it (backward compatible).
      if (algorithm === ALGO_AAD) decipher.setAAD(Buffer.from(aad!, "utf8"));
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error("cold-tier decrypt failed");
}

/**
 * True iff a master key is configured. Callers use this to decide
 * between encrypting and rejecting at write time.
 */
export function coldEncryptionAvailable(): boolean {
  return getColdMasterKey() !== null;
}

// ── Envelope encryption (per-file DEK wrapped by a KEK keyring) ───────────────
//
// The direct scheme above encrypts every blob with the one master key (KEK). Envelope
// encryption instead:
//   1. generates a random per-file Data Encryption Key (DEK),
//   2. encrypts the blob with the DEK (AES-256-GCM, tenant/object AAD as before),
//   3. WRAPS the DEK by encrypting it with the master KEK,
//   4. stores the wrapped DEK (+ its own IV/tag + the KEK id) in the object's
//      encryption_key_id metadata column.
// Benefits: KEK rotation re-wraps only the tiny DEKs (no multi-GB re-encrypt — see
// rewrapColdKey), and a leaked single DEK exposes one file, not the whole tier.
// The blob's IV/authTag still live in encryption_iv/encryption_auth_tag exactly like
// the direct scheme, so only the DB metadata differs; the file stays pure ciphertext.
//
// Backward/opt-in: the WRITER only uses envelope when EXSIEM_COLD_ENVELOPE_ENCRYPTION
// is "true" (default off → byte-for-byte the current direct scheme). The READER routes
// on the persisted algorithm marker, so envelope blobs always read even if the flag is
// later turned off, and legacy direct blobs always read regardless.
const ALGO_ENV = "aes-256-gcm-env";
const WRAP_VERSION = "1";

/** True iff the operator opted the cold WRITER into envelope encryption. */
export function coldEnvelopeEnabled(): boolean {
  return process.env.EXSIEM_COLD_ENVELOPE_ENCRYPTION === "true";
}

// Deterministic short id for a KEK so the same key always resolves the same id
// (used when the operator doesn't name keys explicitly).
function fingerprintKek(key: Buffer): string {
  return "kek-" + crypto.createHash("sha256").update(key).digest("hex").slice(0, 12);
}

interface Keyring {
  primaryId: string;
  keys: Map<string, Buffer>; // keyId → 32-byte KEK (primary + any retired keys)
}
let _keyringCached: Keyring | null = null;

/**
 * Build the KEK keyring: the primary key (EXSIEM_COLD_MASTER_KEY, id from
 * EXSIEM_COLD_MASTER_KEY_ID or a deterministic fingerprint) plus any retired keys in
 * EXSIEM_COLD_MASTER_KEY_RING (JSON `{"<keyId>":"<hex32>", …}`) so DEKs wrapped by an
 * older KEK can still be unwrapped after rotation. Returns null if no primary key.
 */
export function getColdKeyring(): Keyring | null {
  if (_keyringCached) return _keyringCached;
  const primary = getColdMasterKey();
  if (!primary) return null;

  const primaryId = sanitizeKeyId(process.env.EXSIEM_COLD_MASTER_KEY_ID || fingerprintKek(primary));
  const keys = new Map<string, Buffer>();
  keys.set(primaryId, primary);

  const ringRaw = process.env.EXSIEM_COLD_MASTER_KEY_RING;
  if (ringRaw) {
    try {
      const parsed = JSON.parse(ringRaw) as Record<string, string>;
      for (const [rawId, hex] of Object.entries(parsed)) {
        const id = sanitizeKeyId(rawId);
        const buf = Buffer.from(hex, "hex");
        if (buf.length !== 32) { elog.error(`EXSIEM_COLD_MASTER_KEY_RING key '${id}' is not 32 bytes — ignored`); continue; }
        if (!keys.has(id)) keys.set(id, buf);
      }
    } catch (err: any) {
      elog.error(`EXSIEM_COLD_MASTER_KEY_RING is not valid JSON — retired keys unavailable: ${err?.message ?? err}`);
    }
  }
  _keyringCached = { primaryId, keys };
  return _keyringCached;
}

// keyIds are embedded in a ':'-delimited metadata string, so they must not contain ':'.
function sanitizeKeyId(id: string): string {
  const s = String(id).replace(/[^A-Za-z0-9_.-]/g, "");
  return s.length > 0 ? s.slice(0, 64) : "kek-unnamed";
}

/** Wrap (encrypt) a DEK with a KEK. Returns the serialized wrapped-key metadata string. */
function wrapDek(dek: Buffer, kekId: string, kek: Buffer): string {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGO, kek, iv);
  const ct = Buffer.concat([cipher.update(dek), cipher.final()]);
  const tag = cipher.getAuthTag();
  // env:<ver>:<kekId>:<dekIvHex>:<dekTagHex>:<wrappedDekHex>
  return ["env", WRAP_VERSION, kekId, iv.toString("hex"), tag.toString("hex"), ct.toString("hex")].join(":");
}

interface ParsedWrap { version: string; kekId: string; iv: Buffer; tag: Buffer; wrapped: Buffer; }
function parseWrappedKey(s: string): ParsedWrap {
  const parts = (s || "").split(":");
  if (parts.length !== 6 || parts[0] !== "env") {
    throw new Error("cold-tier wrapped key is malformed (expected env:<ver>:<kekId>:<iv>:<tag>:<wrapped>)");
  }
  const [, version, kekId, ivHex, tagHex, wrappedHex] = parts;
  return { version, kekId, iv: Buffer.from(ivHex, "hex"), tag: Buffer.from(tagHex, "hex"), wrapped: Buffer.from(wrappedHex, "hex") };
}

/**
 * Unwrap a DEK. The KEK named in the wrapped-key string is tried first; if it is
 * not in the keyring under that id (or fails), every other key in the ring is
 * tried — the primary, then each EXSIEM_COLD_MASTER_KEY_RING entry.
 *
 * The id stored with an object is whatever the writer's primary id was at the
 * time: EXSIEM_COLD_MASTER_KEY_ID, or, when that was unset, an auto-generated
 * fingerprint (`kek-<sha256 prefix>`). An operator rotating keys files the old
 * key in the ring under a name of their choosing — and looking up ONLY by the
 * stored id made every object written under the old key unreadable unless that
 * name happened to equal the fingerprint, which nothing told them. AES-GCM
 * authenticates the unwrap, so a wrong key fails its tag check cleanly and can
 * never yield a wrong DEK; trying each ring key is safe.
 */
function unwrapDek(wrappedKey: string): Buffer {
  const keyring = getColdKeyring();
  if (!keyring) throw new Error("cold-tier envelope decrypt requested but no master key is configured");
  const w = parseWrappedKey(wrappedKey);
  if (w.version !== WRAP_VERSION) throw new Error(`unsupported cold-tier wrap version: ${w.version}`);
  if (!Buffer.isBuffer(w.tag) || w.tag.length !== 16) throw new Error(`invalid wrapped-DEK tag length: ${w.tag?.length ?? "none"}`);
  const named = keyring.keys.get(w.kekId);
  const candidates: Buffer[] = [];
  if (named) candidates.push(named);
  const primary = keyring.keys.get(keyring.primaryId);
  if (primary && primary !== named) candidates.push(primary);
  for (const k of Array.from(keyring.keys.values())) if (!candidates.includes(k)) candidates.push(k);
  for (const kek of candidates) {
    try {
      const decipher = crypto.createDecipheriv(ALGO, kek, w.iv, { authTagLength: 16 });
      decipher.setAuthTag(w.tag);
      const dek = Buffer.concat([decipher.update(w.wrapped), decipher.final()]);
      if (dek.length !== 32) throw new Error(`unwrapped cold-tier DEK is not 32 bytes (got ${dek.length})`);
      return dek;
    } catch { /* wrong key: GCM tag check failed — try the next one */ }
  }
  throw new Error(named
    ? `cold-tier KEK '${w.kekId}' is in the keyring but could not unwrap this object's key (nor could any other key in it) — the wrapped key or the key filed under that id is wrong`
    : `cold-tier KEK '${w.kekId}' not in the keyring, and none of the ${keyring.keys.size} key(s) in it could unwrap this object's key — ` +
      `add the key it was written with to EXSIEM_COLD_MASTER_KEY_RING (under any name) to read it`,
  );
}

export interface EnvelopeResult extends EncryptedResult {
  /** Serialized wrapped DEK metadata; persist in log_object_references.encryption_key_id. */
  wrappedKey: string;
}

/**
 * Envelope-encrypt a blob: random per-file DEK encrypts the blob (AAD-bound), the DEK is
 * wrapped by the primary KEK. Blob IV/tag are returned like encryptColdBlob; the wrapped
 * DEK goes in `wrappedKey`. Throws if no master key is configured.
 */
export function encryptColdBlobEnvelope(plaintext: Buffer, aad?: string): EnvelopeResult {
  const keyring = getColdKeyring();
  if (!keyring) throw new Error("cold-tier encryption requested but EXSIEM_COLD_MASTER_KEY is not configured");
  const kek = keyring.keys.get(keyring.primaryId)!;

  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGO, dek, iv);
  if (aad) cipher.setAAD(Buffer.from(aad, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const wrappedKey = wrapDek(dek, keyring.primaryId, kek);
  return { ciphertext, iv, authTag, algorithm: ALGO_ENV, wrappedKey };
}

/** Decrypt an envelope-encrypted blob. Throws on auth-tag mismatch, unknown KEK, or bad AAD. */
export function decryptColdBlobEnvelope(
  ciphertext: Buffer,
  iv: Buffer,
  authTag: Buffer,
  wrappedKey: string,
  aad?: string,
): Buffer {
  if (!Buffer.isBuffer(authTag) || authTag.length !== 16) {
    throw new Error(`invalid cold-tier GCM auth tag length: ${authTag?.length ?? "none"} (expected 16)`);
  }
  const dek = unwrapDek(wrappedKey);
  const decipher = crypto.createDecipheriv(ALGO, dek, iv, { authTagLength: 16 });
  decipher.setAuthTag(authTag);
  if (aad) decipher.setAAD(Buffer.from(aad, "utf8"));
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/**
 * Unified reader: route to envelope or direct decryption on the persisted algorithm
 * marker. `wrappedKey` is required only for envelope blobs (the encryption_key_id
 * column). Legacy/direct blobs ignore it.
 */
export function decryptColdBlobAuto(
  ciphertext: Buffer,
  iv: Buffer,
  authTag: Buffer,
  algorithm: string,
  wrappedKey: string | null | undefined,
  aad?: string,
): Buffer {
  if (algorithm === ALGO_ENV) {
    if (!wrappedKey) throw new Error("envelope-encrypted cold blob is missing its wrapped key (encryption_key_id)");
    return decryptColdBlobEnvelope(ciphertext, iv, authTag, wrappedKey, aad);
  }
  return decryptColdBlob(ciphertext, iv, authTag, algorithm, aad);
}

/**
 * Re-wrap a DEK to the CURRENT primary KEK without touching the (multi-GB) blob — the
 * point of envelope encryption. Unwraps with whichever retired KEK wrapped it, re-wraps
 * with the primary. Returns the new wrapped-key string, or the SAME string when the DEK
 * is already wrapped by the primary (no-op). Used by a KEK-rotation maintenance pass.
 */
export function rewrapColdKey(wrappedKey: string): string {
  const keyring = getColdKeyring();
  if (!keyring) throw new Error("cold-tier rewrap requested but no master key is configured");
  const w = parseWrappedKey(wrappedKey);
  if (w.kekId === keyring.primaryId) return wrappedKey; // already current
  const dek = unwrapDek(wrappedKey);
  const kek = keyring.keys.get(keyring.primaryId)!;
  try {
    return wrapDek(dek, keyring.primaryId, kek);
  } finally {
    dek.fill(0); // best-effort wipe of the transient DEK copy
  }
}

/** The current primary KEK id (for telemetry / rotation reporting). Null if unconfigured. */
export function coldPrimaryKeyId(): string | null {
  return getColdKeyring()?.primaryId ?? null;
}

/** Test/rotation seam: drop cached key material so a changed env is re-read. */
export function _resetColdKeyCaches(): void {
  _masterKeyCached = null;
  _keyringCached = null;
  _masterKeyMissingLogged = false;
}
