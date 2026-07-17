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
 * KMS / Secrets Manager and rotate periodically. The schema's
 * encryptionKeyId column is reserved for the future envelope-encryption
 * upgrade (per-file DEK wrapped with the master key) which lets us
 * rotate without re-encrypting historical data.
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
 */
import * as crypto from "node:crypto";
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
      raw = require("node:fs").readFileSync(process.env.EXSIEM_COLD_MASTER_KEY_FILE, "utf-8").trim();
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
  const decipher = crypto.createDecipheriv(ALGO, key, iv);
  decipher.setAuthTag(authTag);
  // AAD-marked blobs (new) must be decrypted with the same tenant/object AAD;
  // legacy ALGO blobs predate AAD and decrypt without it (backward compatible).
  if (algorithm === ALGO_AAD) {
    if (!aad) throw new Error("cold-tier blob requires AAD context but none was supplied");
    decipher.setAAD(Buffer.from(aad, "utf8"));
  }
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/**
 * True iff a master key is configured. Callers use this to decide
 * between encrypting and rejecting at write time.
 */
export function coldEncryptionAvailable(): boolean {
  return getColdMasterKey() !== null;
}
