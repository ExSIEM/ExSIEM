import crypto from "crypto";
import { createChildLogger } from "./logger";
const storageLog = createChildLogger("storage");
import fs from "fs/promises";
import path from "path";
import zlib from "zlib";
import { promisify } from "util";
import { Storage as GCSStorage } from "@google-cloud/storage";
import { decryptField, isEncrypted } from "./security";
import { guardedFetch } from "./lib/ssrfGuard";
import { coldStorageRoot, usableLocalBucketDir } from "./lib/localStoragePath";

const gzipAsync = promisify(zlib.gzip);
const gunzipAsync = promisify(zlib.gunzip);
import type { 
  LogStorageConfig, 
  LogStorageBucket,
  LogEncryptionKey,
  LogObjectReference,
  SecurityLog,
  InsertLogEncryptionKey,
  InsertLogObjectReference
} from "@shared/schema";
import { DatabaseStorage } from "./storage";

type StorageTier = "hot" | "warm" | "cold" | "frozen";
type BucketRole = "hot" | "warm" | "cold" | "frozen" | "ingest" | "export" | "general";

interface EncryptedData {
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

interface LogBatch {
  logs: SecurityLog[];
  tenantId: string;
  partitionDate: Date;
  severity?: string;
}

interface StorageWriteResult {
  objectKey: string;
  fileSizeBytes: number;
  rowCount: number;
  encryptionKeyId: string;
  minTimestamp: Date;
  maxTimestamp: Date;
  bucketId?: string;
}

// Per-object byte ceiling for remote (S3/GCS/MinIO) object reads. Remote
// objects are buffered fully before decode, so without a cap a single
// malformed/oversized/compromised object could OOM the process — a
// tenant-triggerable availability issue. Checked against the backend's OWN
// size metadata (GCS file metadata, S3 Content-Length) BEFORE buffering, and
// re-enforced on actual streamed bytes for S3 responses that omit or lie
// about Content-Length. Keep in lockstep with coldTierQuery's pre-download
// check against the ref row's recorded size.
const REMOTE_MAX_OBJECT_BYTES = (() => {
  const n = parseInt(process.env.COLD_REMOTE_MAX_OBJECT_BYTES ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : 268_435_456; // 256 MB
})();

/**
 * Buffer an HTTP response body while enforcing REMOTE_MAX_OBJECT_BYTES.
 * The declared Content-Length is checked first so an honestly-huge object is
 * rejected before a single body byte is read; the streamed count catches a
 * chunked/absent/lying Content-Length. Throwing here surfaces through the
 * caller's existing remote-read failure path (remoteFilesFailed + warning).
 */
async function bufferResponseCapped(response: Response, objectKey: string): Promise<Buffer> {
  const declared = Number(response.headers.get("content-length") ?? NaN);
  if (Number.isFinite(declared) && declared > REMOTE_MAX_OBJECT_BYTES) {
    try { await response.body?.cancel(); } catch {}
    throw new Error(`remote object ${objectKey} is ${declared} bytes — exceeds COLD_REMOTE_MAX_OBJECT_BYTES (${REMOTE_MAX_OBJECT_BYTES}); refusing to buffer`);
  }
  if (!response.body) return Buffer.from(await response.arrayBuffer());
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > REMOTE_MAX_OBJECT_BYTES) {
      try { await reader.cancel(); } catch {}
      throw new Error(`remote object ${objectKey} exceeded COLD_REMOTE_MAX_OBJECT_BYTES (${REMOTE_MAX_OBJECT_BYTES}) mid-download — aborted`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

export class LogStorageService {
  private storage: DatabaseStorage;
  private gcsClient?: GCSStorage;
  // A blank local directory means the cold-storage root — as in the tiering
  // engine. It was /tmp/exsiem-logs, a directory every local account can write.
  private get localBasePath(): string { return coldStorageRoot(); }

  constructor(storage: DatabaseStorage) {
    this.storage = storage;
    this.initializeGCS();
  }

  private initializeGCS() {
    try {
      if (process.env.GOOGLE_APPLICATION_CREDENTIALS || process.env.GCS_PROJECT_ID) {
        this.gcsClient = new GCSStorage({
          projectId: process.env.GCS_PROJECT_ID,
        });
      }
    } catch (error) {
      storageLog.info("GCS client not initialized - local storage only");
    }
  }

  async getBucketForTier(tenantId: string, tier: StorageTier): Promise<LogStorageBucket | null> {
    const buckets = await (this.storage as any).getLogStorageBuckets(tenantId);
    if (buckets.length === 0) return null;

    const tierToRole: Record<StorageTier, BucketRole> = {
      hot: "hot",
      warm: "warm",
      cold: "cold",
      frozen: "frozen"
    };
    const role = tierToRole[tier];

    const primaryBucket = buckets.find((b: LogStorageBucket) => b.role === role && b.isPrimary);
    if (primaryBucket) return primaryBucket;

    const roleBucket = buckets.find((b: LogStorageBucket) => b.role === role);
    if (roleBucket) return roleBucket;

    const generalBucket = buckets.find((b: LogStorageBucket) => b.role === "general" && b.isPrimary);
    if (generalBucket) return generalBucket;

    const anyGeneral = buckets.find((b: LogStorageBucket) => b.role === "general");
    if (anyGeneral) return anyGeneral;

    return buckets[0];
  }

  async getPrimaryBucket(tenantId: string, role?: BucketRole): Promise<LogStorageBucket | null> {
    const buckets = await (this.storage as any).getLogStorageBuckets(tenantId);
    if (buckets.length === 0) return null;

    if (role) {
      const primaryForRole = buckets.find((b: LogStorageBucket) => b.role === role && b.isPrimary);
      if (primaryForRole) return primaryForRole;
      
      const anyForRole = buckets.find((b: LogStorageBucket) => b.role === role);
      if (anyForRole) return anyForRole;
    }

    const anyPrimary = buckets.find((b: LogStorageBucket) => b.isPrimary);
    if (anyPrimary) return anyPrimary;

    return buckets[0];
  }

  // Bucket credentials are stored encrypted at rest (encryptField on create/update);
  // every reader must decrypt before use. This was missing entirely — the ciphertext
  // was fed straight into JSON.parse (GCS) and AWS SigV4 signing (S3/MinIO), so all
  // remote cold-tier I/O failed (GCS parse throw, S3 SignatureDoesNotMatch). Guarded by
  // isEncrypted so legacy plaintext / env-var creds pass through unchanged.
  private dec(v?: string | null): string | undefined {
    if (!v) return undefined;
    return isEncrypted(v) ? decryptField(v) : v;
  }

  private getGCSClientForBucket(bucket: LogStorageBucket): GCSStorage {
    if (bucket.gcpServiceAccountKey) {
      try {
        const credentials = JSON.parse(this.dec(bucket.gcpServiceAccountKey)!);
        return new GCSStorage({ credentials });
      } catch (error) {
        storageLog.error("Failed to parse bucket GCP credentials, falling back to default client");
      }
    }
    
    if (this.gcsClient) return this.gcsClient;
    throw new Error("No GCS client available for bucket");
  }

  private getMasterEncryptionKey(): string {
    const masterKey = process.env.LOG_ENCRYPTION_MASTER_KEY || process.env.ORI_ENCRYPTION_KEY;
    if (!masterKey || masterKey.length < 32) {
      throw new Error(
        "LOG_ENCRYPTION_MASTER_KEY or ORI_ENCRYPTION_KEY environment variable must be set with at least 32 characters. " +
        "Generate with: openssl rand -hex 32"
      );
    }
    return masterKey;
  }

  private encrypt(data: Buffer, key: Buffer): EncryptedData {
    const salt = crypto.randomBytes(16);
    const derivedKey = crypto.scryptSync(key, salt, 32);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", derivedKey, iv);

    const encrypted = Buffer.concat([
      cipher.update(data),
      cipher.final()
    ]);
    const authTag = cipher.getAuthTag();

    return {
      salt: salt.toString("hex"),
      iv: iv.toString("hex"),
      authTag: authTag.toString("hex"),
      ciphertext: encrypted.toString("base64")
    };
  }

  private decrypt(encryptedData: EncryptedData, key: Buffer): Buffer {
    const salt = Buffer.from(encryptedData.salt, "hex");
    const iv = Buffer.from(encryptedData.iv, "hex");
    const authTag = Buffer.from(encryptedData.authTag, "hex");
    const ciphertext = Buffer.from(encryptedData.ciphertext, "base64");
    // The tag is stored as its own field, so a record edit could shorten it
    // independently of the ciphertext; require the full 128-bit tag and tell
    // the decipher so (Node otherwise accepts 4–16 bytes at setAuthTag()).
    if (salt.length !== 16 || iv.length !== 12 || authTag.length !== 16) {
      throw new Error(`malformed encrypted key record (salt ${salt.length}B, iv ${iv.length}B, tag ${authTag.length}B)`);
    }

    const derivedKey = crypto.scryptSync(key, salt, 32);
    const decipher = crypto.createDecipheriv("aes-256-gcm", derivedKey, iv, { authTagLength: 16 });
    decipher.setAuthTag(authTag);

    return Buffer.concat([
      decipher.update(ciphertext),
      decipher.final()
    ]);
  }

  async generateDataEncryptionKey(tenantId: string): Promise<LogEncryptionKey> {
    const dek = crypto.randomBytes(32);
    const keyId = `dek-${tenantId}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
    
    const masterKey = Buffer.from(this.getMasterEncryptionKey(), "utf8");
    const encryptedDek = this.encrypt(dek, masterKey);
    
    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 90);

    const keyRecord: InsertLogEncryptionKey = {
      tenantId,
      keyId,
      encryptedKey: JSON.stringify(encryptedDek),
      keyAlgorithm: "aes-256-gcm",
      status: "active",
      version: 1,
      expiresAt,
    };

    return await (this.storage as any).createLogEncryptionKey(keyRecord);
  }

  async getActiveEncryptionKey(tenantId: string): Promise<LogEncryptionKey | null> {
    const keys = await (this.storage as any).getLogEncryptionKeys(tenantId);
    const activeKey = keys.find((k: any) => k.status === "active");
    
    if (!activeKey) {
      return await this.generateDataEncryptionKey(tenantId);
    }
    
    if (activeKey.expiresAt && new Date(activeKey.expiresAt) < new Date()) {
      return await this.rotateEncryptionKey(tenantId, activeKey.keyId);
    }
    
    return activeKey;
  }

  async rotateEncryptionKey(tenantId: string, oldKeyId: string): Promise<LogEncryptionKey> {
    await (this.storage as any).updateLogEncryptionKeyStatus(oldKeyId, "retired");
    
    const newKey = await this.generateDataEncryptionKey(tenantId);
    
    await (this.storage as any).updateLogEncryptionKeyRotation(newKey.keyId, oldKeyId);
    
    return newKey;
  }

  private decryptDek(encryptedKey: string): Buffer {
    const masterKey = Buffer.from(this.getMasterEncryptionKey(), "utf8");
    let encryptedData: EncryptedData;
    try {
      encryptedData = JSON.parse(encryptedKey);
    } catch {
      throw new Error("Corrupted encryption key data: invalid JSON");
    }
    return this.decrypt(encryptedData, masterKey);
  }

  async encryptLogData(data: Buffer, tenantId: string): Promise<{ encrypted: Buffer; keyId: string }> {
    const key = await this.getActiveEncryptionKey(tenantId);
    if (!key) {
      throw new Error("No encryption key available for tenant");
    }

    const dek = this.decryptDek(key.encryptedKey);
    const encrypted = this.encrypt(data, dek);
    
    const header = Buffer.from(JSON.stringify({
      version: 1,
      keyId: key.keyId,
      algorithm: "aes-256-gcm",
      ...encrypted
    }));
    
    const headerLength = Buffer.alloc(4);
    headerLength.writeUInt32BE(header.length);
    
    return {
      encrypted: Buffer.concat([headerLength, header]),
      keyId: key.keyId
    };
  }

  async decryptLogData(encryptedData: Buffer, tenantId: string): Promise<Buffer> {
    const headerLength = encryptedData.readUInt32BE(0);
    let header: any;
    try {
      header = JSON.parse(encryptedData.subarray(4, 4 + headerLength).toString());
    } catch {
      throw new Error("Corrupted log data: invalid encryption header");
    }
    
    const key = await (this.storage as any).getLogEncryptionKeyById(header.keyId);
    if (!key) {
      throw new Error(`Encryption key not found`);
    }
    if (key.tenantId !== tenantId) {
      throw new Error(`Encryption key access denied`);
    }

    const dek = this.decryptDek(key.encryptedKey);
    
    return this.decrypt({
      salt: header.salt,
      iv: header.iv,
      authTag: header.authTag,
      ciphertext: header.ciphertext
    }, dek);
  }

  // Clamp a stored compression level (schema: 1-9) to zlib's valid gzip range.
  // Anything unset/out-of-range falls back to zlib's default-equivalent 6.
  static clampCompressionLevel(level: unknown): number {
    const n = Number(level);
    return Number.isFinite(n) && n >= 1 && n <= 9 ? Math.floor(n) : 6;
  }

  private async compressData(data: Buffer, format: string, level?: number | null): Promise<Buffer> {
    switch (format) {
      case "gzip":
      case "zstd": // Using gzip as fallback since zstd requires native bindings
        // The configured compressionLevel used to be accepted, stored, and then
        // ignored — this hardcoded { level: 6 } regardless of what the operator
        // set in Storage Settings. Honor it now.
        return await gzipAsync(data, { level: LogStorageService.clampCompressionLevel(level) });
      case "lz4":
        // LZ4 would require native bindings, fallback to gzip
        return await gzipAsync(data, { level: 1 }); // Fast compression
      case "none":
      default:
        return data;
    }
  }

  private async decompressData(data: Buffer, format: string): Promise<Buffer> {
    switch (format) {
      case "gzip":
      case "zstd": // Using gzip as fallback
      case "lz4":
        return await gunzipAsync(data);
      case "none":
      default:
        return data;
    }
  }

  private serializeToNDJSON(logs: SecurityLog[]): Buffer {
    const lines = logs.map(log => JSON.stringify(log)).join("\n");
    return Buffer.from(lines, "utf8");
  }

  private deserializeFromNDJSON(data: Buffer): SecurityLog[] {
    const lines = data.toString("utf8").split("\n").filter(l => l.trim());
    const results: SecurityLog[] = [];
    for (const line of lines) {
      try {
        results.push(JSON.parse(line));
      } catch {
        // Skip corrupted lines rather than crashing the whole batch
      }
    }
    return results;
  }

  private generateObjectKey(
    tenantId: string,
    partitionDate: Date,
    severity?: string,
    format: string = "ndjson"
  ): string {
    const year = partitionDate.getFullYear();
    const month = String(partitionDate.getMonth() + 1).padStart(2, "0");
    const day = String(partitionDate.getDate()).padStart(2, "0");
    const timestamp = Date.now();
    const random = crypto.randomBytes(4).toString("hex");
    
    const severityPath = severity ? `/${severity}` : "";
    return `logs/${tenantId}/${year}/${month}/${day}${severityPath}/${timestamp}-${random}.${format}.enc`;
  }

  async writeLogBatch(batch: LogBatch, config: LogStorageConfig): Promise<StorageWriteResult> {
    const { logs, tenantId, partitionDate, severity } = batch;
    
    if (logs.length === 0) {
      throw new Error("Cannot write empty log batch");
    }

    const format = config.storageFormat || "ndjson";
    let data: Buffer;
    
    switch (format) {
      case "parquet":
        data = this.serializeToNDJSON(logs);
        break;
      case "ndjson":
      default:
        data = this.serializeToNDJSON(logs);
        break;
    }

    const compressionFormat = config.compressionEnabled ? "gzip" : "none";
    const compressedData = await this.compressData(data, compressionFormat, (config as any).compressionLevel);

    let finalData: Buffer;
    let encryptionKeyId = "";
    
    if (config.encryptionEnabled && config.clientSideEncryption) {
      const encrypted = await this.encryptLogData(compressedData, tenantId);
      finalData = encrypted.encrypted;
      encryptionKeyId = encrypted.keyId;
    } else {
      finalData = compressedData;
    }

    const objectKey = this.generateObjectKey(tenantId, partitionDate, severity, format);
    
    await this.writeToStorage(config, objectKey, finalData);

    // Single-pass min/max — `Math.min(...arr)` and `Math.max(...arr)` blow
    // up the stack once `arr` is in the ~100 k range (varies by engine), and
    // a cold-tier transition can absolutely batch that many logs. The prior
    // implementation also iterated 3× (new Date map, then getTime spread × 2);
    // this version does it in one pass.
    let _minMs = Infinity, _maxMs = -Infinity;
    for (const l of logs) {
      const ms = new Date(l.timestamp).getTime();
      if (ms < _minMs) _minMs = ms;
      if (ms > _maxMs) _maxMs = ms;
    }
    const minTimestamp = new Date(_minMs === Infinity ? Date.now() : _minMs);
    const maxTimestamp = new Date(_maxMs === -Infinity ? Date.now() : _maxMs);

    return {
      objectKey,
      fileSizeBytes: finalData.length,
      rowCount: logs.length,
      encryptionKeyId,
      minTimestamp,
      maxTimestamp
    };
  }

  private async writeToStorage(config: LogStorageConfig, objectKey: string, data: Buffer): Promise<void> {
    const backend = config.storageBackend || "local";
    
    switch (backend) {
      case "gcs":
        await this.writeToGCS(config, objectKey, data);
        break;
      case "s3":
        await this.writeToS3(config, objectKey, data);
        break;
      case "local":
      default:
        await this.writeToLocal(config, objectKey, data);
        break;
    }
  }

  private async writeToLocal(config: LogStorageConfig, objectKey: string, data: Buffer): Promise<void> {
    const basePath = await usableLocalBucketDir(config, this.localBasePath); // refused outside the tenant's storage area
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) {
      throw new Error("Path traversal detected in objectKey");
    }
    await fs.mkdir(path.dirname(fullPath), { recursive: true, mode: 0o700 });
    await fs.writeFile(fullPath, data, { mode: 0o600 });
  }

  private async writeToGCS(config: LogStorageConfig, objectKey: string, data: Buffer): Promise<void> {
    if (!this.gcsClient) {
      throw new Error("GCS client not initialized");
    }
    
    const bucketName = config.bucketName;
    if (!bucketName) {
      throw new Error("GCS bucket name not configured");
    }

    const bucket = this.gcsClient.bucket(bucketName);
    const file = bucket.file(objectKey);
    
    await file.save(data, {
      resumable: false,
      metadata: {
        contentType: "application/octet-stream",
        metadata: {
          encrypted: "true",
          format: config.storageFormat || "ndjson"
        }
      }
    });
  }

  private async writeToS3(config: LogStorageConfig, objectKey: string, data: Buffer): Promise<void> {
    // Use environment-based AWS configuration (works with EC2 instance roles, ECS task roles, or explicit keys)
    const region = process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || "us-east-1";
    const bucket = config.bucketName;
    if (!bucket) throw new Error("S3 bucket name not configured");

    const accessKey = process.env.AWS_ACCESS_KEY_ID;
    const secretKey = process.env.AWS_SECRET_ACCESS_KEY;
    
    if (!accessKey || !secretKey) {
      throw new Error("AWS credentials not configured. Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or use an IAM role.");
    }

    // AWS Signature V4 — minimal implementation for PUT object
    const host = `${bucket}.s3.${region}.amazonaws.com`;
    const url = `https://${host}/${objectKey}`;
    const now = new Date();
    const dateStamp = now.toISOString().replace(/[-:]/g, "").split(".")[0] + "Z";
    const shortDate = dateStamp.substring(0, 8);

    const sha256 = (d: string | Buffer) => crypto.createHash("sha256").update(d).digest("hex");
    const hmac = (key: Buffer | string, data: string) => crypto.createHmac("sha256", key).update(data).digest();

    const payloadHash = sha256(data);
    const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${dateStamp}\n`;
    const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
    const canonicalRequest = `PUT\n/${objectKey}\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
    const credentialScope = `${shortDate}/${region}/s3/aws4_request`;
    const stringToSign = `AWS4-HMAC-SHA256\n${dateStamp}\n${credentialScope}\n${sha256(canonicalRequest)}`;

    const kDate = hmac(`AWS4${secretKey}`, shortDate);
    const kRegion = hmac(kDate, region);
    const kService = hmac(kRegion, "s3");
    const kSigning = hmac(kService, "aws4_request");
    const signature = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");

    const authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const response = await guardedFetch(url, {
      method: "PUT",
      headers: {
        "Host": host,
        "x-amz-content-sha256": payloadHash,
        "x-amz-date": dateStamp,
        "Authorization": authorization,
        "Content-Type": "application/octet-stream",
        "Content-Length": String(data.length),
      },
      // A Buffer is a valid request body; the cast only tells TypeScript 5.9 its
      // backing store is an ArrayBuffer, never a SharedArrayBuffer.
      body: data as Uint8Array<ArrayBuffer>,
    }, { allowPrivateExceptMetadata: true }); // SSRF-guarded (metadata-blocked, private-permitted)

    if (!response.ok) {
      const body = await response.text();
      throw new Error(`S3 PUT failed: ${response.status} ${body.substring(0, 200)}`);
    }
  }

  async writeLogBatchToBucket(
    batch: LogBatch, 
    config: LogStorageConfig, 
    bucket: LogStorageBucket
  ): Promise<StorageWriteResult> {
    const { logs, tenantId, partitionDate, severity } = batch;
    
    if (logs.length === 0) {
      throw new Error("Cannot write empty log batch");
    }

    const format = config.storageFormat || "ndjson";
    let data: Buffer;
    
    switch (format) {
      case "parquet":
        data = this.serializeToNDJSON(logs);
        break;
      case "ndjson":
      default:
        data = this.serializeToNDJSON(logs);
        break;
    }

    const compressionEnabled = bucket.compressionEnabled ?? config.compressionEnabled;
    const encryptionEnabled = bucket.encryptionEnabled ?? config.encryptionEnabled;
    
    const compressionFormat = compressionEnabled ? "gzip" : "none";
    const compressedData = await this.compressData(data, compressionFormat, (config as any).compressionLevel);

    let finalData: Buffer;
    let encryptionKeyId = "";
    
    if (encryptionEnabled && config.clientSideEncryption) {
      const encrypted = await this.encryptLogData(compressedData, tenantId);
      finalData = encrypted.encrypted;
      encryptionKeyId = encrypted.keyId;
    } else {
      finalData = compressedData;
    }

    const objectKey = this.generateObjectKey(tenantId, partitionDate, severity, format);
    
    await this.writeToBucket(bucket, objectKey, finalData, config);

    // Single-pass min/max — `Math.min(...arr)` and `Math.max(...arr)` blow
    // up the stack once `arr` is in the ~100 k range (varies by engine), and
    // a cold-tier transition can absolutely batch that many logs. The prior
    // implementation also iterated 3× (new Date map, then getTime spread × 2);
    // this version does it in one pass.
    let _minMs = Infinity, _maxMs = -Infinity;
    for (const l of logs) {
      const ms = new Date(l.timestamp).getTime();
      if (ms < _minMs) _minMs = ms;
      if (ms > _maxMs) _maxMs = ms;
    }
    const minTimestamp = new Date(_minMs === Infinity ? Date.now() : _minMs);
    const maxTimestamp = new Date(_maxMs === -Infinity ? Date.now() : _maxMs);

    return {
      objectKey,
      fileSizeBytes: finalData.length,
      rowCount: logs.length,
      encryptionKeyId,
      minTimestamp,
      maxTimestamp,
      bucketId: bucket.id
    };
  }

  /** Public surface for storageTieringEngine to write pre-serialized blobs */
  async putRawObject(bucket: LogStorageBucket, objectKey: string, data: Buffer): Promise<void> {
    if (!objectKey || objectKey.includes("..") || objectKey.startsWith("/")) {
      throw new Error("Invalid objectKey");
    }
    return this.writeToBucket(bucket, objectKey, data);
  }

  /** Read an object's raw bytes from ANY backend (local/gcs/s3/minio). The
   *  symmetric partner of putRawObject; used by the tiering engine for remote
   *  cold/frozen reads (which previously threw "not implemented"). */
  async getRawObject(bucket: LogStorageBucket, objectKey: string): Promise<Buffer> {
    if (!objectKey || objectKey.includes("..") || objectKey.startsWith("/")) {
      throw new Error("Invalid objectKey");
    }
    return this.readFromBucket(bucket, objectKey);
  }

  /** Delete an object's raw bytes from ANY backend (local/gcs/s3/minio). The
   *  symmetric partner of putRawObject; used by the tiering engine's frozen purge
   *  so remote-stored tenant data is PHYSICALLY erased at retention expiry (a
   *  GDPR/PCI right-to-erasure requirement), not merely dereferenced. Idempotent:
   *  an already-absent object resolves successfully rather than throwing, so a
   *  half-completed prior purge can be retried to completion. */
  async deleteRawObject(bucket: LogStorageBucket, objectKey: string): Promise<void> {
    if (!objectKey || objectKey.includes("..") || objectKey.startsWith("/")) {
      throw new Error("Invalid objectKey");
    }
    return this.deleteFromBucket(bucket, objectKey);
  }

  private async deleteFromBucket(bucket: LogStorageBucket, objectKey: string): Promise<void> {
    const backend = bucket.storageBackend || "local";
    switch (backend) {
      case "gcs":
        return await this.deleteFromGCSBucket(bucket, objectKey);
      case "s3":
        return await this.deleteFromS3Bucket(bucket, objectKey);
      case "minio":
        return await this.deleteFromMinioBucket(bucket, objectKey);
      case "local":
      default:
        return await this.deleteFromLocalBucket(bucket, objectKey);
    }
  }

  private async deleteFromLocalBucket(bucket: LogStorageBucket, objectKey: string): Promise<void> {
    const basePath = await usableLocalBucketDir(bucket, this.localBasePath); // refused outside the tenant's storage area
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) {
      throw new Error("Path traversal detected in objectKey");
    }
    try {
      await fs.unlink(fullPath);
    } catch (e: any) {
      if (e?.code !== "ENOENT") throw e; // already gone → success (idempotent)
    }
  }

  private async deleteFromGCSBucket(bucket: LogStorageBucket, objectKey: string): Promise<void> {
    const gcsClient = this.getGCSClientForBucket(bucket);
    const bucketName = bucket.bucketName;
    if (!bucketName) throw new Error("GCS bucket name not configured");
    try {
      await gcsClient.bucket(bucketName).file(objectKey).delete();
    } catch (e: any) {
      if (e?.code === 404 || e?.code === "404") return; // already gone → success
      throw e;
    }
  }

  private async deleteFromS3Bucket(bucket: LogStorageBucket, objectKey: string): Promise<void> {
    // S3 DELETE with AWS Sig V4 — mirrors writeToS3Bucket's signing. S3 returns
    // 204 whether or not the key existed, so delete is naturally idempotent.
    const region = bucket.bucketRegion || process.env.AWS_REGION || "us-east-1";
    const bucketName = bucket.bucketName || bucket.name;
    // Decrypt at-rest creds; fall back to the minio* columns (MinIO buckets route
    // through this S3 signer but store their creds there), then to env.
    const accessKey = this.dec(bucket.awsAccessKeyId) || this.dec((bucket as any).minioAccessKey) || process.env.AWS_ACCESS_KEY_ID;
    const secretKey = this.dec(bucket.awsSecretAccessKey) || this.dec((bucket as any).minioSecretKey) || process.env.AWS_SECRET_ACCESS_KEY;
    const endpoint = bucket.customEndpoint;

    if (!accessKey || !secretKey) {
      throw new Error("S3 credentials not configured for this bucket");
    }

    const host = endpoint
      ? new URL(endpoint).host
      : `${bucketName}.s3.${region}.amazonaws.com`;
    const baseUrl = endpoint || `https://${host}`;
    // Path-style for custom endpoints (MinIO/S3-compatible): {endpoint}/{bucket}/{key}.
    // AWS virtual-host style carries the bucket in the host, so the path is just the key.
    // The old code omitted the bucket entirely on custom endpoints, so MinIO/S3-compat
    // stores got {endpoint}/{key} — the first key segment ("cold"/"frozen") was read as
    // the bucket, NoSuchBucket, and cold tiering to those stores was permanently broken.
    // The SigV4 canonical path below MUST equal the request path or the signature breaks.
    const canonicalPath = endpoint ? `/${bucketName}/${objectKey}` : `/${objectKey}`;
    const url = `${baseUrl}${canonicalPath}`;

    const sha256 = (d: string | Buffer) => crypto.createHash("sha256").update(d).digest("hex");
    const hmac = (key: Buffer | string, data: string) => crypto.createHmac("sha256", key).update(data).digest();

    const now = new Date();
    const dateStamp = now.toISOString().replace(/[-:]/g, "").split(".")[0] + "Z";
    const shortDate = dateStamp.substring(0, 8);
    const payloadHash = sha256(""); // empty body for DELETE

    const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${dateStamp}\n`;
    const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
    const canonicalRequest = `DELETE\n${canonicalPath}\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
    const credentialScope = `${shortDate}/${region}/s3/aws4_request`;
    const stringToSign = `AWS4-HMAC-SHA256\n${dateStamp}\n${credentialScope}\n${sha256(canonicalRequest)}`;

    const kDate = hmac(`AWS4${secretKey}`, shortDate);
    const kRegion = hmac(kDate, region);
    const kService = hmac(kRegion, "s3");
    const kSigning = hmac(kService, "aws4_request");
    const signature = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");

    const authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    // guardedFetch (not global fetch): pins the connection to the resolved IP and
    // blocks a rebind/redirect to the cloud metadata service, while still permitting
    // an operator-configured private/on-prem endpoint (MinIO/localhost).
    const response = await guardedFetch(url, {
      method: "DELETE",
      headers: {
        "Host": host,
        "x-amz-content-sha256": payloadHash,
        "x-amz-date": dateStamp,
        "Authorization": authorization,
      },
    }, { allowPrivateExceptMetadata: true });

    // 204 No Content is the success code; 404 (some S3-compatible stores) means
    // it's already gone — both are success for an idempotent erase.
    if (!response.ok && response.status !== 404) {
      const body = await response.text().catch(() => "");
      throw new Error(`S3 bucket delete failed: ${response.status} ${body.substring(0, 200)}`);
    }
  }

  private async deleteFromMinioBucket(bucket: LogStorageBucket, objectKey: string): Promise<void> {
    // MinIO is S3-compatible — reuse the S3 deleter with the MinIO endpoint.
    await this.deleteFromS3Bucket({
      ...bucket,
      customEndpoint: bucket.customEndpoint || process.env.MINIO_ENDPOINT || "http://localhost:9000",
    } as any, objectKey);
  }

  private async writeToBucket(
    bucket: LogStorageBucket,
    objectKey: string,
    data: Buffer,
    config?: LogStorageConfig
  ): Promise<void> {
    const backend = bucket.storageBackend || "local";
    
    switch (backend) {
      case "gcs":
        await this.writeToGCSBucket(bucket, objectKey, data, config);
        break;
      case "s3":
        await this.writeToS3Bucket(bucket, objectKey, data);
        break;
      case "minio":
        await this.writeToMinioBucket(bucket, objectKey, data);
        break;
      case "local":
      default:
        await this.writeToLocalBucket(bucket, objectKey, data);
        break;
    }
  }

  private async writeToLocalBucket(bucket: LogStorageBucket, objectKey: string, data: Buffer): Promise<void> {
    const basePath = await usableLocalBucketDir(bucket, this.localBasePath); // refused outside the tenant's storage area
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) {
      throw new Error("Path traversal detected in objectKey");
    }
    await fs.mkdir(path.dirname(fullPath), { recursive: true, mode: 0o700 });
    await fs.writeFile(fullPath, data, { mode: 0o600 });
  }

  private async writeToGCSBucket(
    bucket: LogStorageBucket, 
    objectKey: string, 
    data: Buffer,
    config?: LogStorageConfig
  ): Promise<void> {
    const gcsClient = this.getGCSClientForBucket(bucket);
    
    const bucketName = bucket.bucketName;
    if (!bucketName) {
      throw new Error("GCS bucket name not configured");
    }

    const gcsBucket = gcsClient.bucket(bucketName);
    const file = gcsBucket.file(objectKey);
    
    await file.save(data, {
      resumable: false,
      metadata: {
        contentType: "application/octet-stream",
        metadata: {
          encrypted: String(bucket.encryptionEnabled ?? true),
          format: config?.storageFormat || "ndjson",
          bucketId: bucket.id
        }
      }
    });
  }

  private async writeToS3Bucket(bucket: LogStorageBucket, objectKey: string, data: Buffer): Promise<void> {
    // S3 bucket write — uses the same AWS Sig V4 approach as writeToS3 above
    const region = bucket.bucketRegion || process.env.AWS_REGION || "us-east-1";
    const bucketName = bucket.bucketName || bucket.name;
    // Decrypt at-rest creds; fall back to the minio* columns (MinIO buckets route
    // through this S3 signer but store their creds there), then to env.
    const accessKey = this.dec(bucket.awsAccessKeyId) || this.dec((bucket as any).minioAccessKey) || process.env.AWS_ACCESS_KEY_ID;
    const secretKey = this.dec(bucket.awsSecretAccessKey) || this.dec((bucket as any).minioSecretKey) || process.env.AWS_SECRET_ACCESS_KEY;
    const endpoint = bucket.customEndpoint; // Custom endpoint for S3-compatible services

    if (!accessKey || !secretKey) {
      throw new Error("S3 credentials not configured for this bucket");
    }

    const host = endpoint
      ? new URL(endpoint).host
      : `${bucketName}.s3.${region}.amazonaws.com`;
    const baseUrl = endpoint || `https://${host}`;
    // Path-style for custom endpoints (MinIO/S3-compatible): {endpoint}/{bucket}/{key}.
    // AWS virtual-host style carries the bucket in the host, so the path is just the key.
    // The old code omitted the bucket entirely on custom endpoints, so MinIO/S3-compat
    // stores got {endpoint}/{key} — the first key segment ("cold"/"frozen") was read as
    // the bucket, NoSuchBucket, and cold tiering to those stores was permanently broken.
    // The SigV4 canonical path below MUST equal the request path or the signature breaks.
    const canonicalPath = endpoint ? `/${bucketName}/${objectKey}` : `/${objectKey}`;
    const url = `${baseUrl}${canonicalPath}`;

    const sha256 = (d: string | Buffer) => crypto.createHash("sha256").update(d).digest("hex");
    const hmac = (key: Buffer | string, data: string) => crypto.createHmac("sha256", key).update(data).digest();

    const now = new Date();
    const dateStamp = now.toISOString().replace(/[-:]/g, "").split(".")[0] + "Z";
    const shortDate = dateStamp.substring(0, 8);
    const payloadHash = sha256(data);

    const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${dateStamp}\n`;
    const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
    const canonicalRequest = `PUT\n${canonicalPath}\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
    const credentialScope = `${shortDate}/${region}/s3/aws4_request`;
    const stringToSign = `AWS4-HMAC-SHA256\n${dateStamp}\n${credentialScope}\n${sha256(canonicalRequest)}`;

    const kDate = hmac(`AWS4${secretKey}`, shortDate);
    const kRegion = hmac(kDate, region);
    const kService = hmac(kRegion, "s3");
    const kSigning = hmac(kService, "aws4_request");
    const signature = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");

    const authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const response = await guardedFetch(url, {
      method: "PUT",
      headers: {
        "Host": host,
        "x-amz-content-sha256": payloadHash,
        "x-amz-date": dateStamp,
        "Authorization": authorization,
        "Content-Type": "application/octet-stream",
      },
      // A Buffer is a valid request body; the cast only tells TypeScript 5.9 its
      // backing store is an ArrayBuffer, never a SharedArrayBuffer.
      body: data as Uint8Array<ArrayBuffer>,
    }, { allowPrivateExceptMetadata: true }); // SSRF-guarded (metadata-blocked, private-permitted)

    if (!response.ok) {
      const body = await response.text();
      throw new Error(`S3 bucket write failed: ${response.status} ${body.substring(0, 200)}`);
    }
  }

  private async writeToMinioBucket(bucket: LogStorageBucket, objectKey: string, data: Buffer): Promise<void> {
    // MinIO is S3-compatible — reuse the S3 writer with the MinIO endpoint
    await this.writeToS3Bucket({
      ...bucket,
      customEndpoint: bucket.customEndpoint || process.env.MINIO_ENDPOINT || "http://localhost:9000",
    } as any, objectKey, data);
  }

  async readLogObjectFromBucket(
    objectRef: LogObjectReference, 
    bucket: LogStorageBucket
  ): Promise<SecurityLog[]> {
    const data = await this.readFromBucket(bucket, objectRef.objectKey);
    
    let decryptedData: Buffer;
    if (objectRef.isEncrypted && objectRef.encryptionKeyId) {
      decryptedData = await this.decryptLogData(data, objectRef.tenantId);
    } else {
      decryptedData = data;
    }

    const decompressedData = await this.decompressData(
      decryptedData, 
      objectRef.compressionFormat || "none"
    );

    switch (objectRef.fileFormat) {
      case "parquet":
        return this.deserializeFromNDJSON(decompressedData);
      case "ndjson":
      default:
        return this.deserializeFromNDJSON(decompressedData);
    }
  }

  private async readFromBucket(bucket: LogStorageBucket, objectKey: string): Promise<Buffer> {
    const backend = bucket.storageBackend || "local";
    
    switch (backend) {
      case "gcs":
        return await this.readFromGCSBucket(bucket, objectKey);
      case "s3":
        return await this.readFromS3Bucket(bucket, objectKey);
      case "minio":
        return await this.readFromMinioBucket(bucket, objectKey);
      case "local":
      default:
        return await this.readFromLocalBucket(bucket, objectKey);
    }
  }

  private async readFromLocalBucket(bucket: LogStorageBucket, objectKey: string): Promise<Buffer> {
    const basePath = await usableLocalBucketDir(bucket, this.localBasePath); // refused outside the tenant's storage area
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) {
      throw new Error("Path traversal detected in objectKey");
    }
    return await fs.readFile(fullPath);
  }

  private async readFromGCSBucket(bucket: LogStorageBucket, objectKey: string): Promise<Buffer> {
    const gcsClient = this.getGCSClientForBucket(bucket);
    
    const bucketName = bucket.bucketName;
    if (!bucketName) {
      throw new Error("GCS bucket name not configured");
    }

    const gcsBucket = gcsClient.bucket(bucketName);
    const file = gcsBucket.file(objectKey);
    // Size ceiling BEFORE download: GCS reports the object's size in its
    // metadata, so an oversized object never gets buffered at all.
    const [meta] = await file.getMetadata();
    const declared = Number((meta as any)?.size ?? NaN);
    if (Number.isFinite(declared) && declared > REMOTE_MAX_OBJECT_BYTES) {
      throw new Error(`GCS object ${objectKey} is ${declared} bytes — exceeds COLD_REMOTE_MAX_OBJECT_BYTES (${REMOTE_MAX_OBJECT_BYTES}); refusing to buffer`);
    }
    const [data] = await file.download();
    return data;
  }

  private async readFromS3Bucket(bucket: LogStorageBucket, objectKey: string): Promise<Buffer> {
    const region = bucket.bucketRegion || process.env.AWS_REGION || "us-east-1";
    const bucketName = bucket.bucketName || bucket.name;
    // Decrypt at-rest creds; fall back to the minio* columns (MinIO buckets route
    // through this S3 signer but store their creds there), then to env.
    const accessKey = this.dec(bucket.awsAccessKeyId) || this.dec((bucket as any).minioAccessKey) || process.env.AWS_ACCESS_KEY_ID;
    const secretKey = this.dec(bucket.awsSecretAccessKey) || this.dec((bucket as any).minioSecretKey) || process.env.AWS_SECRET_ACCESS_KEY;
    const endpoint = bucket.customEndpoint;

    if (!accessKey || !secretKey) {
      throw new Error("S3 credentials not configured for this bucket");
    }

    const host = endpoint ? new URL(endpoint).host : `${bucketName}.s3.${region}.amazonaws.com`;
    const baseUrl = endpoint || `https://${host}`;
    // Path-style for custom endpoints (MinIO/S3-compatible): {endpoint}/{bucket}/{key}.
    // AWS virtual-host style carries the bucket in the host, so the path is just the key.
    // The old code omitted the bucket entirely on custom endpoints, so MinIO/S3-compat
    // stores got {endpoint}/{key} — the first key segment ("cold"/"frozen") was read as
    // the bucket, NoSuchBucket, and cold tiering to those stores was permanently broken.
    // The SigV4 canonical path below MUST equal the request path or the signature breaks.
    const canonicalPath = endpoint ? `/${bucketName}/${objectKey}` : `/${objectKey}`;
    const url = `${baseUrl}${canonicalPath}`;

    const sha256 = (d: string | Buffer) => crypto.createHash("sha256").update(d).digest("hex");
    const hmac = (key: Buffer | string, data: string) => crypto.createHmac("sha256", key).update(data).digest();

    const now = new Date();
    const dateStamp = now.toISOString().replace(/[-:]/g, "").split(".")[0] + "Z";
    const shortDate = dateStamp.substring(0, 8);
    const payloadHash = "UNSIGNED-PAYLOAD";

    const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${dateStamp}\n`;
    const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
    const canonicalRequest = `GET\n${canonicalPath}\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
    const credentialScope = `${shortDate}/${region}/s3/aws4_request`;
    const stringToSign = `AWS4-HMAC-SHA256\n${dateStamp}\n${credentialScope}\n${sha256(canonicalRequest)}`;

    const kDate = hmac(`AWS4${secretKey}`, shortDate);
    const kRegion = hmac(kDate, region);
    const kService = hmac(kRegion, "s3");
    const kSigning = hmac(kService, "aws4_request");
    const signature = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");
    const authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const response = await guardedFetch(url, {
      headers: { "Host": host, "x-amz-content-sha256": payloadHash, "x-amz-date": dateStamp, "Authorization": authorization },
    }, { allowPrivateExceptMetadata: true }); // SSRF-guarded (metadata-blocked, private-permitted)
    if (!response.ok) throw new Error(`S3 GET failed: ${response.status}`);
    // Byte-capped buffering (Content-Length precheck + streamed enforcement) —
    // an oversized object aborts instead of OOMing the search worker.
    return await bufferResponseCapped(response, objectKey);
  }

  private async readFromMinioBucket(bucket: LogStorageBucket, objectKey: string): Promise<Buffer> {
    return this.readFromS3Bucket({ ...bucket, customEndpoint: bucket.customEndpoint || process.env.MINIO_ENDPOINT || "http://localhost:9000" } as any, objectKey);
  }

  async readLogObject(objectRef: LogObjectReference, config: LogStorageConfig): Promise<SecurityLog[]> {
    const data = await this.readFromStorage(config, objectRef.objectKey);
    
    let decryptedData: Buffer;
    if (objectRef.isEncrypted && objectRef.encryptionKeyId) {
      decryptedData = await this.decryptLogData(data, objectRef.tenantId);
    } else {
      decryptedData = data;
    }

    const decompressedData = await this.decompressData(
      decryptedData, 
      objectRef.compressionFormat || "none"
    );

    switch (objectRef.fileFormat) {
      case "parquet":
        return this.deserializeFromNDJSON(decompressedData);
      case "ndjson":
      default:
        return this.deserializeFromNDJSON(decompressedData);
    }
  }

  private async readFromStorage(config: LogStorageConfig, objectKey: string): Promise<Buffer> {
    const backend = config.storageBackend || "local";
    
    switch (backend) {
      case "gcs":
        return await this.readFromGCS(config, objectKey);
      case "s3":
        return await this.readFromS3(config, objectKey);
      case "minio":
        // minio previously fell through to readFromLocal — an archived object on
        // MinIO could not be read back (restore/re-hydrate silently broke).
        return await this.readFromS3({
          ...config,
          customEndpoint: config.customEndpoint || process.env.MINIO_ENDPOINT || "http://localhost:9000",
        } as any, objectKey);
      case "local":
      default:
        return await this.readFromLocal(config, objectKey);
    }
  }

  private async readFromLocal(config: LogStorageConfig, objectKey: string): Promise<Buffer> {
    const basePath = await usableLocalBucketDir(config, this.localBasePath); // refused outside the tenant's storage area
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) {
      throw new Error("Path traversal detected in objectKey");
    }
    return await fs.readFile(fullPath);
  }

  private async readFromGCS(config: LogStorageConfig, objectKey: string): Promise<Buffer> {
    if (!this.gcsClient) {
      throw new Error("GCS client not initialized");
    }
    
    const bucketName = config.bucketName;
    if (!bucketName) {
      throw new Error("GCS bucket name not configured");
    }

    const bucket = this.gcsClient.bucket(bucketName);
    const file = bucket.file(objectKey);
    // Same pre-download size ceiling as readFromGCSBucket — this config-based
    // variant serves the same unbounded-buffering read path.
    const [meta] = await file.getMetadata();
    const declared = Number((meta as any)?.size ?? NaN);
    if (Number.isFinite(declared) && declared > REMOTE_MAX_OBJECT_BYTES) {
      throw new Error(`GCS object ${objectKey} is ${declared} bytes — exceeds COLD_REMOTE_MAX_OBJECT_BYTES (${REMOTE_MAX_OBJECT_BYTES}); refusing to buffer`);
    }
    const [data] = await file.download();
    return data;
  }

  private async readFromS3(config: LogStorageConfig, objectKey: string): Promise<Buffer> {
    return this.readFromS3Bucket({
      bucketName: config.bucketName,
      bucketRegion: config.bucketRegion,
      awsAccessKeyId: (config as any).awsAccessKeyId || process.env.AWS_ACCESS_KEY_ID,
      awsSecretAccessKey: (config as any).awsSecretAccessKey || process.env.AWS_SECRET_ACCESS_KEY,
      customEndpoint: config.customEndpoint,
    } as any, objectKey);
  }

  async createLogObjectReference(
    tenantId: string,
    writeResult: StorageWriteResult,
    config: LogStorageConfig,
    partitionDate: Date,
    severity?: string,
    bucket?: LogStorageBucket
  ): Promise<LogObjectReference> {
    const objectRef: InsertLogObjectReference = {
      tenantId,
      objectKey: writeResult.objectKey,
      storageBackend: bucket?.storageBackend || config.storageBackend || "local",
      bucketName: bucket?.bucketName || config.bucketName,
      bucketId: writeResult.bucketId || bucket?.id,
      fileFormat: config.storageFormat || "ndjson",
      fileSizeBytes: writeResult.fileSizeBytes,
      // Must track the SAME effective flag the write path used
      // (bucket.compressionEnabled ?? config.compressionEnabled) and the real
      // codec ("gzip", which compressData emits). Recording config-only /
      // "zstd" here meant a bucket-level compression override was decompressed
      // wrongly on read: a gzipped object marked "none" deserialized to [] (all
      // rows lost), and an uncompressed object marked compressed threw on gunzip.
      compressionFormat: (bucket?.compressionEnabled ?? config.compressionEnabled) ? "gzip" : "none",
      rowCount: writeResult.rowCount,
      isEncrypted: (bucket?.encryptionEnabled ?? config.encryptionEnabled) && config.clientSideEncryption,
      encryptionKeyId: writeResult.encryptionKeyId || undefined,
      partitionDate,
      partitionSeverity: severity,
      minTimestamp: writeResult.minTimestamp,
      maxTimestamp: writeResult.maxTimestamp,
      storageTier: this.determineStorageTier(bucket?.role)
    };

    return await (this.storage as any).createLogObjectReference(objectRef);
  }

  private determineStorageTier(role?: string): "hot" | "warm" | "cold" | "frozen" {
    switch (role) {
      case "hot":
        return "hot";
      case "warm":
        return "warm";
      case "frozen":
        return "frozen";
      case "archive":
      case "cold":
      default:
        return "cold";
    }
  }

  async archiveColdLogs(tenantId: string, olderThanDays: number): Promise<number> {
    const cutoffDate = new Date();
    cutoffDate.setDate(cutoffDate.getDate() - olderThanDays);
    
    const config = await (this.storage as any).getLogStorageConfig(tenantId);
    if (!config) {
      throw new Error("Log storage config not found for tenant");
    }

    const coldObjects = await (this.storage as any).getLogObjectsByTier(tenantId, "cold");
    let archivedCount = 0;

    const toArchive = coldObjects.filter((obj: any) => new Date(obj.maxTimestamp) < cutoffDate);
    if (toArchive.length > 0) {
      await (this.storage as any).updateLogObjectTiers(toArchive.map((o: any) => o.id), "archive");
    }
    archivedCount = toArchive.length;

    return archivedCount;
  }

  async deleteArchivedLogs(tenantId: string, olderThanDays: number): Promise<number> {
    const cutoffDate = new Date();
    cutoffDate.setDate(cutoffDate.getDate() - olderThanDays);
    
    const config = await (this.storage as any).getLogStorageConfig(tenantId);
    if (!config) {
      throw new Error("Log storage config not found for tenant");
    }

    const archivedObjects = await (this.storage as any).getLogObjectsByTier(tenantId, "archive");
    const eligible = archivedObjects.filter((obj: any) => new Date(obj.maxTimestamp) < cutoffDate);
    const successfullyDeletedIds: string[] = [];

    for (const obj of eligible) {
      try {
        await this.deleteFromStorage(config, obj.objectKey);
        successfullyDeletedIds.push(obj.id);
      } catch (error) {
        storageLog.error(`Failed to delete archived log object ${obj.id}: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      }
    }

    if (successfullyDeletedIds.length > 0) {
      await (this.storage as any).deleteLogObjectReferences(successfullyDeletedIds);
    }

    return successfullyDeletedIds.length;
  }

  private async deleteFromStorage(config: LogStorageConfig, objectKey: string): Promise<void> {
    const backend = config.storageBackend || "local";

    switch (backend) {
      case "gcs":
        await this.deleteFromGCS(config, objectKey);
        break;
      case "s3":
        // Previously s3/minio fell through to deleteFromLocal — an S3-archived
        // object's key was fs.unlink'd as a local path (a no-op / ENOENT), so the
        // remote bytes were NEVER erased by deleteArchivedLogs (retention/GDPR gap).
        await this.deleteFromS3(config, objectKey);
        break;
      case "minio":
        await this.deleteFromS3({
          ...config,
          customEndpoint: config.customEndpoint || process.env.MINIO_ENDPOINT || "http://localhost:9000",
        } as any, objectKey);
        break;
      case "local":
      default:
        await this.deleteFromLocal(config, objectKey);
        break;
    }
  }

  private async deleteFromS3(config: LogStorageConfig, objectKey: string): Promise<void> {
    return this.deleteFromS3Bucket({
      bucketName: config.bucketName,
      bucketRegion: config.bucketRegion,
      awsAccessKeyId: (config as any).awsAccessKeyId || process.env.AWS_ACCESS_KEY_ID,
      awsSecretAccessKey: (config as any).awsSecretAccessKey || process.env.AWS_SECRET_ACCESS_KEY,
      customEndpoint: config.customEndpoint,
    } as any, objectKey);
  }

  private async deleteFromLocal(config: LogStorageConfig, objectKey: string): Promise<void> {
    const basePath = await usableLocalBucketDir(config, this.localBasePath); // refused outside the tenant's storage area
    const fullPath = path.resolve(basePath, objectKey);
    if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) {
      throw new Error("Path traversal detected in objectKey");
    }
    await fs.unlink(fullPath);
  }

  private async deleteFromGCS(config: LogStorageConfig, objectKey: string): Promise<void> {
    if (!this.gcsClient) {
      throw new Error("GCS client not initialized");
    }
    
    const bucketName = config.bucketName;
    if (!bucketName) {
      throw new Error("GCS bucket name not configured");
    }

    const bucket = this.gcsClient.bucket(bucketName);
    await bucket.file(objectKey).delete();
  }

  async getStorageStats(tenantId: string): Promise<{
    totalObjects: number;
    totalSizeBytes: number;
    objectsByTier: { hot: number; warm: number; cold: number; frozen: number };
    sizeByTier: { hot: number; warm: number; cold: number; frozen: number };
    oldestLogDate: Date | null;
    newestLogDate: Date | null;
  }> {
    const objects = await (this.storage as any).getAllLogObjects(tenantId);

    const stats = {
      totalObjects: objects.length,
      totalSizeBytes: 0,
      // Cover every tier determineStorageTier() can persist (hot/warm/cold/
      // frozen). The prior {hot,cold,archive} shape produced NaN totals for
      // warm/frozen objects (undefined++) and an always-zero "archive" that is
      // never written.
      objectsByTier: { hot: 0, warm: 0, cold: 0, frozen: 0 },
      sizeByTier: { hot: 0, warm: 0, cold: 0, frozen: 0 },
      oldestLogDate: null as Date | null,
      newestLogDate: null as Date | null
    };

    for (const obj of objects) {
      stats.totalSizeBytes += obj.fileSizeBytes;

      const tier = String(obj.storageTier ?? "cold");
      const objByTier = stats.objectsByTier as Record<string, number>;
      const szByTier = stats.sizeByTier as Record<string, number>;
      objByTier[tier] = (objByTier[tier] ?? 0) + 1;
      szByTier[tier] = (szByTier[tier] ?? 0) + obj.fileSizeBytes;

      const minTs = new Date(obj.minTimestamp);
      const maxTs = new Date(obj.maxTimestamp);
      
      if (!stats.oldestLogDate || minTs < stats.oldestLogDate) {
        stats.oldestLogDate = minTs;
      }
      if (!stats.newestLogDate || maxTs > stats.newestLogDate) {
        stats.newestLogDate = maxTs;
      }
    }

    return stats;
  }
}

export const logStorageService = new LogStorageService(new DatabaseStorage());
