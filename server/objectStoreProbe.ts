/**
 * Real reachability probe for object-storage backends (backup / cold-tier targets).
 *
 * WHY THIS EXISTS. Three copies of a "Test Connection" handler in routes.ts
 * validated nothing: each checked that the bucket name and key fields were
 * non-empty and then returned `success: true` with the message
 * "connection configured (credentials validated)". No request was ever made. The
 * comment in the original said "For now, we'll simulate the test".
 *
 * That is the worst place in the product to fake a green tick. This is where
 * BACKUPS go: an operator configures a destination, clicks Test, sees success,
 * and discovers the bucket never existed on the day they need a restore. Three
 * copies also meant three chances to drift, which is why the probe now lives in
 * one place.
 *
 * The contract is deliberately three-valued, not boolean:
 *   verified: true            — the store was contacted and answered
 *   verified: false, ok:false — the store was contacted and REJECTED us
 *   verified: false, ok:false + "NOT VERIFIED" — we could not test at all
 * A test that cannot run must never look like a test that passed.
 */

export interface ObjectStoreProbeResult {
  success: boolean;
  message: string;
  details: Record<string, any>;
}

export interface ObjectStoreConfig {
  backend: string;
  bucketName?: string | null;
  region?: string | null;
  endpoint?: string | null;
  accessKeyId?: string | null;
  secretAccessKey?: string | null;
  azureAccountName?: string | null;
}

/**
 * Contact an S3 / MinIO bucket with HeadBucket. Returns a structured result;
 * never throws.
 */
export async function probeObjectStore(cfg: ObjectStoreConfig): Promise<ObjectStoreProbeResult> {
  const backend = String(cfg.backend || "").toLowerCase();
  const label = backend.toUpperCase();

  if (backend === "s3" || backend === "minio") {
    try {
      if (!cfg.bucketName) throw new Error("Bucket name is required");
      if (!cfg.accessKeyId || !cfg.secretAccessKey) {
        throw new Error(`${label} credentials are not configured`);
      }

      const { S3Client, HeadBucketCommand } = await import("@aws-sdk/client-s3");
      const client = new S3Client({
        region: cfg.region || "us-east-1",
        credentials: { accessKeyId: cfg.accessKeyId, secretAccessKey: cfg.secretAccessKey },
        // MinIO and other S3-compatible stores need an explicit endpoint and
        // path-style addressing; real S3 uses virtual-host style by default.
        ...(backend === "minio" || cfg.endpoint
          ? { endpoint: cfg.endpoint ?? undefined, forcePathStyle: true }
          : {}),
      } as any);
      try {
        await client.send(new HeadBucketCommand({ Bucket: cfg.bucketName }));
        return {
          success: true,
          message: `${label} bucket reachable and credentials accepted`,
          details: { bucket: cfg.bucketName, region: cfg.region || "us-east-1", verified: true },
        };
      } finally {
        try { client.destroy(); } catch { /* teardown is best-effort */ }
      }
    } catch (error: any) {
      // Surface the REAL failure. 403 (bad key) vs 404 (no such bucket) vs a DNS
      // error are different problems with different fixes, and the old generic
      // "Check your credentials and endpoint configuration" hid which one it was.
      const code = error?.name ?? error?.Code ?? "";
      const status = error?.$metadata?.httpStatusCode;
      return {
        success: false,
        message: `${label} connection failed: ${error?.message ?? String(error)}` +
          (status ? ` (HTTP ${status}${code ? `, ${code}` : ""})` : ""),
        details: { verified: false },
      };
    }
  }

  if (backend === "azure_blob") {
    // No Azure Blob SDK in this dependency set, so this genuinely cannot be
    // tested. Reporting "configured" (what it used to do) is indistinguishable
    // from a pass, so report it as explicitly unverified instead.
    return {
      success: false,
      message:
        "Azure Blob Storage settings saved but NOT VERIFIED — this build has no Azure Blob " +
        "client, so the container was not contacted. Install @azure/storage-blob to enable a real test.",
      details: { account: cfg.azureAccountName, container: cfg.bucketName, verified: false },
    };
  }

  return { success: false, message: `Unsupported storage backend: ${cfg.backend}`, details: { verified: false } };
}
