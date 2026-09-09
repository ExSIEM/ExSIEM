import { Storage, File } from "@google-cloud/storage";
import { createChildLogger } from "./logger";
const objLog = createChildLogger("obj");
import { Response } from "express";
import { randomUUID } from "crypto";
import {
  ObjectAclPolicy,
  ObjectPermission,
  canAccessObject,
  getObjectAclPolicy,
  setObjectAclPolicy,
} from "./objectAcl";

const OBJECT_STORAGE_ENDPOINT = process.env.OBJECT_STORAGE_ENDPOINT || "http://127.0.0.1:1106";

// Bound the sign-URL request. This is the object-storage control-plane call every
// upload/download/delete makes; the default target is the local sidecar, but
// OBJECT_STORAGE_ENDPOINT is env-overridable to a remote host, at which point a
// bare fetch with no timeout would hang the request (and its handler's socket)
// indefinitely if the endpoint stalls. A finite timeout self-heals a stuck call
// into a clean error the caller already handles. Configurable; 0 disables.
const OBJECT_STORAGE_TIMEOUT_MS = (() => {
  const raw = process.env.OBJECT_STORAGE_TIMEOUT_MS;
  const n = raw === undefined ? 15_000 : Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : 15_000;
})();

// The object storage client is used to interact with the object storage service.
export const objectStorageClient = new Storage({
  credentials: {
    audience: process.env.OBJECT_STORAGE_AUDIENCE || "exsiem",
    subject_token_type: "access_token",
    token_url: `${OBJECT_STORAGE_ENDPOINT}/token`,
    type: "external_account",
    credential_source: {
      url: `${OBJECT_STORAGE_ENDPOINT}/credential`,
      format: {
        type: "json",
        subject_token_field_name: "access_token",
      },
    },
    universe_domain: "googleapis.com",
  },
  projectId: "",
});

export class ObjectNotFoundError extends Error {
  constructor() {
    super("Object not found");
    this.name = "ObjectNotFoundError";
    Object.setPrototypeOf(this, ObjectNotFoundError.prototype);
  }
}

// The object storage service is used to interact with the object storage service.
/**
 * Pipe an object to a response with the two handlers every download needs.
 *
 * `file.createReadStream().pipe(res)` alone is wrong twice: an 'error' on the
 * source with no listener is THROWN (a 404/403/sidecar restart between the
 * exists() check and the read landed in the uncaughtException handler, which
 * exits the worker for anything that is not a socket reset), and pipe() does
 * not tear the source down when the client goes away, so every aborted
 * download orphaned a read and its FD until it timed out (EMFILE over a day).
 * Content-Length comes from the object, not the DB row: a mismatch there
 * truncates or hangs the response.
 */
export async function pipeObjectToResponse(file: File, res: Response, log: { error: (msg: string, meta?: any) => void }): Promise<void> {
  try {
    const [meta] = await file.getMetadata();
    const size = Number((meta as any)?.size);
    if (Number.isFinite(size) && size >= 0) res.setHeader("Content-Length", String(size));
  } catch { /* stream without a length */ }
  const stream = file.createReadStream();
  stream.on("error", (err: any) => {
    log.error(`Object stream error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    if (!res.headersSent) res.status(500).json({ message: "Error streaming file" });
    else res.destroy();
  });
  const cleanup = () => { if (!stream.destroyed) stream.destroy(); };
  res.on("close", cleanup);
  res.on("error", cleanup);
  stream.pipe(res);
}

/**
 * Best-effort deletion of stored objects by their `/bucket/key` paths — used
 * when the metadata rows that referenced them are gone for good (note delete,
 * deletion-archive purge). Row cascades (`note_attachments.note_id ON DELETE
 * CASCADE`, `case_attachments.case_id …`) removed the metadata silently and
 * nothing deleted the bytes, so the private bucket only ever grew and evidence
 * the operator believed gone was still there. Returns the count deleted.
 */
export async function deleteStoredObjects(paths: Array<string | null | undefined>, log?: { warn: (msg: string) => void }): Promise<number> {
  let deleted = 0;
  for (const p of paths) {
    if (!p || typeof p !== "string") continue;
    try {
      const { bucketName, objectName } = parseObjectPath(p);
      await objectStorageClient.bucket(bucketName).file(objectName).delete({ ignoreNotFound: true } as any);
      deleted++;
    } catch (err: any) {
      log?.warn(`Could not delete stored object ${p}: ${err?.message ?? String(err)}`);
    }
  }
  return deleted;
}

export class ObjectStorageService {
  constructor() {}

  // Gets the public object search paths.
  getPublicObjectSearchPaths(): Array<string> {
    const pathsStr = process.env.PUBLIC_OBJECT_SEARCH_PATHS || "";
    const paths = Array.from(
      new Set(
        pathsStr
          .split(",")
          .map((path) => path.trim())
          .filter((path) => path.length > 0)
      )
    );
    if (paths.length === 0) {
      throw new Error(
        "PUBLIC_OBJECT_SEARCH_PATHS not set. Create a bucket in 'Object Storage' " +
          "tool and set PUBLIC_OBJECT_SEARCH_PATHS env var (comma-separated paths)."
      );
    }
    return paths;
  }

  // Gets the private object directory.
  getPrivateObjectDir(): string {
    const dir = process.env.PRIVATE_OBJECT_DIR || "";
    if (!dir) {
      throw new Error(
        "PRIVATE_OBJECT_DIR not set. Create a bucket in 'Object Storage' " +
          "tool and set PRIVATE_OBJECT_DIR env var."
      );
    }
    return dir;
  }

  // Search for a public object from the search paths.
  async searchPublicObject(filePath: string): Promise<File | null> {
    for (const searchPath of this.getPublicObjectSearchPaths()) {
      const fullPath = `${searchPath}/${filePath}`;

      // Full path format: /<bucket_name>/<object_name>
      const { bucketName, objectName } = parseObjectPath(fullPath);
      const bucket = objectStorageClient.bucket(bucketName);
      const file = bucket.file(objectName);

      // Check if file exists
      const [exists] = await file.exists();
      if (exists) {
        return file;
      }
    }

    return null;
  }

  // Downloads an object to the response.
  async downloadObject(file: File, res: Response, cacheTtlSec: number = 3600) {
    try {
      // Get file metadata
      const [metadata] = await file.getMetadata();
      // Get the ACL policy for the object.
      const aclPolicy = await getObjectAclPolicy(file);
      const isPublic = aclPolicy?.visibility === "public";
      // Set appropriate headers
      res.set({
        "Content-Type": metadata.contentType || "application/octet-stream",
        "Content-Length": metadata.size,
        "Cache-Control": `${
          isPublic ? "public" : "private"
        }, max-age=${cacheTtlSec}`,
      });

      // Stream the file to the response
      const stream = file.createReadStream();

      stream.on("error", (err) => {
        objLog.error(`Stream error: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
        if (!res.headersSent) {
          res.status(500).json({ error: "Error streaming file" });
        }
      });

      // Destroy the source read stream when the client goes away. pipe() does
      // NOT tear down the source on premature destination close, and a client
      // abort surfaces as res 'close'/'error' — not as a stream 'error' — so
      // without this each aborted download (navigated away, cancelled export,
      // proxy timeout) orphans the underlying read + its FD until it times out.
      // Over hours of downloads that climbs to EMFILE ("too many open files")
      // and new requests — including the UI — start failing.
      const _cleanup = () => { if (!stream.destroyed) stream.destroy(); };
      res.on("close", _cleanup);
      res.on("error", _cleanup);

      stream.pipe(res);
    } catch (error) {
      objLog.error(`Error downloading file: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      if (!res.headersSent) {
        res.status(500).json({ error: "Error downloading file" });
      }
    }
  }

  // Gets the upload URL for an object entity.
  async getObjectEntityUploadURL(): Promise<string> {
    const privateObjectDir = this.getPrivateObjectDir();
    if (!privateObjectDir) {
      throw new Error(
        "PRIVATE_OBJECT_DIR not set. Create a bucket in 'Object Storage' " +
          "tool and set PRIVATE_OBJECT_DIR env var."
      );
    }

    const objectId = randomUUID();
    const fullPath = `${privateObjectDir}/uploads/${objectId}`;

    const { bucketName, objectName } = parseObjectPath(fullPath);

    // Sign URL for PUT method with TTL
    return signObjectURL({
      bucketName,
      objectName,
      method: "PUT",
      ttlSec: 900,
    });
  }

  // Gets the object entity file from the object path.
  async getObjectEntityFile(objectPath: string): Promise<File> {
    if (!objectPath.startsWith("/objects/")) {
      throw new ObjectNotFoundError();
    }

    const parts = objectPath.slice(1).split("/");
    if (parts.length < 2) {
      throw new ObjectNotFoundError();
    }

    const entityId = parts.slice(1).join("/");
    let entityDir = this.getPrivateObjectDir();
    if (!entityDir.endsWith("/")) {
      entityDir = `${entityDir}/`;
    }
    const objectEntityPath = `${entityDir}${entityId}`;
    const { bucketName, objectName } = parseObjectPath(objectEntityPath);
    const bucket = objectStorageClient.bucket(bucketName);
    const objectFile = bucket.file(objectName);
    const [exists] = await objectFile.exists();
    if (!exists) {
      throw new ObjectNotFoundError();
    }
    return objectFile;
  }

  normalizeObjectEntityPath(
    rawPath: string,
  ): string {
    if (!rawPath.startsWith("https://storage.googleapis.com/")) {
      return rawPath;
    }
  
    // Extract the path from the URL by removing query parameters and domain
    const url = new URL(rawPath);
    const rawObjectPath = url.pathname;
  
    let objectEntityDir = this.getPrivateObjectDir();
    if (!objectEntityDir.endsWith("/")) {
      objectEntityDir = `${objectEntityDir}/`;
    }
  
    if (!rawObjectPath.startsWith(objectEntityDir)) {
      return rawObjectPath;
    }
  
    // Extract the entity ID from the path
    const entityId = rawObjectPath.slice(objectEntityDir.length);
    return `/objects/${entityId}`;
  }

  // Tries to set the ACL policy for the object entity and return the normalized path.
  async trySetObjectEntityAclPolicy(
    rawPath: string,
    aclPolicy: ObjectAclPolicy
  ): Promise<string> {
    const normalizedPath = this.normalizeObjectEntityPath(rawPath);
    if (!normalizedPath.startsWith("/")) {
      return normalizedPath;
    }

    const objectFile = await this.getObjectEntityFile(normalizedPath);
    await setObjectAclPolicy(objectFile, aclPolicy);
    return normalizedPath;
  }

  // Checks if the user can access the object entity.
  async canAccessObjectEntity({
    userId,
    objectFile,
    requestedPermission,
  }: {
    userId?: string;
    objectFile: File;
    requestedPermission?: ObjectPermission;
  }): Promise<boolean> {
    return canAccessObject({
      userId,
      objectFile,
      requestedPermission: requestedPermission ?? ObjectPermission.READ,
    });
  }
}

export function parseObjectPath(path: string): {
  bucketName: string;
  objectName: string;
} {
  if (!path.startsWith("/")) {
    path = `/${path}`;
  }
  const pathParts = path.split("/");
  if (pathParts.length < 3) {
    throw new Error("Invalid path: must contain at least a bucket name");
  }

  const bucketName = pathParts[1];
  const objectName = pathParts.slice(2).join("/");

  return {
    bucketName,
    objectName,
  };
}

async function signObjectURL({
  bucketName,
  objectName,
  method,
  ttlSec,
}: {
  bucketName: string;
  objectName: string;
  method: "GET" | "PUT" | "DELETE" | "HEAD";
  ttlSec: number;
}): Promise<string> {
  const request = {
    bucket_name: bucketName,
    object_name: objectName,
    method,
    expires_at: new Date(Date.now() + ttlSec * 1000).toISOString(),
  };
  let response: globalThis.Response;
  try {
    response = await fetch(
      `${OBJECT_STORAGE_ENDPOINT}/object-storage/signed-object-url`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(request),
        // Never hang forever on a stalled endpoint. AbortSignal.timeout aborts the
        // in-flight request; 0 (disabled) falls back to an un-timed fetch.
        signal: OBJECT_STORAGE_TIMEOUT_MS > 0 ? AbortSignal.timeout(OBJECT_STORAGE_TIMEOUT_MS) : undefined,
      }
    );
  } catch (e: any) {
    if (e?.name === "TimeoutError" || e?.name === "AbortError") {
      throw new Error(
        `Object storage sign request timed out after ${OBJECT_STORAGE_TIMEOUT_MS}ms — ` +
          `check OBJECT_STORAGE_ENDPOINT reachability`
      );
    }
    throw e;
  }
  if (!response.ok) {
    throw new Error(
      `Failed to sign object URL, errorcode: ${response.status}, ` +
        `make sure OBJECT_STORAGE_ENDPOINT is configured`
    );
  }

  const { signed_url: signedURL } = await response.json();
  return signedURL;
}