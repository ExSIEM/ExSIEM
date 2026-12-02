/**
 * Open archive export: a tenant's cold tier as plain, documented Parquet that
 * DuckDB, Trino, Spark, Athena or pandas read without ExSIEM.
 *
 * WHY. The cold tier is ExSIEM's own: each object is encrypted whole with
 * AES-256-GCM (the IV and tag live in Postgres), its folders are not partitions
 * an engine understands, and the only index is the log_object_references table.
 * That is right for storage at rest and wrong for "give our data team the last
 * year" or "leave the product and take the logs". This module is the way out.
 * Encryption at rest is NOT changed; the export decrypts on the server, by an
 * operator who chose a destination, and says plainly that the result is plaintext.
 *
 * WHAT IT WRITES (docs/OPEN_ARCHIVE_FORMAT.md is the reference):
 *
 *   <out>/exsiem_logs/tenant_id=<tenant>/dt=<YYYY-MM-DD>/part-<sha12>.parquet
 *   <out>/exsiem_logs/_manifest-<tenant>.json
 *
 *   - Hive-style partitions, by the UTC day of EACH ROW (a cold object's own
 *     folder is named after its first row only, so one object can span days);
 *   - one schema for both stored formats (parquet and the older gzip NDJSON);
 *   - SNAPPY, readable by every engine listed above; the footer carries
 *     exsiem.format / exsiem.schema_version / exsiem.tenant_id / exsiem.source_object;
 *   - file names derive from the source object, so a re-run replaces, never doubles;
 *   - the manifest lists every file with its rows, time span, bytes and sha256,
 *     and every object that could NOT be exported, with the reason: an export
 *     that skipped something says so (complete: false), it does not look whole.
 */
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { gunzip as gunzipCb } from "node:zlib";
import parquet from "@dsnp/parquetjs";
import { and, asc, eq, gte, lte } from "drizzle-orm";
import { db } from "./db";
import { logObjectReferences } from "@shared/schema";
import { resolveBucketRow } from "./coldTierQuery";
import { usableLocalBucketDir } from "./lib/localStoragePath";

const gunzip = promisify(gunzipCb);
const COLD_EXPORT_DIR = process.env.COLD_STORAGE_PATH || process.env.COLD_EXPORT_DIR || "/var/lib/exsiem/cold";

export const OPEN_ARCHIVE_FORMAT = "exsiem-open-archive";
export const OPEN_ARCHIVE_SCHEMA_VERSION = 1;

/** The open schema. Append-only: a new column is a new schema version. */
export const OPEN_ARCHIVE_COLUMNS: ReadonlyArray<{ name: string; type: "UTF8" | "TIMESTAMP_MILLIS" | "INT64"; note: string }> = [
  { name: "id", type: "UTF8", note: "event id, unique within the tenant" },
  { name: "timestamp", type: "TIMESTAMP_MILLIS", note: "event time, UTC" },
  { name: "tenant_id", type: "UTF8", note: "also the partition key" },
  { name: "source", type: "UTF8", note: "log source" },
  { name: "level", type: "UTF8", note: "severity level as parsed" },
  { name: "category", type: "UTF8", note: "event category" },
  { name: "source_ip", type: "UTF8", note: "" },
  { name: "destination_ip", type: "UTF8", note: "" },
  { name: "user", type: "UTF8", note: "" },
  { name: "action", type: "UTF8", note: "" },
  { name: "protocol", type: "UTF8", note: "" },
  { name: "port", type: "INT64", note: "" },
  { name: "threat_score", type: "INT64", note: "" },
  { name: "message", type: "UTF8", note: "the parser's summary of the event" },
  { name: "hostname", type: "UTF8", note: "present for objects archived as NDJSON" },
  { name: "application", type: "UTF8", note: "present for objects archived as NDJSON" },
  { name: "iocs", type: "UTF8", note: "comma-separated indicators" },
  { name: "raw_payload", type: "UTF8", note: "JSON text: the original line ({raw, parserUsed, …})" },
  { name: "normalized_payload", type: "UTF8", note: "JSON text: the parser's ECS tree" },
];

function openSchema() {
  const fields: Record<string, any> = {};
  for (const c of OPEN_ARCHIVE_COLUMNS) fields[c.name] = { type: c.type, optional: true, compression: "SNAPPY" };
  return new parquet.ParquetSchema(fields);
}

/** Either stored shape (parquet snake_case, NDJSON camelCase) → one open row. Null/empty dropped. */
export function toOpenRow(r: any): Record<string, unknown> | null {
  const out: Record<string, unknown> = {};
  const put = (k: string, v: unknown) => { if (v !== null && v !== undefined && v !== "") out[k] = typeof v === "string" ? v : String(v); };
  const ts = r.timestamp instanceof Date ? r.timestamp : r.timestamp != null ? new Date(r.timestamp) : null;
  if (!ts || Number.isNaN(ts.getTime())) return null; // a row with no time cannot be partitioned
  out.timestamp = ts;
  put("id", r.id);
  put("tenant_id", r.tenant_id ?? r.tenantId);
  put("source", r.source); put("level", r.level); put("category", r.category);
  put("source_ip", r.source_ip ?? r.sourceIp); put("destination_ip", r.destination_ip ?? r.destinationIp);
  put("user", r.user); put("action", r.action); put("protocol", r.protocol);
  for (const [k, v] of [["port", r.port], ["threat_score", r.threat_score ?? r.threatScore]] as const) {
    if (v != null && v !== "") { const n = Number(v); if (Number.isFinite(n)) out[k] = Math.floor(n); }
  }
  put("message", r.message); put("hostname", r.hostname); put("application", r.application);
  const iocs = r.iocs;
  if (Array.isArray(iocs)) { if (iocs.length) out.iocs = iocs.join(","); } else put("iocs", iocs);
  const asJsonText = (v: unknown): string | undefined => {
    if (v == null || v === "") return undefined;
    if (typeof v === "string") return v;
    try { return JSON.stringify(v); } catch { return undefined; }
  };
  put("raw_payload", asJsonText(r.raw_payload ?? r.rawPayload));
  put("normalized_payload", asJsonText(r.normalized_payload ?? r.normalizedPayload));
  return out;
}

/** The bytes of one cold object, decrypted: the same sources and checks the cold-tier reader uses. */
export async function readColdObjectPlaintext(ref: any): Promise<Buffer> {
  const backend = ref.storageBackend ?? "local";
  let bytes: Buffer;
  if (backend !== "local") {
    const bucket = await resolveBucketRow(ref.bucketId ?? null);
    if (!bucket) throw new Error(`its ${backend} bucket row is missing`);
    const { LogStorageService } = await import("./logStorageService");
    const { DatabaseStorage } = await import("./storage");
    bytes = await new (LogStorageService as any)(new DatabaseStorage()).getRawObject(bucket, ref.objectKey);
  } else {
    const row = ref.bucketId ? await resolveBucketRow(ref.bucketId) : null;
    const base = row ? await usableLocalBucketDir(row, COLD_EXPORT_DIR) : path.resolve(COLD_EXPORT_DIR);
    const p = path.resolve(base, ref.objectKey);
    if (!p.startsWith(base + path.sep)) throw new Error("object key leaves its storage directory");
    bytes = await fs.readFile(p);
  }
  if (ref.encryptionAlgorithm) {
    if (!ref.encryptionIv || !ref.encryptionAuthTag) throw new Error("marked encrypted but its IV or auth tag is missing");
    const { decryptColdBlobAuto } = await import("./coldTierEncryption");
    bytes = decryptColdBlobAuto(bytes, Buffer.from(ref.encryptionIv, "hex"), Buffer.from(ref.encryptionAuthTag, "hex"),
      ref.encryptionAlgorithm, ref.encryptionKeyId ?? null, `${ref.tenantId}:${ref.objectKey}`);
  }
  return bytes;
}

async function rowsOf(ref: any, plaintext: Buffer, tmpDir: string): Promise<any[]> {
  if (ref.fileFormat === "parquet") {
    const p = path.join(tmpDir, `${createHash("sha256").update(ref.objectKey).digest("hex").slice(0, 16)}.parquet`);
    await fs.writeFile(p, plaintext, { mode: 0o600 });
    try {
      const reader = await parquet.ParquetReader.openFile(p);
      try {
        const cursor = reader.getCursor();
        const rows: any[] = [];
        for (let r = await cursor.next(); r; r = await cursor.next()) rows.push(r);
        return rows;
      } finally { await reader.close(); }
    } finally { await fs.rm(p, { force: true }); }
  }
  const text = (ref.compressionFormat === "none" ? plaintext : await gunzip(plaintext)).toString("utf8");
  const rows: any[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    rows.push(JSON.parse(line)); // a malformed line fails the object; it is reported, not skipped silently
  }
  return rows;
}

export interface OpenArchiveFile { path: string; dt: string; rows: number; minTimestamp: string; maxTimestamp: string; bytes: number; sha256: string; sourceObject: string }
export interface OpenArchiveManifest {
  format: string; formatVersion: 1; schemaVersion: number; tenantId: string;
  from: string | null; to: string | null; generatedAt: string; complete: boolean;
  partitionBy: ["tenant_id", "dt"]; compression: "SNAPPY";
  columns: typeof OPEN_ARCHIVE_COLUMNS; objectsScanned: number; rows: number;
  files: OpenArchiveFile[]; failed: Array<{ sourceObject: string; reason: string }>;
  rowsWithoutTimestamp: number;
}

const SAFE_TENANT = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Export one tenant's cold tier (optionally one time window, [from, to)) to
 * `outDir`. Returns the manifest, which is also written next to the data.
 */
export async function exportOpenArchive(opts: { tenantId: string; outDir: string; from?: Date | null; to?: Date | null }): Promise<OpenArchiveManifest> {
  const { tenantId } = opts;
  if (!SAFE_TENANT.test(tenantId)) throw new Error(`tenant id "${tenantId}" cannot be a partition directory name`);
  const from = opts.from ?? null, to = opts.to ?? null;
  if (from && to && !(from < to)) throw new Error("--from must be before --to");
  const outRoot = path.resolve(opts.outDir);
  const cold = path.resolve(COLD_EXPORT_DIR);
  if (outRoot === cold || outRoot.startsWith(cold + path.sep)) throw new Error(`refusing to write plaintext inside the cold storage directory ${cold}`);
  const dataRoot = path.join(outRoot, "exsiem_logs");

  const conds: any[] = [eq(logObjectReferences.tenantId, tenantId)];
  if (to) conds.push(lte(logObjectReferences.minTimestamp, to));
  if (from) conds.push(gte(logObjectReferences.maxTimestamp, from));
  const refs = await db.select().from(logObjectReferences).where(and(...conds))
    .orderBy(asc(logObjectReferences.minTimestamp), asc(logObjectReferences.objectKey));

  const files: OpenArchiveFile[] = [];
  const failed: OpenArchiveManifest["failed"] = [];
  let total = 0, noTs = 0;
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "exsiem-open-archive-"));
  try {
    await fs.chmod(tmpDir, 0o700);
    for (const ref of refs as any[]) {
      let rows: any[];
      try {
        rows = await rowsOf(ref, await readColdObjectPlaintext(ref), tmpDir);
      } catch (e: any) {
        failed.push({ sourceObject: ref.objectKey, reason: String(e?.message ?? e) });
        continue;
      }
      const byDay = new Map<string, Record<string, unknown>[]>();
      for (const raw of rows) {
        const r = toOpenRow(raw);
        if (!r) { noTs++; continue; }
        const t = (r.timestamp as Date);
        if ((from && t < from) || (to && t >= to)) continue;
        if (r.tenant_id && r.tenant_id !== tenantId) continue; // never another tenant's row
        r.tenant_id = tenantId;
        const dt = t.toISOString().slice(0, 10);
        (byDay.get(dt) ?? byDay.set(dt, []).get(dt)!).push(r);
      }
      const stem = createHash("sha256").update(ref.objectKey).digest("hex").slice(0, 12);
      for (const [dt, dayRows] of [...byDay.entries()].sort()) {
        dayRows.sort((a, b) => (a.timestamp as Date).getTime() - (b.timestamp as Date).getTime());
        const dir = path.join(dataRoot, `tenant_id=${tenantId}`, `dt=${dt}`);
        await fs.mkdir(dir, { recursive: true });
        const final = path.join(dir, `part-${stem}.parquet`);
        const partial = `${final}.writing`;
        const w = await parquet.ParquetWriter.openFile(openSchema(), partial, { rowGroupSize: 128_000 });
        w.setMetadata("exsiem.format", OPEN_ARCHIVE_FORMAT);
        w.setMetadata("exsiem.schema_version", String(OPEN_ARCHIVE_SCHEMA_VERSION));
        w.setMetadata("exsiem.tenant_id", tenantId);
        w.setMetadata("exsiem.source_object", ref.objectKey);
        for (const r of dayRows) await w.appendRow(r);
        await w.close();
        await fs.rename(partial, final);
        const body = await fs.readFile(final);
        files.push({
          path: path.relative(dataRoot, final).split(path.sep).join("/"), dt, rows: dayRows.length,
          minTimestamp: (dayRows[0].timestamp as Date).toISOString(), maxTimestamp: (dayRows[dayRows.length - 1].timestamp as Date).toISOString(),
          bytes: body.length, sha256: createHash("sha256").update(body).digest("hex"), sourceObject: ref.objectKey,
        });
        total += dayRows.length;
      }
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }

  const manifest: OpenArchiveManifest = {
    format: OPEN_ARCHIVE_FORMAT, formatVersion: 1, schemaVersion: OPEN_ARCHIVE_SCHEMA_VERSION, tenantId,
    from: from?.toISOString() ?? null, to: to?.toISOString() ?? null, generatedAt: new Date().toISOString(),
    complete: failed.length === 0, partitionBy: ["tenant_id", "dt"], compression: "SNAPPY",
    columns: OPEN_ARCHIVE_COLUMNS, objectsScanned: refs.length, rows: total, files, failed, rowsWithoutTimestamp: noTs,
  };
  await fs.mkdir(dataRoot, { recursive: true });
  await fs.writeFile(path.join(dataRoot, `_manifest-${tenantId}.json`), JSON.stringify(manifest, null, 2) + "\n");
  return manifest;
}
