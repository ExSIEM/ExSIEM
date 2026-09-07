// ── Storage disk tiers: IOPS-based hot/warm/cold disk designation ───────────────
//
// Lets an operator designate the physical disks a data node uses for each storage
// tier, ranked by IOPS performance: the fastest disk (NVMe) backs the HOT tier, a
// mid disk (SSD) the WARM tier, and the slowest (HDD / network) the COLD/FROZEN
// tier. Because `security_logs` is DAILY RANGE-PARTITIONED, this is implemented with
// PostgreSQL TABLESPACES: each tier maps to a tablespace created at that disk's
// mount point, and each daily partition is placed on — and aged down through — the
// tier-appropriate tablespace. Cold/frozen already designate their disk via the
// log_storage_buckets basePath / COLD_STORAGE_PATH mechanism; this module adds the
// hot/warm physical separation that was missing and unifies it under one IOPS model.
//
// ENTIRELY OPT-IN. With STORAGE_DISK_TIERS_ENABLED unset (the default) every export
// here is a strict no-op and the partition DDL is byte-for-byte the prior behavior,
// so existing and non-partitioned installs are unaffected. The registry table is
// created on demand (CREATE TABLE IF NOT EXISTS) only when the feature is used — no
// schema migration is required to leave it off.

import { promises as fs } from "fs";
import { randomBytes } from "crypto";
import path from "path";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const dlog = createChildLogger("disktiers");

export const DISK_TIERS_ENABLED = process.env.STORAGE_DISK_TIERS_ENABLED === "true";

export type StorageTier = "hot" | "warm" | "cold" | "frozen";
// The tier order the IOPS ranking assigns to disks, fastest-first.
export const TIER_ORDER: StorageTier[] = ["hot", "warm", "cold", "frozen"];

export type IopsClass = "nvme" | "ssd" | "hdd" | "network";

/**
 * Classify a measured/declared random-read IOPS figure into a device class. Pure.
 * Thresholds are deliberately conservative order-of-magnitude bands (a modern NVMe
 * does 10^5–10^6 IOPS, a SATA SSD ~10^4, a 7.2k HDD ~10^2, network/object storage
 * lower and latency-bound).
 */
export function classifyIopsClass(iops: number): IopsClass {
  if (!Number.isFinite(iops) || iops <= 0) return "network";
  if (iops >= 50_000) return "nvme";
  if (iops >= 5_000) return "ssd";
  if (iops >= 150) return "hdd";
  return "network";
}

export interface DiskInput { mountPath: string; iops: number; nodeId?: string }
export interface DiskDesignation extends DiskInput { tier: StorageTier; iopsClass: IopsClass; rank: number }

/**
 * Rank disks by IOPS (fastest first) and assign each the next tier — hot to the
 * fastest, then warm, cold, frozen. Pure and deterministic. Fewer disks than tiers
 * → only the top tiers are designated (1 disk → hot only); more disks than tiers →
 * every surplus disk maps to the slowest tier (frozen) so nothing is silently
 * dropped. Ties broken by mountPath for stable output.
 */
export function designateTiersByIops(disks: DiskInput[]): DiskDesignation[] {
  const ranked = [...disks].sort((a, b) =>
    (b.iops - a.iops) || a.mountPath.localeCompare(b.mountPath));
  return ranked.map((d, i) => ({
    ...d,
    rank: i,
    iopsClass: classifyIopsClass(d.iops),
    tier: TIER_ORDER[Math.min(i, TIER_ORDER.length - 1)],
  }));
}

/** Deterministic tablespace name for a tier (lowercase, DDL-safe identifier). */
export function tablespaceNameForTier(tier: StorageTier): string {
  return `exsiem_${tier}_ts`;
}

// ── Registry table (created on demand) ───────────────────────────────────────
let _ensured = false;
async function ensureRegistry(): Promise<void> {
  if (_ensured) return;
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS storage_disk_tiers (
      id            varchar PRIMARY KEY DEFAULT gen_random_uuid(),
      node_id       text NOT NULL,
      mount_path    text NOT NULL,
      tier          text NOT NULL,
      iops          integer NOT NULL DEFAULT 0,
      iops_class    text NOT NULL DEFAULT 'network',
      tablespace    text,
      measured      boolean NOT NULL DEFAULT false,
      enabled       boolean NOT NULL DEFAULT true,
      created_at    timestamptz NOT NULL DEFAULT now(),
      updated_at    timestamptz NOT NULL DEFAULT now(),
      UNIQUE (node_id, mount_path)
    )
  `);
  _ensured = true;
}

/**
 * Best-effort random-read IOPS probe for a mount: write a small temp file, then time
 * a bounded batch of random-offset reads. Page cache makes this APPROXIMATE (it can
 * over-report on a warm cache), so a declared value should be preferred for accuracy;
 * the probe exists so an operator can auto-rank disks they haven't benchmarked. Fully
 * bounded (small file, capped read count + wall-clock) and cleans up after itself.
 */
export async function measureDiskIops(mountPath: string): Promise<number> {
  const FILE_BYTES = 8 * 1024 * 1024;   // 8 MiB probe file
  const BLOCK = 4096;                    // 4 KiB random reads
  const READS = 400;                     // capped read count
  const MAX_MS = 3000;                   // hard wall-clock cap
  // Unpredictable name, created exclusively (O_EXCL) with an owner-only mode. The
  // old `.exsiem-iops-probe-<pid>` was guessable from /proc and written with
  // fs.writeFile, which follows a symlink — so a local user who pre-planted the
  // name in a world-writable mount could have 8 MiB of 0x01 written over any
  // file the service user can write.
  const tmp = path.join(mountPath, `.exsiem-iops-probe-${process.pid}-${randomBytes(8).toString("hex")}`);
  let fh: any = null;
  try {
    const wh = await fs.open(tmp, "wx", 0o600);
    try { await wh.writeFile(Buffer.alloc(FILE_BYTES, 1)); } finally { await wh.close(); }
    fh = await fs.open(tmp, "r");
    const buf = Buffer.alloc(BLOCK);
    const started = Date.now();
    let done = 0;
    // Deterministic pseudo-random offsets (no Math.random dependence): a simple LCG
    // over the block count so the probe is reproducible and lint-clean.
    let seed = 0x9e3779b1 >>> 0;
    const blocks = Math.max(1, Math.floor(FILE_BYTES / BLOCK));
    for (let i = 0; i < READS; i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const offset = (seed % blocks) * BLOCK;
      await fh.read(buf, 0, BLOCK, offset);
      done++;
      if (Date.now() - started > MAX_MS) break;
    }
    const elapsedSec = Math.max(0.001, (Date.now() - started) / 1000);
    return Math.round(done / elapsedSec);
  } catch (err: any) {
    dlog.warn(`measureDiskIops(${mountPath}) failed: ${err?.message ?? String(err)} — returning 0 (declare IOPS instead)`);
    return 0;
  } finally {
    try { if (fh) await fh.close(); } catch { /* ignore */ }
    try { await fs.unlink(tmp); } catch { /* ignore */ }
  }
}

/**
 * Idempotently create a PostgreSQL tablespace at `location`. Requires the DB role to
 * have CREATE-TABLESPACE (superuser) and the directory to exist + be owned by the
 * postgres OS user — so it can legitimately fail on a managed/hosted DB. That is
 * reported, never thrown: the caller degrades to the default tablespace. The
 * tablespace name is validated to a strict identifier (no injection) and the
 * location is an absolute, traversal-free path.
 */
export async function ensureTablespace(name: string, location: string): Promise<{ ok: boolean; error?: string }> {
  if (!/^[a-z_][a-z0-9_]{0,62}$/.test(name)) return { ok: false, error: `invalid tablespace name: ${name}` };
  const loc = path.resolve(location);
  if (loc !== location || location.includes("..")) return { ok: false, error: `tablespace location must be an absolute, normalized path: ${location}` };
  try {
    const [{ exists }] = await db.execute(sql`
      SELECT EXISTS(SELECT 1 FROM pg_tablespace WHERE spcname = ${name}) AS exists
    `) as any;
    if (exists) return { ok: true };
    // spcname + location cannot be bound parameters in CREATE TABLESPACE; both are
    // validated above (name = strict identifier, loc = resolved absolute path).
    await db.execute(sql.raw(`CREATE TABLESPACE ${name} LOCATION '${loc.replace(/'/g, "''")}'`));
    dlog.info(`Created tablespace ${name} at ${loc}`);
    return { ok: true };
  } catch (err: any) {
    return { ok: false, error: err?.message ?? String(err) };
  }
}

/**
 * The ` TABLESPACE <name>` suffix to append when CREATEing a new hot daily partition,
 * or "" when the feature is off or no hot tablespace is provisioned. Kept string-safe
 * (validated identifier) because it is concatenated into partition DDL.
 */
export async function hotPartitionTablespaceClause(): Promise<string> {
  if (!DISK_TIERS_ENABLED) return "";
  try {
    await ensureRegistry();
    const name = tablespaceNameForTier("hot");
    const [{ exists }] = await db.execute(sql`
      SELECT EXISTS(SELECT 1 FROM pg_tablespace WHERE spcname = ${name}) AS exists
    `) as any;
    return exists ? ` TABLESPACE ${name}` : "";
  } catch { return ""; }
}

/**
 * Move an existing daily partition onto the tablespace for `tier` (e.g. age a
 * hot partition down to the warm disk). No-op / best-effort when the feature is off,
 * the tablespace is absent, or the DDL is not permitted. partitionName is validated
 * to the exact daily-partition shape so it can't be an injection vector.
 */
export async function relocatePartitionToTier(partitionName: string, tier: StorageTier): Promise<{ ok: boolean; error?: string }> {
  if (!DISK_TIERS_ENABLED) return { ok: false, error: "disabled" };
  if (!/^security_logs_\d{4}_\d{2}_\d{2}$/.test(partitionName)) return { ok: false, error: `invalid partition name: ${partitionName}` };
  const ts = tablespaceNameForTier(tier);
  try {
    const [{ exists }] = await db.execute(sql`
      SELECT EXISTS(SELECT 1 FROM pg_tablespace WHERE spcname = ${ts}) AS exists
    `) as any;
    if (!exists) return { ok: false, error: `tablespace ${ts} not provisioned` };
    await db.execute(sql.raw(`ALTER TABLE ${partitionName} SET TABLESPACE ${ts}`));
    return { ok: true };
  } catch (err: any) {
    return { ok: false, error: err?.message ?? String(err) };
  }
}

/** Look up the designated disk row for a tier on this node (or any node if nodeId omitted). */
export async function getDesignatedDiskForTier(tier: StorageTier, nodeId?: string): Promise<{ mountPath: string; iops: number; iopsClass: string; tablespace: string | null } | null> {
  if (!DISK_TIERS_ENABLED) return null;
  try {
    await ensureRegistry();
    const rows = await db.execute(sql`
      SELECT mount_path, iops, iops_class, tablespace FROM storage_disk_tiers
      WHERE tier = ${tier} AND enabled = true
        ${nodeId ? sql`AND node_id = ${nodeId}` : sql``}
      ORDER BY iops DESC LIMIT 1
    `) as any;
    const r = rows.rows?.[0];
    if (!r) return null;
    return { mountPath: r.mount_path, iops: Number(r.iops), iopsClass: r.iops_class, tablespace: r.tablespace ?? null };
  } catch { return null; }
}

/**
 * Register a set of disks for a node, rank them by IOPS into tiers, persist the
 * designation, and provision a tablespace for each tier whose disk is local
 * (hot/warm). Returns the designation + per-tablespace provisioning result. This is
 * the operator-facing "auto-designate" entry. Requires the feature flag on.
 */
export async function applyDiskDesignation(nodeId: string, disks: DiskInput[]): Promise<{ designations: DiskDesignation[]; tablespaces: Record<string, { ok: boolean; error?: string }> }> {
  if (!DISK_TIERS_ENABLED) return { designations: [], tablespaces: {} };
  await ensureRegistry();
  const designations = designateTiersByIops(disks.map(d => ({ ...d, nodeId })));
  const tablespaces: Record<string, { ok: boolean; error?: string }> = {};
  for (const d of designations) {
    const ts = tablespaceNameForTier(d.tier);
    // Only hot/warm get a PG tablespace (cold/frozen live in object storage / the
    // cold export dir, designated separately); provision those two.
    let provisioned: { ok: boolean; error?: string } = { ok: true };
    if (d.tier === "hot" || d.tier === "warm") {
      provisioned = await ensureTablespace(ts, d.mountPath);
      tablespaces[ts] = provisioned;
    }
    await db.execute(sql`
      INSERT INTO storage_disk_tiers (node_id, mount_path, tier, iops, iops_class, tablespace, measured, enabled, updated_at)
      VALUES (${nodeId}, ${d.mountPath}, ${d.tier}, ${Math.round(d.iops)}, ${d.iopsClass},
              ${(d.tier === "hot" || d.tier === "warm") && provisioned.ok ? ts : null}, ${false}, ${true}, now())
      ON CONFLICT (node_id, mount_path) DO UPDATE SET
        tier = EXCLUDED.tier, iops = EXCLUDED.iops, iops_class = EXCLUDED.iops_class,
        tablespace = EXCLUDED.tablespace, updated_at = now()
    `);
  }
  return { designations, tablespaces };
}

export const DISK_TIERS_HOT_DAYS = Math.max(1, parseInt(process.env.STORAGE_DISK_TIERS_HOT_DAYS || "2", 10) || 2);

/**
 * Age daily partitions down from the hot disk to the warm disk once they fall
 * outside the hot window: any `security_logs_YYYY_MM_DD` partition older than
 * DISK_TIERS_HOT_DAYS that isn't already on the warm tablespace is `SET TABLESPACE`d
 * onto it. No-op when the feature is off or the warm tablespace isn't provisioned.
 * Best-effort and idempotent (a partition already on warm is skipped). Note: moving a
 * partition's tablespace rewrites it and takes a lock, so this runs on the nightly
 * partition cadence, not the hot path.
 */
export async function ageOutHotPartitions(hotRetentionDays = DISK_TIERS_HOT_DAYS): Promise<{ moved: string[]; errors: Record<string, string> }> {
  const moved: string[] = [];
  const errors: Record<string, string> = {};
  if (!DISK_TIERS_ENABLED) return { moved, errors };
  const warmTs = tablespaceNameForTier("warm");
  try {
    const [{ exists }] = await db.execute(sql`
      SELECT EXISTS(SELECT 1 FROM pg_tablespace WHERE spcname = ${warmTs}) AS exists
    `) as any;
    if (!exists) return { moved, errors }; // no warm disk provisioned → nothing to age
    const cutoff = new Date(Date.now() - hotRetentionDays * 86_400_000);
    // Fixed-width zero-padded names → lexical compare equals chronological compare.
    const cutoffName = `security_logs_${cutoff.toISOString().slice(0, 10).replace(/-/g, "_")}`;
    const rows = await db.execute(sql`
      SELECT c.relname AS name, ts.spcname AS tablespace
      FROM pg_class c
      JOIN pg_inherits inh ON inh.inhrelid = c.oid
      JOIN pg_class p ON p.oid = inh.inhparent AND p.relname = 'security_logs'
      LEFT JOIN pg_tablespace ts ON ts.oid = c.reltablespace
      WHERE c.relname ~ '^security_logs_[0-9]{4}_[0-9]{2}_[0-9]{2}$'
    `) as any;
    for (const r of (rows.rows ?? [])) {
      const name = r.name as string;
      if (name >= cutoffName) continue;        // still inside the hot window
      if (r.tablespace === warmTs) continue;   // already on the warm disk
      const res = await relocatePartitionToTier(name, "warm");
      if (res.ok) moved.push(name);
      else if (res.error) errors[name] = res.error;
    }
    if (moved.length) dlog.info(`Aged ${moved.length} partition(s) hot→warm: ${moved.join(", ")}`);
  } catch (err: any) {
    dlog.warn(`ageOutHotPartitions failed: ${err?.message ?? String(err)}`);
  }
  return { moved, errors };
}

/** List the current disk-tier designations (for the admin UI/API). */
export async function listDiskTiers(nodeId?: string): Promise<any[]> {
  try {
    await ensureRegistry();
    const rows = await db.execute(sql`
      SELECT id, node_id, mount_path, tier, iops, iops_class, tablespace, measured, enabled, updated_at
      FROM storage_disk_tiers
      ${nodeId ? sql`WHERE node_id = ${nodeId}` : sql``}
      ORDER BY iops DESC
    `) as any;
    return rows.rows ?? [];
  } catch { return []; }
}
