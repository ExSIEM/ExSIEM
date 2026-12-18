/**
 * When will the database's disk be full?
 *
 * The capacity history already knows how fast the database grows. Nothing set
 * that against the disk it grows on. "Disk space" in System Health measures
 * the disk ExSIEM is installed on, at this moment — and a full PostgreSQL disk
 * is what actually stops a SIEM: every insert fails, and the ingest spool
 * fills behind it. With 37 days of logs kept in PostgreSQL by default
 * (shared/tierDefaults.ts) it matters more than it did at seven.
 *
 * This reads the free space on the disk PostgreSQL's data directory is on and
 * divides it by the measured growth: "at this rate the database's disk is
 * full in about N days". It warns at 30 days and is critical at 7.
 *
 * It can only see a disk on this host. With PostgreSQL on another machine, or
 * a role that may not read `data_directory` and a data directory in no usual
 * place, it says it cannot see the disk — it does not report the wrong disk's
 * free space as the database's. `DB_DISK_PATH` names the path when it has to
 * be told.
 *
 * `dbDiskForecast` is pure.
 */
import { promises as fsp } from "fs";

export const DB_DISK_WARN_DAYS = 30;
export const DB_DISK_CRITICAL_DAYS = 7;
const USUAL_DATA_DIRS = ["/var/lib/postgresql", "/var/lib/pgsql", "/var/lib/postgres"];

export interface DbDisk { path: string; freeMb: number; totalMb: number; how: "DB_DISK_PATH" | "data_directory" | "usual location" }
export type DbDiskLookup = { found: true; disk: DbDisk } | { found: false; why: string };

/** Is the database on this machine? Decided from the connection string, never guessed from a path existing. */
export function databaseIsLocal(databaseUrl: string | undefined): boolean | null {
  if (!databaseUrl) return null;
  // A socket directory given as ?host=/path — read before URL parsing, which
  // rejects the empty authority such a connection string has.
  if (/[?&]host=(%2F|\/)/i.test(databaseUrl)) return true;
  try {
    const u = new URL(databaseUrl);
    const sock = u.searchParams.get("host");
    if (sock && sock.startsWith("/")) return true;                       // a unix socket directory
    const h = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    if (h === "") return true;                                           // no host: libpq's default local socket
    return h === "localhost" || h === "127.0.0.1" || h === "::1";
  } catch {
    return null;
  }
}

async function space(path: string): Promise<{ freeMb: number; totalMb: number } | null> {
  try {
    const st: any = await fsp.statfs(path);
    const total = Number(st.blocks) * Number(st.bsize), free = Number(st.bavail) * Number(st.bsize);
    return total > 0 ? { freeMb: free / 1048576, totalMb: total / 1048576 } : null;
  } catch {
    return null;
  }
}

/** Find the disk PostgreSQL's data directory is on, or say why it cannot be seen. */
export async function findDbDisk(o: {
  databaseUrl?: string;
  env?: Record<string, string | undefined>;
  dataDirectory?: () => Promise<string | null>;
  usualDirs?: readonly string[];
}): Promise<DbDiskLookup> {
  const env = o.env ?? process.env;
  const named = (env.DB_DISK_PATH ?? "").trim();
  if (named) {
    const s = await space(named);
    return s ? { found: true, disk: { path: named, ...s, how: "DB_DISK_PATH" } } : { found: false, why: `DB_DISK_PATH=${named} cannot be read on this host` };
  }
  const local = databaseIsLocal(o.databaseUrl ?? env.DATABASE_URL);
  if (local !== true) {
    return { found: false, why: local === false
      ? "PostgreSQL is on another host, so its disk cannot be seen from here — watch free space on the database server, or set DB_DISK_PATH if its volume is mounted on this one"
      : "DATABASE_URL could not be read to tell where PostgreSQL is" };
  }
  const dir = o.dataDirectory ? await o.dataDirectory().catch(() => null) : null;
  if (dir) {
    const s = await space(dir);
    if (s) return { found: true, disk: { path: dir, ...s, how: "data_directory" } };
  }
  for (const d of o.usualDirs ?? USUAL_DATA_DIRS) {
    const s = await space(d);
    if (s) return { found: true, disk: { path: d, ...s, how: "usual location" } };
  }
  return { found: false, why: "PostgreSQL is on this host but its data directory could not be found (the database role may not read data_directory, and it is in none of the usual places) — set DB_DISK_PATH to it" };
}

export interface DbDiskForecast {
  status: "ok" | "warning" | "critical" | "not_verified";
  title: string;
  message: string;
  daysToFull: number | null;
}

const gb = (mb: number) => (mb / 1024).toFixed(mb >= 10240 ? 0 : 1);
const span = (days: number) => (days < 1 ? "less than a day" : days < 21 ? `about ${Math.floor(days)} day${Math.floor(days) === 1 ? "" : "s"}` : days < 120 ? `about ${Math.round(days / 7)} weeks` : `about ${Math.round(days / 30)} months`);

/**
 * The verdict. `growth` is the database's measured growth: megabytes a day
 * when rising, 0 when flat, null when there is not yet a week of history.
 */
export function dbDiskForecast(lookup: DbDiskLookup, growth: { perDayMb: number | null; haveDays: number; dbMb: number | null }): DbDiskForecast {
  if (!lookup.found) return { status: "not_verified", title: "The database's disk cannot be seen", message: `Cannot say when the database's disk will fill: ${lookup.why}.`, daysToFull: null };
  const d = lookup.disk;
  const freePct = (d.freeMb / d.totalMb) * 100;
  const where = `The database's disk (${d.path}) has ${gb(d.freeMb)} GB free of ${gb(d.totalMb)} GB (${Math.round(freePct)}%)`;
  const size = growth.dbMb !== null ? `; the database is ${gb(growth.dbMb)} GB` : "";
  // Nearly full is nearly full whatever the trend says.
  if (freePct < 5 || d.freeMb < 1024) {
    return { status: "critical", title: "The database's disk is almost full", message: `${where}${size}. When it fills, PostgreSQL stops accepting writes and logs wait in the ingest spool until space is freed. Add space now.`, daysToFull: growth.perDayMb && growth.perDayMb > 0 ? d.freeMb / growth.perDayMb : null };
  }
  if (growth.perDayMb === null) {
    return { status: "ok", title: "The database's disk has room; no forecast yet", message: `${where}${size}. A forecast of when it fills needs a week of growth history; this server has ${growth.haveDays} day${growth.haveDays === 1 ? "" : "s"}.`, daysToFull: null };
  }
  if (!(growth.perDayMb > 0)) {
    return { status: "ok", title: "The database's disk is not filling", message: `${where}${size}, and the database has not grown measurably over the last ${growth.haveDays} days.`, daysToFull: null };
  }
  const days = d.freeMb / growth.perDayMb;
  const rate = `the database is growing by about ${gb(growth.perDayMb)} GB a day over the last ${growth.haveDays} days`;
  const tail = `At this rate the disk is full in ${span(days)}.`;
  if (days < DB_DISK_CRITICAL_DAYS) {
    return { status: "critical", title: `The database's disk will be full in ${span(days)}`, message: `${where}${size}, and ${rate}. ${tail} When it fills, PostgreSQL stops accepting writes and logs wait in the ingest spool. Add space, or shorten how long logs stay in PostgreSQL (the retention policy's warm window).`, daysToFull: days };
  }
  if (days < DB_DISK_WARN_DAYS) {
    return { status: "warning", title: `The database's disk will be full in ${span(days)}`, message: `${where}${size}, and ${rate}. ${tail} Plan more space, or a shorter warm window in the retention policy.`, daysToFull: days };
  }
  return { status: "ok", title: "The database's disk has room", message: `${where}${size}, and ${rate}. ${tail}`, daysToFull: days };
}

/** The forecast as it stands now, from the stored capacity history and the live disk. */
export async function readDbDiskForecast(): Promise<DbDiskForecast & { path: string | null }> {
  const { readCapacityTrends } = await import("./growthHistory");
  const { db } = await import("./db");
  const { sql } = await import("drizzle-orm");
  const lookup = await findDbDisk({
    dataDirectory: async () => {
      const r: any = await db.execute(sql`SELECT current_setting('data_directory', true) AS d`);
      const v = (r.rows ?? r)[0]?.d;
      return typeof v === "string" && v ? v : null;
    },
  });
  const t = await readCapacityTrends();
  const tr = t?.database;
  const growth = {
    perDayMb: !tr || tr.status === "short" ? null : tr.status === "flat" ? 0 : tr.perDay,
    haveDays: tr?.haveDays ?? 0,
    dbMb: t?.latest?.dbMb ?? null,
  };
  return { ...dbDiskForecast(lookup, growth), path: lookup.found ? lookup.disk.path : null };
}
