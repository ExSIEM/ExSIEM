/**
 * MaxMind GeoIP integration.
 *
 * Lets an operator link a MaxMind (GeoLite2) license and sync the GeoIP
 * database into Postgres so IP enrichment can resolve country / city / coords
 * from a local table instead of the rate-limited ip-api.com fallback.
 *
 * Data model:
 *   - License config lives in `system_settings` (key/value). The license key
 *     is stored encrypted (AES-256-GCM via encryptField); the account id and
 *     edition are stored in clear. Sync status is a JSON blob.
 *   - Network rows live in `geoip_networks` (native `cidr` column + GiST index)
 *     so a lookup is a single most-specific-match query that works for IPv4
 *     and IPv6 alike.
 *
 * Sync sources:
 *   - Download the GeoLite2 *-CSV.zip from MaxMind using the linked license
 *     (the default), OR
 *   - Load a local .zip / .csv already on disk (air-gapped installs, and how
 *     the feature is tested without shipping a real license key).
 *
 * #StumpIndustriesLLC;)
 */
import { unzipSync } from "fflate";
import fs from "fs";
import { createHash } from "crypto";
import path from "path";
import { pool, db } from "./db";
import { sql } from "drizzle-orm";
import { encryptField, decryptField } from "./security";
import { createChildLogger } from "./logger";

const log = createChildLogger("maxmind");

// ── Config keys in system_settings ──────────────────────────────────────────
const K_ACCOUNT = "maxmind.account_id";
const K_LICENSE = "maxmind.license_key"; // encrypted
const K_EDITION = "maxmind.edition_id";
const K_ENABLED = "maxmind.enabled";
const K_STATUS = "maxmind.sync_status"; // JSON

const DEFAULT_EDITION = "GeoLite2-City";
const VALID_EDITIONS = new Set(["GeoLite2-City", "GeoLite2-Country"]);

export interface MaxmindConfig {
  accountId: string | null;
  editionId: string;
  enabled: boolean;
  hasLicense: boolean;
  syncStatus: SyncStatus;
}

export interface SyncStatus {
  state: "never" | "syncing" | "success" | "error";
  lastSyncAt: string | null;
  networkCount: number;
  editionId: string | null;
  buildEpoch: number | null;
  durationMs: number | null;
  error: string | null;
  /** SHA-256 of the archive last loaded from MaxMind; the automatic refresh skips a download whose checksum is this. */
  archiveSha256?: string | null;
  /** When MaxMind was last asked whether its database changed (server/geoipAutoSync.ts). */
  lastCheckedAt?: string | null;
  /** What the last automatic check did, in a sentence; null when none has run. */
  lastCheckNote?: string | null;
}

const EMPTY_STATUS: SyncStatus = {
  state: "never", lastSyncAt: null, networkCount: 0,
  editionId: null, buildEpoch: null, durationMs: null, error: null,
};

let _tableReady = false;
let _syncing = false;

// Consumers (ipReputationEngine, alertEnrichmentPipeline) register a callback
// to drop their per-IP geo caches when a sync lands new data — otherwise a
// negative cache entry from a lookup made before the first sync would keep
// returning "not found" for up to the cache TTL. Kept as a registry so this
// module never imports its consumers (avoids an import cycle).
const _onSyncComplete: Array<() => void> = [];
export function onSyncComplete(cb: () => void): void { _onSyncComplete.push(cb); }
function fireSyncComplete(): void {
  for (const cb of _onSyncComplete) { try { cb(); } catch { /* best-effort */ } }
}

// ── Table bootstrap (runtime, so it works without a drizzle-kit migration) ───
export async function ensureGeoipTable(): Promise<void> {
  if (_tableReady) return;
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS geoip_networks (
      network         cidr NOT NULL,
      country_code    varchar(2),
      country_name    text,
      city            text,
      latitude        double precision,
      longitude       double precision,
      accuracy_radius integer,
      source          text NOT NULL DEFAULT 'maxmind',
      synced_at       timestamptz NOT NULL DEFAULT now()
    )
  `);
  // GiST index on the cidr enables fast most-specific "network contains ip"
  // lookups (network >>= ip). btree on network can't answer containment.
  await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_geoip_network ON geoip_networks USING gist (network inet_ops)`);
  _tableReady = true;
}

// ── system_settings helpers ─────────────────────────────────────────────────
async function getSetting(key: string): Promise<string | null> {
  const { rows } = await pool.query("SELECT value FROM system_settings WHERE key = $1", [key]);
  return rows[0]?.value ?? null;
}
async function setSetting(key: string, value: string): Promise<void> {
  await pool.query(
    `INSERT INTO system_settings (key, value, updated_at) VALUES ($1, $2, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [key, value],
  );
}

async function readStatus(): Promise<SyncStatus> {
  const raw = await getSetting(K_STATUS);
  if (!raw) return { ...EMPTY_STATUS };
  try { return { ...EMPTY_STATUS, ...JSON.parse(raw) }; } catch { return { ...EMPTY_STATUS }; }
}
async function writeStatus(patch: Partial<SyncStatus>): Promise<SyncStatus> {
  const next = { ...(await readStatus()), ...patch };
  await setSetting(K_STATUS, JSON.stringify(next));
  return next;
}

// ── Config API ──────────────────────────────────────────────────────────────
export async function getConfig(): Promise<MaxmindConfig> {
  const [accountId, license, edition, enabled, syncStatus] = await Promise.all([
    getSetting(K_ACCOUNT), getSetting(K_LICENSE), getSetting(K_EDITION),
    getSetting(K_ENABLED), readStatus(),
  ]);
  return {
    accountId: accountId || null,
    editionId: edition || DEFAULT_EDITION,
    enabled: enabled === "true",
    hasLicense: !!license,
    syncStatus,
  };
}

export async function saveConfig(input: {
  accountId?: string | null;
  licenseKey?: string | null;
  editionId?: string | null;
  enabled?: boolean;
}): Promise<MaxmindConfig> {
  if (input.editionId != null) {
    if (!VALID_EDITIONS.has(input.editionId)) {
      throw new Error(`Unsupported edition "${input.editionId}". Use one of: ${[...VALID_EDITIONS].join(", ")}`);
    }
    await setSetting(K_EDITION, input.editionId);
  }
  if (input.accountId !== undefined) {
    await setSetting(K_ACCOUNT, (input.accountId ?? "").trim());
  }
  // Only overwrite the license when a non-empty value is supplied, so a config
  // save from a UI that shows "***" doesn't wipe the stored key.
  if (input.licenseKey != null && input.licenseKey.trim() && input.licenseKey !== "***") {
    await setSetting(K_LICENSE, encryptField(input.licenseKey.trim()));
  }
  if (input.enabled !== undefined) {
    await setSetting(K_ENABLED, input.enabled ? "true" : "false");
  }
  return getConfig();
}

async function getLicenseKey(): Promise<string | null> {
  const enc = await getSetting(K_LICENSE);
  if (!enc) return null;
  try { return decryptField(enc); } catch { return null; }
}

// download.maxmind.com permalink: needs only the license key. suffix=zip gives
// the CSV bundle; suffix=zip.sha256 gives the checksum (used to probe availability).
function downloadUrl(editionId: string, licenseKey: string, suffix = "zip"): string {
  const q = new URLSearchParams({ edition_id: `${editionId}-CSV`, license_key: licenseKey, suffix });
  return `https://download.maxmind.com/app/geoip_download?${q.toString()}`;
}

// ── Test / validate the linked license ───────────────────────────────────────
export async function testLicense(): Promise<{ ok: boolean; message: string; status?: number }> {
  const [licenseKey, cfg] = await Promise.all([getLicenseKey(), getConfig()]);
  if (!licenseKey) return { ok: false, message: "No MaxMind license key linked. Save a license first." };
  try {
    // Fetch the small .sha256 checksum rather than the full DB — cheap, and it
    // 200s only when the license is valid and entitled to the edition.
    const resp = await fetch(downloadUrl(cfg.editionId, licenseKey, "zip.sha256"), {
      method: "GET", redirect: "follow", signal: AbortSignal.timeout(15_000),
    });
    if (resp.ok) return { ok: true, message: `License valid; entitled to ${cfg.editionId}.`, status: resp.status };
    if (resp.status === 401) return { ok: false, message: "MaxMind rejected the license key (401 Unauthorized). Check the key.", status: 401 };
    if (resp.status === 404) return { ok: false, message: `License is valid but not entitled to ${cfg.editionId} (404).`, status: 404 };
    return { ok: false, message: `MaxMind returned HTTP ${resp.status}.`, status: resp.status };
  } catch (err: any) {
    return { ok: false, message: `Could not reach MaxMind: ${err?.message ?? String(err)}` };
  }
}

/** The checksum MaxMind publishes for the current archive of the linked edition (a few bytes; needs the license). */
export async function remoteArchiveSha256(): Promise<{ ok: true; sha256: string } | { ok: false; message: string }> {
  const [licenseKey, cfg] = await Promise.all([getLicenseKey(), getConfig()]);
  if (!licenseKey) return { ok: false, message: "no MaxMind license key is linked" };
  try {
    const resp = await fetch(downloadUrl(cfg.editionId, licenseKey, "zip.sha256"), { method: "GET", redirect: "follow", signal: AbortSignal.timeout(15_000) });
    if (!resp.ok) return { ok: false, message: resp.status === 401 ? "MaxMind rejected the license key (401)" : `MaxMind returned HTTP ${resp.status} for the checksum` };
    const m = /\b[0-9a-f]{64}\b/i.exec((await resp.text()).slice(0, 4096));
    return m ? { ok: true, sha256: m[0].toLowerCase() } : { ok: false, message: "MaxMind's checksum response held no SHA-256" };
  } catch (err: any) {
    return { ok: false, message: `could not reach MaxMind: ${err?.message ?? String(err)}` };
  }
}

/** Record what an automatic check did without touching the sync result itself. */
export async function noteAutoCheck(note: string): Promise<SyncStatus> {
  return writeStatus({ lastCheckedAt: new Date().toISOString(), lastCheckNote: note });
}

// ── CSV parsing ──────────────────────────────────────────────────────────────
// RFC-4180-ish: handles double-quoted fields with embedded commas and "" escapes.
function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQ = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (inQ) {
      if (c === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; } else { inQ = false; }
      } else cur += c;
    } else if (c === '"') {
      inQ = true;
    } else if (c === ",") {
      out.push(cur); cur = "";
    } else cur += c;
  }
  out.push(cur);
  return out;
}

function csvRows(buf: Buffer): { header: string[]; rows: () => Generator<string[]> } {
  const text = buf.toString("utf8");
  const lines = text.split(/\r?\n/);
  const header = parseCsvLine(lines[0] ?? "");
  return {
    header,
    *rows() {
      for (let i = 1; i < lines.length; i++) {
        if (!lines[i]) continue;
        yield parseCsvLine(lines[i]);
      }
    },
  };
}

function colIndex(header: string[], name: string): number {
  return header.indexOf(name);
}

// ── Sync ──────────────────────────────────────────────────────────────────────
export async function sync(opts: { fromFile?: string } = {}): Promise<SyncStatus> {
  if (_syncing) throw new Error("A MaxMind sync is already in progress.");
  _syncing = true;
  const started = Date.now();
  try {
    await ensureGeoipTable();
    const cfg = await getConfig();
    await writeStatus({ state: "syncing", error: null });

    let zipBuf: Buffer;
    let downloaded = false;
    if (opts.fromFile) {
      // Confine the offline-load path to a single import directory. Without this,
      // an admin could point fromFile at any file on the host (weak LFI building
      // block via an HTTP param). The operator drops the GeoLite2 zip under
      // GEOIP_IMPORT_DIR (default <cwd>/data/geoip) and passes a name/relative
      // path resolved against it; anything escaping the base is rejected.
      const baseDir = path.resolve(process.env.GEOIP_IMPORT_DIR || path.join(process.cwd(), "data", "geoip"));
      const resolved = path.resolve(baseDir, opts.fromFile);
      if (resolved !== baseDir && !resolved.startsWith(baseDir + path.sep)) {
        throw new Error("fromFile must resolve inside the GeoIP import directory");
      }
      if (!fs.existsSync(resolved)) throw new Error(`File not found under import dir: ${opts.fromFile}`);
      zipBuf = fs.readFileSync(resolved);
    } else {
      const licenseKey = await getLicenseKey();
      if (!licenseKey) throw new Error("No MaxMind license key linked. Save a license or pass a local file.");
      log.info(`Downloading ${cfg.editionId}-CSV from MaxMind`);
      const resp = await fetch(downloadUrl(cfg.editionId, licenseKey, "zip"), {
        method: "GET", redirect: "follow", signal: AbortSignal.timeout(120_000),
      });
      if (!resp.ok) throw new Error(`MaxMind download failed: HTTP ${resp.status}`);
      // Redirects are followed (MaxMind serves from S3), but only to MaxMind /
      // its S3 origin; and the body is read under the byte budget instead of
      // being buffered whole before the size check.
      const finalHost = (() => { try { return new URL(resp.url || "").hostname; } catch { return ""; } })();
      if (finalHost && !/(^|\.)maxmind\.com$|(^|\.)amazonaws\.com$/i.test(finalHost)) {
        throw new Error(`MaxMind download redirected to an unexpected host: ${finalHost}`);
      }
      const declared = Number(resp.headers.get("content-length") ?? "0");
      if (declared > MAX_ZIP_ARCHIVE_BYTES) throw new Error(`GeoIP archive declares ${declared} bytes — exceeds the ${MAX_ZIP_ARCHIVE_BYTES} cap`);
      const chunks: Buffer[] = [];
      let got = 0;
      const reader = resp.body?.getReader();
      if (!reader) throw new Error("MaxMind download returned no body");
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        got += value.byteLength;
        if (got > MAX_ZIP_ARCHIVE_BYTES) { await reader.cancel().catch(() => {}); throw new Error(`GeoIP archive exceeds the ${MAX_ZIP_ARCHIVE_BYTES} cap (refused mid-download)`); }
        chunks.push(Buffer.from(value));
      }
      zipBuf = Buffer.concat(chunks, got);
      downloaded = true;
    }

    const count = await loadZip(zipBuf, cfg.editionId);
    const status = await writeStatus({
      state: "success", lastSyncAt: new Date().toISOString(), networkCount: count,
      editionId: cfg.editionId, durationMs: Date.now() - started, error: null,
      // A file an operator loaded by hand has no MaxMind checksum to compare with.
      archiveSha256: downloaded ? createHash("sha256").update(zipBuf).digest("hex") : null,
    });
    invalidateAvailability();
    fireSyncComplete(); // let enrichment engines drop stale (incl. negative) geo cache
    log.info(`MaxMind sync complete: ${count} networks (${cfg.editionId}) in ${Date.now() - started}ms`);
    return status;
  } catch (err: any) {
    const msg = err?.message ?? String(err);
    log.error(`MaxMind sync failed: ${msg}`);
    return await writeStatus({ state: "error", error: msg, durationMs: Date.now() - started });
  } finally {
    _syncing = false;
  }
}

// Parse the CSV bundle (Locations + Blocks) and replace geoip_networks rows.
// Uncompressed-size ceiling per CSV entry. Real GeoLite2 City blocks are
// ~250 MB; 1 GB gives ample headroom while refusing a zip bomb before we
// decompress it into memory (getData materializes the whole entry as a Buffer).
const MAX_ZIP_ENTRY_BYTES = 1024 * 1024 * 1024;

// The only entries this loader wants. Everything else in a GeoLite2 archive
// (COPYRIGHT.txt, LICENSE.txt, the .mmdb in some editions) is never decompressed.
const WANTED_ZIP_ENTRY = /(?:Locations-[^/]*|Blocks-IPv[46])\.csv$/;

// Compressed-archive ceiling checked BEFORE the zip is parsed (F-004). The
// per-entry uncompressed cap below only fires once an entry's header is read; a
// crafted archive could still make the parse itself over-allocate. A real
// GeoLite2 City zip is ~60 MB; 512 MB compressed is far beyond any legitimate
// edition and refuses an oversized blob before it is parsed.
const MAX_ZIP_ARCHIVE_BYTES = 512 * 1024 * 1024;

// Reads the wanted entries out of a zip held in memory.
//
// fflate rather than adm-zip, and not only because of GHSA-vwc7-r8mq-g2x9
// (adm-zip >= 0.5.9 <= 0.6.0, NO patched version, so the audit gate can never
// go green while it is a dependency). That advisory is in extractAllTo /
// extractAllToAsync / extractEntryTo — writing to disk through a destination
// symlink — and this loader never called them: it read entries out of a buffer
// and parsed them as CSV, so the finding did not reproduce here. It is still
// the right swap: fflate has NO API that writes to disk, so the whole class is
// structurally absent rather than merely unused, and the size cap now runs in
// the filter, so an oversized entry is refused BEFORE it is decompressed
// instead of after.
// `maxEntryBytes` is a parameter only so the gate can exercise the refusal
// against a small archive; production always uses the constant.
export function readWantedCsvEntries(
  zipBuf: Buffer,
  maxEntryBytes: number = MAX_ZIP_ENTRY_BYTES,
): Record<string, Uint8Array> {
  return unzipSync(new Uint8Array(zipBuf), {
    filter: (f) => {
      if (!WANTED_ZIP_ENTRY.test(f.name)) return false;
      if (f.originalSize > maxEntryBytes) {
        throw new Error(`archive entry ${f.name} is ${f.originalSize} bytes uncompressed — exceeds ${maxEntryBytes} cap (possible zip bomb)`);
      }
      return true;
    },
  });
}

// Zero-copy view of a decompressed entry: these are up to MAX_ZIP_ENTRY_BYTES,
// and Buffer.from(uint8Array) would duplicate every one of them.
const asBuffer = (u8: Uint8Array): Buffer => Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength);

async function loadZip(zipBuf: Buffer, editionId: string): Promise<number> {
  if (zipBuf.length > MAX_ZIP_ARCHIVE_BYTES) {
    throw new Error(`GeoIP archive is ${zipBuf.length} bytes compressed — exceeds ${MAX_ZIP_ARCHIVE_BYTES} cap (refused before parse)`);
  }
  const files = readWantedCsvEntries(zipBuf);
  const names = Object.keys(files);
  const find = (re: RegExp) => names.find((n) => re.test(n));

  const locName = find(/Locations-en\.csv$/) || find(/Locations-.*\.csv$/);
  if (!locName) throw new Error("Locations CSV not found in archive");
  const blockNames = names.filter((n) => /Blocks-IPv[46]\.csv$/.test(n));
  if (blockNames.length === 0) throw new Error("Blocks CSV not found in archive");

  // geoname_id -> { countryCode, countryName, city }
  const loc = csvRows(asBuffer(files[locName]));
  const lGeo = colIndex(loc.header, "geoname_id");
  const lIso = colIndex(loc.header, "country_iso_code");
  const lCountry = colIndex(loc.header, "country_name");
  const lCity = colIndex(loc.header, "city_name"); // -1 for Country edition
  const locations = new Map<string, { cc: string; cn: string; city: string | null }>();
  for (const r of loc.rows()) {
    const id = r[lGeo];
    if (!id) continue;
    locations.set(id, {
      cc: (r[lIso] || "").slice(0, 2),
      cn: r[lCountry] || "",
      city: lCity >= 0 ? (r[lCity] || null) : null,
    });
  }

  // Rebuild the table transactionally so a lookup never sees a half-loaded set.
  const client = await pool.connect();
  let total = 0;
  try {
    // Load into a shadow table and swap in one short transaction: TRUNCATE
    // held ACCESS EXCLUSIVE on geoip_networks for the whole multi-minute load,
    // and every lookup() (reputation + alert enrichment) blocked on it while
    // holding a pool connection.
    await client.query("DROP TABLE IF EXISTS geoip_networks_new");
    await client.query("CREATE TABLE geoip_networks_new (LIKE geoip_networks INCLUDING ALL)");
    await client.query("BEGIN");
    for (const blkName of blockNames) {
      const b = csvRows(asBuffer(files[blkName]));
      const bNet = colIndex(b.header, "network");
      const bGeo = colIndex(b.header, "geoname_id");
      const bRegGeo = colIndex(b.header, "registered_country_geoname_id");
      const bLat = colIndex(b.header, "latitude");
      const bLon = colIndex(b.header, "longitude");
      const bAcc = colIndex(b.header, "accuracy_radius");

      const BATCH = 1000;
      let batch: any[][] = [];
      const flush = async () => {
        if (batch.length === 0) return;
        // Multi-row parameterized insert.
        const vals: string[] = [];
        const params: any[] = [];
        let p = 1;
        for (const row of batch) {
          vals.push(`($${p++}::cidr,$${p++},$${p++},$${p++},$${p++},$${p++},$${p++})`);
          params.push(row[0], row[1], row[2], row[3], row[4], row[5], row[6]);
        }
        await client.query(
          `INSERT INTO geoip_networks_new (network, country_code, country_name, city, latitude, longitude, accuracy_radius) VALUES ${vals.join(",")}`,
          params,
        );
        total += batch.length;
        batch = [];
      };

      for (const r of b.rows()) {
        const network = r[bNet];
        if (!network) continue;
        // GeoLite2-City blocks often carry a blank geoname_id (MaxMind knows
        // only the registered country for that range, not a city). Fall back
        // to registered_country_geoname_id so those networks still resolve to
        // a country instead of being stored with no geo at all.
        const geo = locations.get(r[bGeo]) || (bRegGeo >= 0 ? locations.get(r[bRegGeo]) : undefined);
        const lat = bLat >= 0 && r[bLat] ? Number(r[bLat]) : null;
        const lon = bLon >= 0 && r[bLon] ? Number(r[bLon]) : null;
        const acc = bAcc >= 0 && r[bAcc] ? parseInt(r[bAcc], 10) : null;
        batch.push([
          network,
          geo?.cc || null,
          geo?.cn || null,
          geo?.city || null,
          Number.isFinite(lat as number) ? lat : null,
          Number.isFinite(lon as number) ? lon : null,
          Number.isFinite(acc as number) ? acc : null,
        ]);
        if (batch.length >= BATCH) await flush();
      }
      await flush();
    }
    await client.query("COMMIT");
    await client.query("BEGIN");
    await client.query("DROP TABLE IF EXISTS geoip_networks_old");
    await client.query("ALTER TABLE geoip_networks RENAME TO geoip_networks_old");
    await client.query("ALTER TABLE geoip_networks_new RENAME TO geoip_networks");
    await client.query("COMMIT");
    await client.query("DROP TABLE IF EXISTS geoip_networks_old").catch(() => {});
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    await client.query("DROP TABLE IF EXISTS geoip_networks_new").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
  return total;
}

// ── Lookup ─────────────────────────────────────────────────────────────────────
export interface GeoRow {
  countryCode: string | null;
  countryName: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  network: string;
  source: "maxmind";
}

export async function lookup(ip: string): Promise<GeoRow | null> {
  if (!ip) return null;
  try {
    const { rows } = await pool.query(
      `SELECT network::text AS network, country_code, country_name, city, latitude, longitude
         FROM geoip_networks
        WHERE network >>= $1::inet
        ORDER BY masklen(network) DESC
        LIMIT 1`,
      [ip],
    );
    if (!rows[0]) return null;
    const r = rows[0];
    return {
      countryCode: r.country_code, countryName: r.country_name, city: r.city,
      latitude: r.latitude, longitude: r.longitude, network: r.network, source: "maxmind",
    };
  } catch {
    return null; // invalid inet, table missing, etc. — fall back to other sources
  }
}

// Cheap "is the DB populated and enabled?" gate for the enrichment hot path.
let _availCache = { ok: false, ts: 0 };
export async function isDbGeoAvailable(): Promise<boolean> {
  const now = Date.now();
  if (now - _availCache.ts < 60_000) return _availCache.ok;
  try {
    const enabled = (await getSetting(K_ENABLED)) === "true";
    if (!enabled) { _availCache = { ok: false, ts: now }; return false; }
    await ensureGeoipTable();
    const { rows } = await pool.query("SELECT 1 FROM geoip_networks LIMIT 1");
    const ok = rows.length > 0;
    _availCache = { ok, ts: now };
    return ok;
  } catch {
    _availCache = { ok: false, ts: now };
    return false;
  }
}

export function invalidateAvailability(): void { _availCache = { ok: false, ts: 0 }; }
