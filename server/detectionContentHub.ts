/**
 * ExSIEM Detection Content Hub
 *
 * Scheduled import of community detection content (Sigma today) from remote
 * sources, so a deployment's detection library tracks upstream instead of being
 * whatever someone last pasted into the Sigma import box.
 *
 * Modelled deliberately on `threatIntelHub`: a source is a URL + optional
 * credential + poll interval, fetched through the same SSRF-guarded,
 * byte-budgeted path, with an injectable fetch seam so the poll logic is
 * testable without network.
 *
 * Three properties this subsystem is built around, because remote detection
 * content is a different risk class from remote *indicator* content:
 *
 *  1. IMPORTED RULES ARRIVE DISABLED. A correlation rule is executable content:
 *     it creates alerts, which drive offenses, notifications and SOAR playbooks.
 *     Anything pulled from the internet on a timer must be reviewed by a human
 *     before it can fire. `autoEnableRules` exists for operators who genuinely
 *     want an auto-updating library, and is off by default. (The interactive
 *     `POST /api/sigma/import` path is unchanged — a person pasting a rule is a
 *     deliberate act.)
 *  2. PROVENANCE AND LICENCE ARE RECORDED PER RULE. Community detections carry
 *     per-rule licences that are not all compatible with each other or with this
 *     product: Sigma content is typically DRL, while some vendors' rules are
 *     under licences that forbid redistribution. Content is therefore imported
 *     at RUNTIME into the operator's own database and never vendored into this
 *     repository, and every imported rule records where it came from and under
 *     what licence so that question stays answerable later.
 *  3. A SOURCE CANNOT BE USED TO PROBE THE INTERNAL NETWORK. The URL is
 *     operator-supplied and fetched by the server, so it goes through
 *     `isAllowedFetchUrl` on every poll — not merely at the time it was added.
 */

import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { isAllowedFetchUrl, encryptField, decryptField, isEncrypted } from "./security";
import { importSigmaRules } from "./sigmaImporter";

const log = createChildLogger("detection-content");

// ── Limits ───────────────────────────────────────────────────────────────────
const SOURCE_FETCH_TIMEOUT_MS = 30_000;
// Detection packs are text; 20 MB is far above any single-file Sigma pack while
// still bounding what a hostile endpoint can make this process buffer.
const SOURCE_MAX_BYTES = 20 * 1024 * 1024;
const CYCLE_INTERVAL_MS = 60 * 60 * 1000; // hourly sweep; per-source interval gates the actual poll
const MIN_POLL_INTERVAL_MINUTES = 15;

export type DetectionContentFormat = "sigma";

export interface DetectionContentSource {
  id: string;
  tenantId: string;
  name: string;
  url: string;
  format: DetectionContentFormat;
  /** Licence the operator asserts this source's content carries (recorded per rule). */
  licence: string | null;
  isEnabled: boolean;
  /** OFF by default: imported rules stay disabled until a human enables them. */
  autoEnableRules: boolean;
  pollIntervalMinutes: number;
  apiKey?: string | null;
  lastPolledAt: Date | null;
  lastStatus: string | null;
  lastError: string | null;
  rulesImported: number;
}

// ── Table (lazily created — same pattern as backup_records / attack_chains) ───
let _tableReady = false;
let _tableInit: Promise<void> | null = null;

export async function ensureDetectionContentTable(): Promise<void> {
  if (_tableReady) return;
  if (!_tableInit) {
    _tableInit = db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:detection_content_sources'))`);
      await tx.execute(sql`
        CREATE TABLE IF NOT EXISTS detection_content_sources (
          id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
          tenant_id TEXT NOT NULL,
          name TEXT NOT NULL,
          url TEXT NOT NULL,
          format TEXT NOT NULL DEFAULT 'sigma',
          licence TEXT,
          is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
          auto_enable_rules BOOLEAN NOT NULL DEFAULT FALSE,
          poll_interval_minutes INTEGER NOT NULL DEFAULT 1440,
          api_key TEXT,
          last_polled_at TIMESTAMPTZ,
          last_status TEXT,
          last_error TEXT,
          rules_imported INTEGER NOT NULL DEFAULT 0,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
      `);
      await tx.execute(sql`CREATE INDEX IF NOT EXISTS idx_detection_content_tenant ON detection_content_sources (tenant_id)`);
      // One source per URL per tenant: re-adding the same pack must update it
      // rather than create a second poller writing the same rules.
      await tx.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS idx_detection_content_tenant_url ON detection_content_sources (tenant_id, url)`);
    }).then(() => { _tableReady = true; })
      .catch((e: any) => { _tableInit = null; throw e; });
  }
  await _tableInit;
}

function rowToSource(r: any): DetectionContentSource {
  return {
    id: r.id,
    tenantId: r.tenant_id,
    name: r.name,
    url: r.url,
    format: (r.format || "sigma") as DetectionContentFormat,
    licence: r.licence ?? null,
    isEnabled: r.is_enabled !== false,
    autoEnableRules: r.auto_enable_rules === true,
    pollIntervalMinutes: Number(r.poll_interval_minutes) || 1440,
    // Decrypt only for use; never returned to a client (see toSafeSource).
    apiKey: r.api_key ? (isEncrypted(r.api_key) ? decryptField(r.api_key) : r.api_key) : null,
    lastPolledAt: r.last_polled_at ? new Date(r.last_polled_at) : null,
    lastStatus: r.last_status ?? null,
    lastError: r.last_error ?? null,
    rulesImported: Number(r.rules_imported) || 0,
  };
}

/** Strip the credential before a source is returned over the API. */
export function toSafeSource(s: DetectionContentSource): Omit<DetectionContentSource, "apiKey"> & { hasApiKey: boolean } {
  const { apiKey, ...rest } = s;
  return { ...rest, hasApiKey: Boolean(apiKey) };
}

// ── CRUD ─────────────────────────────────────────────────────────────────────

export async function getSources(tenantId: string): Promise<DetectionContentSource[]> {
  await ensureDetectionContentTable();
  const r: any = await db.execute(sql`
    SELECT * FROM detection_content_sources WHERE tenant_id = ${tenantId} ORDER BY name
  `);
  return (r.rows ?? r).map(rowToSource);
}

export async function addSource(
  tenantId: string,
  src: {
    name: string; url: string; format?: DetectionContentFormat; licence?: string | null;
    autoEnableRules?: boolean; pollIntervalMinutes?: number; apiKey?: string | null;
  },
): Promise<DetectionContentSource> {
  await ensureDetectionContentTable();
  // Reject at write time as well as poll time, so a bad URL fails where the
  // operator can see it rather than silently never polling.
  if (!isAllowedFetchUrl(src.url)) {
    throw Object.assign(new Error("Source URL must be a public HTTP/HTTPS URL"), { code: "URL_NOT_ALLOWED" });
  }
  const interval = Math.max(MIN_POLL_INTERVAL_MINUTES, Number(src.pollIntervalMinutes) || 1440);
  const r: any = await db.execute(sql`
    INSERT INTO detection_content_sources
      (tenant_id, name, url, format, licence, auto_enable_rules, poll_interval_minutes, api_key)
    VALUES (${tenantId}, ${src.name}, ${src.url}, ${src.format ?? "sigma"}, ${src.licence ?? null},
            ${src.autoEnableRules === true}, ${interval},
            ${src.apiKey ? encryptField(src.apiKey) : null})
    ON CONFLICT (tenant_id, url) DO UPDATE SET
      name = EXCLUDED.name, format = EXCLUDED.format, licence = EXCLUDED.licence,
      auto_enable_rules = EXCLUDED.auto_enable_rules,
      poll_interval_minutes = EXCLUDED.poll_interval_minutes,
      api_key = COALESCE(EXCLUDED.api_key, detection_content_sources.api_key),
      updated_at = now()
    RETURNING *
  `);
  return rowToSource((r.rows ?? r)[0]);
}

export async function removeSource(tenantId: string, id: string): Promise<boolean> {
  await ensureDetectionContentTable();
  const r: any = await db.execute(sql`
    DELETE FROM detection_content_sources WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id
  `);
  return (r.rows ?? r).length > 0;
}

export async function setSourceEnabled(tenantId: string, id: string, isEnabled: boolean): Promise<boolean> {
  await ensureDetectionContentTable();
  const r: any = await db.execute(sql`
    UPDATE detection_content_sources SET is_enabled = ${isEnabled}, updated_at = now()
    WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id
  `);
  return (r.rows ?? r).length > 0;
}

// ── Fetch ────────────────────────────────────────────────────────────────────

/**
 * Fetch a source body. The SSRF guard is applied HERE, on every poll, not only
 * when the source was added — DNS for an operator-supplied hostname can change
 * to point at internal space after the fact.
 */
export async function fetchSourceBody(source: DetectionContentSource): Promise<string> {
  if (!isAllowedFetchUrl(source.url)) {
    throw new Error("Source URL is not allowed (must be a public HTTP/HTTPS URL)");
  }
  const headers: Record<string, string> = { Accept: "text/plain, application/x-yaml, text/yaml, */*" };
  if (source.apiKey) headers.Authorization = `Bearer ${source.apiKey}`;

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), SOURCE_FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(source.url, { headers, signal: ac.signal, redirect: "follow" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);

    // Stream against a byte budget so a hostile or accidentally-huge endpoint
    // cannot exhaust process memory.
    const reader = (res.body as any)?.getReader?.();
    if (!reader) {
      const text = await res.text();
      if (text.length > SOURCE_MAX_BYTES) throw new Error(`Source body exceeds ${SOURCE_MAX_BYTES} bytes`);
      return text;
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > SOURCE_MAX_BYTES) {
        try { await reader.cancel(); } catch { /* already gone */ }
        throw new Error(`Source body exceeds ${SOURCE_MAX_BYTES} bytes`);
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
  } finally {
    clearTimeout(timer);
  }
}

// ── Poll ─────────────────────────────────────────────────────────────────────

export interface PollSourceDeps { fetchBody?: (s: DetectionContentSource) => Promise<string> }

/** True when this source is due, given its own interval. */
export function sourceIsDue(source: DetectionContentSource, nowMs = Date.now()): boolean {
  if (!source.isEnabled) return false;
  if (!source.lastPolledAt) return true;
  return nowMs - source.lastPolledAt.getTime() >= source.pollIntervalMinutes * 60_000;
}

export async function pollSource(
  source: DetectionContentSource,
  deps: PollSourceDeps = {},
): Promise<{ imported: number; skipped: number; errors: string[] }> {
  const fetchBody = deps.fetchBody ?? fetchSourceBody;
  let body: string;
  try {
    body = await fetchBody(source);
  } catch (err: any) {
    const message = err?.message ?? String(err);
    await db.execute(sql`
      UPDATE detection_content_sources
      SET last_polled_at = now(), last_status = 'error', last_error = ${message.slice(0, 500)}, updated_at = now()
      WHERE id = ${source.id}
    `);
    log.warn(`Detection source "${source.name}" fetch failed: ${message}`);
    return { imported: 0, skipped: 0, errors: [message] };
  }

  // Imported rules are DISABLED unless the operator opted this source in.
  // Provenance travels with each rule so "where did this rule come from, and
  // under what licence" stays answerable after the fact.
  const result = await importSigmaRules(body, source.tenantId, {
    isEnabled: source.autoEnableRules === true,
    provenance: {
      sourceId: source.id,
      sourceName: source.name,
      sourceUrl: source.url,
      licence: source.licence ?? null,
      importedAt: new Date().toISOString(),
    },
  });

  await db.execute(sql`
    UPDATE detection_content_sources
    SET last_polled_at = now(),
        last_status = ${result.errors.length > 0 ? "partial" : "ok"},
        last_error = ${result.errors.length > 0 ? result.errors.slice(0, 3).join("; ").slice(0, 500) : null},
        rules_imported = rules_imported + ${result.imported},
        updated_at = now()
    WHERE id = ${source.id}
  `);

  if (result.imported > 0) {
    log.info(`Imported ${result.imported} rule(s) from "${source.name}"`, {
      sourceId: source.id, skipped: result.skipped,
      enabled: source.autoEnableRules === true,
    });
  }
  return result;
}

export async function runDetectionContentCycle(
  tenantIdFilter?: string,
): Promise<{ sources: number; imported: number }> {
  await ensureDetectionContentTable();
  const r: any = tenantIdFilter
    ? await db.execute(sql`SELECT * FROM detection_content_sources WHERE tenant_id = ${tenantIdFilter} AND is_enabled = TRUE`)
    : await db.execute(sql`SELECT * FROM detection_content_sources WHERE is_enabled = TRUE`);

  const sources = (r.rows ?? r).map(rowToSource).filter((s: DetectionContentSource) => sourceIsDue(s));
  let imported = 0;
  for (const source of sources) {
    try {
      const res = await pollSource(source);
      imported += res.imported;
    } catch (err: any) {
      // One bad source must not stop the sweep.
      log.error(`Detection source "${source.name}" cycle error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }
  return { sources: sources.length, imported };
}

// ── Scheduler ────────────────────────────────────────────────────────────────
// Started under onBecomeLeader (index.ts) — this writes shared rows, so running
// it on every worker would poll each source N times and race the same inserts.
let _timer: NodeJS.Timeout | null = null;

export function startDetectionContentHub(): void {
  if (_timer) return; // double-start guard: a second call would orphan the prior handle
  const cycle = () => {
    runDetectionContentCycle().catch((e: any) =>
      log.error(`Detection content cycle failed: ${e?.message ?? String(e)}`, { stack: e?.stack }));
  };
  _timer = setInterval(cycle, CYCLE_INTERVAL_MS);
  _timer.unref?.();
  log.info("Detection content hub started (hourly sweep; per-source interval governs each poll)");
}

export function stopDetectionContentHub(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}
