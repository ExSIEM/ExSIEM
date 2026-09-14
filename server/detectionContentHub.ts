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
 *  4. THE SOURCE'S CREDENTIAL STAYS ON THE SOURCE'S ORIGIN. A directory source
 *     hands back a listing whose `download_url`s are REMOTE-supplied. The token
 *     the operator registered for `https://git.example` is sent only to
 *     `https://git.example` (scheme + host + port); an entry naming any other
 *     origin is fetched WITHOUT it. See `credentialAllowedFor`.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { isAllowedFetchUrl, encryptField, decryptField, isEncrypted } from "./security";
import { guardedFetch } from "./lib/ssrfGuard";
import { importSigmaRules } from "./sigmaImporter";

const log = createChildLogger("detection-content");

// ── Limits ───────────────────────────────────────────────────────────────────
const SOURCE_FETCH_TIMEOUT_MS = 30_000;
// Detection packs are text; 20 MB is far above any single-file Sigma pack while
// still bounding what a hostile endpoint can make this process buffer.
const SOURCE_MAX_BYTES = 20 * 1024 * 1024;
const CYCLE_INTERVAL_MS = 60 * 60 * 1000; // hourly sweep; per-source interval gates the actual poll
const MIN_POLL_INTERVAL_MINUTES = 15;

export type DetectionContentFormat = "sigma" | "sigma_github_dir";

// A GitHub directory listing can hold hundreds of rule files. Bound how many a
// single poll will pull so one source cannot monopolise a cycle or the API quota.
const MAX_DIR_FILES = 300;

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
/**
 * Parse a GitHub "contents" listing into the raw URLs of its .yml files.
 *
 * Deliberately strict and non-throwing about SHAPE: if the response is not the
 * documented array of `{ name, type, download_url }`, this returns an empty list
 * and the caller reports an error, rather than guessing. A source whose endpoint
 * changed shape must go visibly stale, never silently import the wrong thing.
 */
export function parseGithubDirListing(body: string): string[] {
  let parsed: unknown;
  try { parsed = JSON.parse(body); } catch { return []; }
  if (!Array.isArray(parsed)) return [];
  const out: string[] = [];
  for (const entry of parsed as Array<Record<string, unknown>>) {
    if (!entry || entry.type !== "file") continue;
    const name = typeof entry.name === "string" ? entry.name : "";
    const url = typeof entry.download_url === "string" ? entry.download_url : "";
    if (!/\.ya?ml$/i.test(name) || !url) continue;
    out.push(url);
    if (out.length >= MAX_DIR_FILES) break;
  }
  return out;
}

function sourceOrigin(u: string): string | undefined { try { return new URL(u).origin; } catch { return undefined; } }

/**
 * Where a source's credential may travel: ONLY the origin (scheme + host + port)
 * the operator registered the source at.
 *
 * The one pairing on top of that is GitHub's own: a directory source registered
 * at `https://api.github.com` lists files whose `download_url` is on
 * `https://raw.githubusercontent.com`, and a PRIVATE repository's files cannot be
 * fetched there without the token — so that pairing, and only that direction, is
 * allowed. A token registered for any other origin never goes to GitHub, and a
 * token registered for GitHub never goes anywhere but GitHub.
 *
 * Why this exists: a listing is remote-supplied. Before this, the set of
 * "trusted" origins was `{source origin, api.github.com, raw.githubusercontent.com}`
 * for EVERY source, so a self-hosted forge's listing that named a
 * raw.githubusercontent.com URL received the forge's token. And before THAT the
 * token went to any host the listing named at all.
 *
 * Cross-origin entries are fetched WITHOUT the credential rather than refused:
 * the SSRF guard already runs on every URL, and the listing host already decides
 * what content arrives (it could inline anything), so refusing would protect
 * nothing further while silently turning a public cross-host pack `partial`.
 * The secret is the only asset the origin check exists for, and withholding it
 * protects it completely.
 */
export function credentialAllowedFor(targetUrl: string, credentialOrigin: string): boolean {
  let target: string;
  try { target = new URL(targetUrl).origin; } catch { return false; }
  if (target === credentialOrigin) return true;
  return credentialOrigin === "https://api.github.com" && target === "https://raw.githubusercontent.com";
}

/** Injectable transport for the real fetch path, so header handling is testable without network. */
export type HubFetch = (url: string, init: { headers: Record<string, string>; signal: AbortSignal }) => Promise<Response>;
export interface FetchSourceDeps { fetchImpl?: HubFetch }

async function fetchOne(url: string, apiKey: string | null | undefined, credentialOrigin: string | undefined, fetchImpl: HubFetch): Promise<string> {
  if (!isAllowedFetchUrl(url)) {
    throw new Error("Source URL is not allowed (must be a public HTTP/HTTPS URL)");
  }
  const headers: Record<string, string> = { Accept: "text/plain, application/x-yaml, text/yaml, application/json, */*" };
  // The token is attached only to the origin the source was registered with
  // (see credentialAllowedFor): a listing that named an arbitrary download_url
  // used to receive the source's PAT/feed token.
  if (apiKey) {
    let origin = "";
    try { origin = new URL(url).origin; } catch { /* unreachable: isAllowedFetchUrl parsed it */ }
    const trusted = new Set(credentialOrigin && credentialAllowedFor(url, credentialOrigin) ? [origin] : []);
    if (trusted.has(origin)) headers.Authorization = `Bearer ${apiKey}`;
  }

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), SOURCE_FETCH_TIMEOUT_MS);
  try {
    // guardedFetch (not bare fetch): isAllowedFetchUrl only inspects the literal
    // hostname, so a public name resolving to an internal/metadata IP — or a 302
    // bouncing to one — would still be fetched. This path is especially exposed
    // because parseGithubDirListing feeds a REMOTE-supplied download_url back in.
    const res = await fetchImpl(url, { headers, signal: ac.signal });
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

/**
 * Fetch a source body as Sigma YAML.
 *
 * The SSRF guard is applied HERE, on every poll and on every URL — not merely
 * when the source was added — because DNS for an operator-supplied hostname can
 * be repointed at internal space afterwards. For a directory source that means
 * every file URL the listing names is checked too, so a hostile listing cannot
 * redirect the fetch inward.
 */
export async function fetchSourceBody(source: DetectionContentSource, deps: FetchSourceDeps = {}): Promise<SourceFetchResult | string> {
  const fetchImpl: HubFetch = deps.fetchImpl ?? ((url, init) => guardedFetch(url, init));
  // The origin the operator registered. Every request this poll makes — the
  // listing AND each file it names — measures itself against this one value.
  const credentialOrigin = sourceOrigin(source.url);
  if (source.format !== "sigma_github_dir") return fetchOne(source.url, source.apiKey, credentialOrigin, fetchImpl);

  const listing = await fetchOne(source.url, source.apiKey, credentialOrigin, fetchImpl);
  const fileUrls = parseGithubDirListing(listing);
  if (fileUrls.length === 0) {
    throw new Error("Directory listing contained no .yml files (or was not the expected contents-API shape)");
  }
  const docs: string[] = [];
  const fetchErrors: string[] = [];
  for (const fileUrl of fileUrls) {
    try {
      docs.push(await fetchOne(fileUrl, source.apiKey, credentialOrigin, fetchImpl));
    } catch (e: any) {
      // One unreachable file must not lose the REST of the pack — but the
      // failure must not vanish either. A per-file fetch failure (GitHub 403
      // rate-limit, a transient 5xx, an SSRF-rejected redirect) silently
      // dropped from a directory pack means a detection rule that SHOULD exist
      // simply never gets imported, while the poll still records last_status
      // 'ok' and a rules_imported count that looks complete. Count and surface
      // it so pollSource can mark the import PARTIAL.
      const msg = `${fileUrl}: ${e?.message ?? String(e)}`;
      log.debug(`Skipping ${msg}`);
      fetchErrors.push(msg);
    }
  }
  if (docs.length === 0) throw new Error("No rule files could be fetched from the directory listing");
  // Multi-document YAML — parseMultipleSigmaYaml already handles the separator.
  return {
    body: docs.join("\n---\n"),
    filesFetched: docs.length,
    filesFailed: fetchErrors.length,
    fetchErrors,
  };
}

// ── Curated catalogue ────────────────────────────────────────────────────────
//
// Sources an operator can turn on with one toggle, rather than having to know a
// URL. These are LISTED by default and CONFIGURED BY NOBODY: nothing is polled
// until someone enables it, so a fresh install still makes no outbound requests
// it was not asked to make. Licences are recorded per entry and travel onto every
// rule imported from them.
export interface CuratedSource {
  catalogId: string;
  name: string;
  description: string;
  url: string;
  format: DetectionContentFormat;
  licence: string;
}

export const CURATED_SOURCES: CuratedSource[] = [
  {
    catalogId: "sigmahq-windows-process-creation",
    name: "SigmaHQ — Windows process creation",
    description: "The largest and most actively maintained Sigma rule set: command-line and process-creation detections for Windows.",
    url: "https://api.github.com/repos/SigmaHQ/sigma/contents/rules/windows/process_creation",
    format: "sigma_github_dir",
    licence: "DRL-1.1",
  },
  {
    catalogId: "sigmahq-windows-powershell",
    name: "SigmaHQ — Windows PowerShell",
    description: "PowerShell script-block and module-logging detections.",
    url: "https://api.github.com/repos/SigmaHQ/sigma/contents/rules/windows/powershell/powershell_script",
    format: "sigma_github_dir",
    licence: "DRL-1.1",
  },
  {
    catalogId: "sigmahq-linux-auditd",
    name: "SigmaHQ — Linux auditd",
    description: "Linux auditd detections: privilege escalation, persistence and suspicious execution.",
    url: "https://api.github.com/repos/SigmaHQ/sigma/contents/rules/linux/auditd",
    format: "sigma_github_dir",
    licence: "DRL-1.1",
  },
  {
    catalogId: "sigmahq-cloud-aws",
    name: "SigmaHQ — AWS CloudTrail",
    description: "AWS CloudTrail detections: IAM abuse, key exposure and control-plane tampering.",
    url: "https://api.github.com/repos/SigmaHQ/sigma/contents/rules/cloud/aws/cloudtrail",
    format: "sigma_github_dir",
    licence: "DRL-1.1",
  },
  {
    catalogId: "sigmahq-web",
    name: "SigmaHQ — Web / proxy",
    description: "Web-server and proxy detections: exploitation attempts, webshells and suspicious user agents.",
    url: "https://api.github.com/repos/SigmaHQ/sigma/contents/rules/web",
    format: "sigma_github_dir",
    licence: "DRL-1.1",
  },
];

/** The catalogue, annotated with whether this tenant has each entry configured. */
export async function getCatalog(tenantId: string): Promise<Array<CuratedSource & {
  configured: boolean; isEnabled: boolean; sourceId: string | null;
  lastPolledAt: Date | null; lastStatus: string | null; lastError: string | null;
  rulesImported: number; autoEnableRules: boolean;
}>> {
  const existing = await getSources(tenantId);
  const byUrl = new Map(existing.map((s) => [s.url, s]));
  return CURATED_SOURCES.map((c) => {
    const s = byUrl.get(c.url);
    return {
      ...c,
      configured: Boolean(s),
      isEnabled: s?.isEnabled === true,
      sourceId: s?.id ?? null,
      lastPolledAt: s?.lastPolledAt ?? null,
      lastStatus: s?.lastStatus ?? null,
      lastError: s?.lastError ?? null,
      rulesImported: s?.rulesImported ?? 0,
      autoEnableRules: s?.autoEnableRules === true,
    };
  });
}

/**
 * Flip a curated source on or off for a tenant. Enabling creates the source row
 * on first use; disabling leaves it in place so its history (last poll, import
 * count) and any credential survive being toggled back on.
 */
export async function setCatalogEnabled(
  tenantId: string, catalogId: string, isEnabled: boolean,
): Promise<{ ok: boolean; sourceId?: string }> {
  const entry = CURATED_SOURCES.find((c) => c.catalogId === catalogId);
  if (!entry) return { ok: false };
  const existing = (await getSources(tenantId)).find((s) => s.url === entry.url);
  if (existing) {
    await setSourceEnabled(tenantId, existing.id, isEnabled);
    return { ok: true, sourceId: existing.id };
  }
  if (!isEnabled) return { ok: true }; // nothing to disable
  const created = await addSource(tenantId, {
    name: entry.name, url: entry.url, format: entry.format, licence: entry.licence,
    // Imported rules still arrive DISABLED. Turning a source on subscribes to the
    // content; it does not consent to arbitrary remote rules firing.
    autoEnableRules: false,
  });
  return { ok: true, sourceId: created.id };
}

// ── Poll ─────────────────────────────────────────────────────────────────────

/**
 * Result of fetching a source's body. For a `sigma_github_dir` source (a whole
 * directory of rule files) the fetch is many independent HTTP GETs, some of
 * which can fail while others succeed — so the return carries how many files
 * were fetched vs. failed. A plain string is the back-compatible shape for a
 * single-object source (and for injected test doubles): treated as a complete,
 * zero-failure fetch.
 */
export interface SourceFetchResult {
  body: string;
  filesFetched: number;
  filesFailed: number;
  fetchErrors: string[];
}

export interface PollSourceDeps { fetchBody?: (s: DetectionContentSource) => Promise<SourceFetchResult | string> }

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
  let filesFailed = 0;
  let fetchErrors: string[] = [];
  try {
    const fetched = await fetchBody(source);
    if (typeof fetched === "string") {
      body = fetched;
    } else {
      body = fetched.body;
      filesFailed = fetched.filesFailed ?? 0;
      fetchErrors = fetched.fetchErrors ?? [];
    }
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

  // A directory pack whose fetch partially failed (some rule files unreachable)
  // must not report a clean "ok": those rules were silently NOT imported. Fold
  // the fetch failures into the poll result so last_status goes 'partial' and
  // the reason is recorded — an operator can see the pack is incomplete.
  if (filesFailed > 0) {
    result.errors.push(
      `${filesFailed} rule file(s) could not be fetched from the directory listing — import is PARTIAL` +
      (fetchErrors.length > 0 ? ` (e.g. ${fetchErrors.slice(0, 2).join("; ")})` : ""),
    );
  }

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

let _cycleRunning = false;
export function startDetectionContentHub(): void {
  if (_timer) return; // double-start guard: a second call would orphan the prior handle
  const cycle = () => {
    // A sigma_github_dir source is up to 300 sequential fetches; several of
    // them push a sweep past the hour and the next tick double-imported.
    if (_cycleRunning) { log.warn("Detection content sweep skipped — previous sweep still running"); return; }
    _cycleRunning = true;
    runDetectionContentCycle()
      .catch((e: any) => log.error(`Detection content cycle failed: ${e?.message ?? String(e)}`, { stack: e?.stack }))
      .finally(() => { _cycleRunning = false; });
  };
  _timer = setInterval(cycle, CYCLE_INTERVAL_MS);
  _timer.unref?.();
  log.info("Detection content hub started (hourly sweep; per-source interval governs each poll)");
}

export function stopDetectionContentHub(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}
