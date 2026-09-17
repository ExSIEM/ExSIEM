/**
 * Microsoft Security Response Center (MSRC) — the KB → CVE mapping for Windows.
 *
 * A Windows host's missing security updates arrive from the Windows Update
 * Agent as KB numbers with Microsoft's severity label and nothing else. Wazuh
 * turns those into CVE findings through its content feed; ExSIEM recorded them
 * with `cveIds: []` and no score, so a Windows host's row in a vulnerability
 * report named an update, not a vulnerability.
 *
 * MSRC publishes every month's security release as a CVRF document, free and
 * unauthenticated (https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/<YYYY-Mon>).
 * Each vulnerability in it carries its CVE, CVSS base scores and the
 * remediations — and a security update's remediation names its KB. This
 * module fetches the last N months (default 6, MSRC_LOOKBACK_MONTHS), indexes
 * KB → { CVEs, highest CVSS, MSRC severity, titles }, caches each month for a
 * day, and answers lookups for the KBs a scan sees. A KB older than the window
 * stays unmapped and its finding keeps saying so honestly.
 *
 * Never throws; never blocks a scan on the network: any failure yields an empty
 * mapping, and EXSIEM_OFFLINE=true skips the fetch entirely (air-gapped).
 *
 * #StumpIndustriesLLC;)
 */
import { createChildLogger } from "./logger";
import { safeFetchJson } from "./lib/ssrfGuard";

const log = createChildLogger("msrc-feed");

export type MsrcSeverity = "critical" | "high" | "medium" | "low" | "unknown";

export interface MsrcKbInfo {
  /** "KB5034122" */
  kb: string;
  cveIds: string[];
  /** Highest CVSS base score among the CVEs the update fixes. */
  maxCvss: number | null;
  /** Highest MSRC severity rating among them, mapped to the finding scale. */
  severity: MsrcSeverity;
  /** Up to five vulnerability titles, for the finding summary. */
  titles: string[];
  /** The release month the mapping came from ("2024-Jan"). */
  month: string;
}

/** Injectable for tests: the shape of the one call this module makes. */
export type MsrcFetchLike = (url: string, init?: { headers?: Record<string, string> }) => Promise<{ ok: boolean; status: number; json(): any }>;

const DEFAULT_BASE = "https://api.msrc.microsoft.com/cvrf/v3.0";
const MONTH_TTL_MS = 24 * 60 * 60 * 1000;
const FAILURE_RETRY_MS = 60 * 60 * 1000;
const DOC_MAX_BYTES = 64 * 1024 * 1024;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function msrcBaseUrl(): string {
  return (process.env.MSRC_CVRF_BASE_URL || DEFAULT_BASE).replace(/\/+$/, "");
}
export function msrcLookbackMonths(): number {
  const n = parseInt(process.env.MSRC_LOOKBACK_MONTHS ?? "6", 10);
  return Math.min(Math.max(Number.isFinite(n) ? n : 6, 1), 24);
}
export function msrcOffline(): boolean {
  return process.env.EXSIEM_OFFLINE === "true";
}

/** "2024-Jan" for the month containing `d`, counting back `back` months. */
export function msrcMonthId(d: Date, back = 0): string {
  const dt = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - back, 1));
  return `${dt.getUTCFullYear()}-${MONTHS[dt.getUTCMonth()]}`;
}

export function normalizeKb(raw: unknown): string | null {
  const s = String(raw ?? "").trim();
  const m = s.match(/^(?:KB)?(\d{5,8})$/i);
  return m ? `KB${m[1]}` : null;
}

const SEV_RANK: Record<MsrcSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
/** MSRC's rating scale → the finding scale (Important is the second rung, so "high"). */
export function msrcSeverityFromLabel(label: unknown): MsrcSeverity {
  const s = String(label ?? "").trim().toLowerCase();
  if (s === "critical") return "critical";
  if (s === "important" || s === "high") return "high";
  if (s === "moderate" || s === "medium") return "medium";
  if (s === "low") return "low";
  return "unknown";
}

/**
 * Index one CVRF document by the KBs its vendor-fix remediations name.
 * Pure: the tests feed it fixtures. Tolerates the document's optional and
 * plural-or-scalar fields; a vulnerability without a CVE or a remediation
 * without a KB contributes nothing.
 */
export function parseCvrfDocument(doc: any, month: string): Map<string, MsrcKbInfo> {
  const out = new Map<string, MsrcKbInfo>();
  const vulns: any[] = Array.isArray(doc?.Vulnerability) ? doc.Vulnerability : [];
  for (const v of vulns) {
    const cve = typeof v?.CVE === "string" && /^CVE-\d{4}-\d{4,}$/i.test(v.CVE.trim()) ? v.CVE.trim().toUpperCase() : null;
    if (!cve) continue;
    const title = typeof v?.Title?.Value === "string" ? v.Title.Value.trim() : "";
    let cvss: number | null = null;
    for (const set of Array.isArray(v?.CVSSScoreSets) ? v.CVSSScoreSets : []) {
      const n = Number(set?.BaseScore);
      if (Number.isFinite(n) && n >= 0 && n <= 10 && (cvss === null || n > cvss)) cvss = n;
    }
    let severity: MsrcSeverity = "unknown";
    for (const t of Array.isArray(v?.Threats) ? v.Threats : []) {
      // Type 3 is the Severity threat; the others are Impact (0) and Exploit Status (1).
      if (Number(t?.Type) !== 3) continue;
      const sev = msrcSeverityFromLabel(t?.Description?.Value);
      if (SEV_RANK[sev] < SEV_RANK[severity]) severity = sev;
    }
    for (const r of Array.isArray(v?.Remediations) ? v.Remediations : []) {
      // Type 2 is a Vendor Fix; the KB number is the remediation's description.
      if (r?.Type !== undefined && Number(r.Type) !== 2) continue;
      const kb = normalizeKb(r?.Description?.Value);
      if (!kb) continue;
      let info = out.get(kb);
      if (!info) { info = { kb, cveIds: [], maxCvss: null, severity: "unknown", titles: [], month }; out.set(kb, info); }
      if (!info.cveIds.includes(cve)) info.cveIds.push(cve);
      if (cvss !== null && (info.maxCvss === null || cvss > info.maxCvss)) info.maxCvss = cvss;
      if (SEV_RANK[severity] < SEV_RANK[info.severity]) info.severity = severity;
      if (title && info.titles.length < 5 && !info.titles.includes(title)) info.titles.push(title);
    }
  }
  return out;
}

// ── Cache ────────────────────────────────────────────────────────────────────

interface MonthEntry { at: number; ok: boolean; kb: Map<string, MsrcKbInfo> }
const monthCache = new Map<string, MonthEntry>();
let offlineLogged = false;

export function clearMsrcCache(): void { monthCache.clear(); offlineLogged = false; }

const defaultFetch: MsrcFetchLike = async (url, init) => {
  const r = await safeFetchJson(url, { headers: init?.headers ?? {}, timeoutMs: 30_000, totalTimeoutMs: 180_000, maxBytes: DOC_MAX_BYTES });
  return { ok: r.ok, status: r.status, json: () => r.json() };
};

async function monthIndex(month: string, fetchFn: MsrcFetchLike): Promise<Map<string, MsrcKbInfo>> {
  const cached = monthCache.get(month);
  const now = Date.now();
  if (cached && now - cached.at < (cached.ok ? MONTH_TTL_MS : FAILURE_RETRY_MS)) return cached.kb;
  const url = `${msrcBaseUrl()}/cvrf/${month}`;
  const started = now;
  try {
    const res = await fetchFn(url, { headers: { Accept: "application/json" } });
    if (!res.ok) {
      // 404 is normal for a month MSRC has not published yet (the current one,
      // before Patch Tuesday); anything else is a real failure. Both are retried
      // in an hour, neither is an error a scan should see.
      log[res.status === 404 ? "info" : "warn"](`MSRC ${month}: HTTP ${res.status} — no mapping for that month until retried`);
      monthCache.set(month, { at: now, ok: false, kb: new Map() });
      return monthCache.get(month)!.kb;
    }
    const doc = await res.json();
    const kb = parseCvrfDocument(doc, month);
    monthCache.set(month, { at: now, ok: true, kb });
    log.info(`MSRC ${month}: ${kb.size} security update(s) mapped to CVEs in ${Date.now() - started}ms`);
    return kb;
  } catch (e: any) {
    log.warn(`MSRC ${month}: fetch failed (${e?.message ?? String(e)}) — no mapping for that month until retried`);
    monthCache.set(month, { at: now, ok: false, kb: new Map() });
    return monthCache.get(month)!.kb;
  }
}

/**
 * Map the given KBs to CVEs using the last MSRC_LOOKBACK_MONTHS release
 * documents. Returns only the KBs that were found; an empty map when offline,
 * when nothing matched, or when every fetch failed. Never throws.
 */
export async function lookupKbs(kbs: string[], fetchFn: MsrcFetchLike = defaultFetch, now: Date = new Date()): Promise<Map<string, MsrcKbInfo>> {
  const wanted = new Set(kbs.map(normalizeKb).filter((k): k is string => !!k));
  const found = new Map<string, MsrcKbInfo>();
  if (wanted.size === 0) return found;
  if (msrcOffline()) {
    if (!offlineLogged) { log.info("EXSIEM_OFFLINE=true — Windows missing updates are not mapped to CVEs (MSRC is not fetched)"); offlineLogged = true; }
    return found;
  }
  try {
    for (let back = 0; back < msrcLookbackMonths() && found.size < wanted.size; back++) {
      const index = await monthIndex(msrcMonthId(now, back), fetchFn);
      for (const kb of wanted) {
        const info = index.get(kb);
        if (info && !found.has(kb)) found.set(kb, info);
      }
    }
  } catch (e: any) {
    log.warn(`MSRC lookup failed: ${e?.message ?? String(e)}`);
  }
  return found;
}
