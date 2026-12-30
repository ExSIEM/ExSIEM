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
 * It also indexes, per Windows product, the build each CVE's fix ships in
 * (FixedBuild), so a host that is months behind — offered only the latest
 * cumulative update — is matched to every CVE of the window that its build
 * lacks, not only the ones that month's update lists (lookupHostFixes).
 *
 * Never throws; never blocks a scan on the network: any failure yields an empty
 * mapping, and EXSIEM_OFFLINE=true skips the fetch unless MSRC_CVRF_BASE_URL
 * names an internal mirror (air-gapped).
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
  // An internal mirror (MSRC_CVRF_BASE_URL) is the air-gapped way to keep
  // Windows updates mapped to CVEs: EXSIEM_OFFLINE stops only Microsoft's own.
  return process.env.EXSIEM_OFFLINE === "true" && !process.env.MSRC_CVRF_BASE_URL;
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

/** A CVRF vulnerability's CVE id, title, highest CVSS base score and highest MSRC rating; null without a CVE. */
function vulnerabilityFacts(v: any): { cve: string; title: string; cvss: number | null; severity: MsrcSeverity } | null {
  const cve = typeof v?.CVE === "string" && /^CVE-\d{4}-\d{4,}$/i.test(v.CVE.trim()) ? v.CVE.trim().toUpperCase() : null;
  if (!cve) return null;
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
  return { cve, title, cvss, severity };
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
    const facts = vulnerabilityFacts(v);
    if (!facts) continue;
    const { cve, title, cvss, severity } = facts;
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

// ── Builds: what a host that is behind is exposed to ─────────────────────────
//
// The Windows Update Agent offers a host that is months behind only the LATEST
// cumulative update — it supersedes the older ones — and a KB maps to the CVEs
// its own month lists against it. A host last patched in July and offered
// October's update therefore carried October's CVEs alone, while it is exposed
// to every CVE fixed since July, all of which October's update fixes. Each
// vendor-fix remediation in a CVRF document names, per product, the build that
// carries the fix (FixedBuild, "10.0.22631.4317"); against the host's own full
// build (major.minor.build.UBR, from the registry) that says which CVEs of every
// month the feed holds the host still lacks. Supercedence is not walked: it
// names one KB back, and FixedBuild already states the answer.

/** One CVE's fix for one Windows product, as a remediation in one month's document states it. */
export interface MsrcBuildFix {
  cve: string;
  /** The update that ships the fix ("KB5044285"). */
  kb: string;
  /** The build that carries it ("10.0.22631.4317"). */
  fixedBuild: string;
  cvss: number | null;
  severity: MsrcSeverity;
  title: string;
  month: string;
}

/** An MSRC product name compared without case or doubled spaces ("Windows Server 2016  (Server Core installation)"). */
export function normalizeMsrcProduct(name: unknown): string {
  return String(name ?? "").trim().replace(/\s+/g, " ").toLowerCase();
}

/** Only these products' builds are indexed: Windows 10, Windows 11 and Windows Server 2016 and later (build 10.0.*). */
const WINDOWS_OS_PRODUCT = /^windows (?:10|11|server)\b/;

/** "10.0.22631.4317" → [10, 0, 22631, 4317]; null for anything that is not four numbers. */
export function parseWindowsBuild(raw: unknown): [number, number, number, number] | null {
  const m = String(raw ?? "").trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,6})\.(\d{1,7})$/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])] : null;
}

/**
 * Is `fixed` a newer build than `host` — does the host still lack it? true,
 * false, or null when the two cannot be compared (a different major.minor).
 * Within one product the revision (UBR) is the patch level, and it is compared
 * even when the build numbers differ: versions delivered as an enablement
 * package share one servicing branch and its UBR, and a remediation written for
 * several of them names one build (KB5004945: 10.0.19041.x for 2004, 20H2 and
 * 21H1 alike — a 21H1 host is 19043).
 */
export function windowsBuildIsNewer(fixed: readonly number[], host: readonly number[]): boolean | null {
  if (fixed[0] !== host[0] || fixed[1] !== host[1]) return null;
  return fixed[3] > host[3];
}

/**
 * Index one CVRF document's Windows vendor fixes by product: for each product,
 * every CVE fixed in it with the KB and the build that carries the fix.
 * Pure; tolerant like parseCvrfDocument. A remediation without a KB, without a
 * four-part FixedBuild, or naming no Windows OS product contributes nothing.
 */
export function parseCvrfBuildFixes(doc: any, month: string): Map<string, MsrcBuildFix[]> {
  const names = new Map<string, string>();
  for (const p of Array.isArray(doc?.ProductTree?.FullProductName) ? doc.ProductTree.FullProductName : []) {
    const name = normalizeMsrcProduct(p?.Value);
    if (p?.ProductID !== undefined && WINDOWS_OS_PRODUCT.test(name)) names.set(String(p.ProductID), name);
  }
  const out = new Map<string, MsrcBuildFix[]>();
  if (names.size === 0) return out;
  for (const v of Array.isArray(doc?.Vulnerability) ? doc.Vulnerability : []) {
    const facts = vulnerabilityFacts(v);
    if (!facts) continue;
    for (const r of Array.isArray(v?.Remediations) ? v.Remediations : []) {
      if (r?.Type !== undefined && Number(r.Type) !== 2) continue;
      const kb = normalizeKb(r?.Description?.Value);
      if (!kb) continue;
      const builds = (Array.isArray(r?.FixedBuild) ? r.FixedBuild : [r?.FixedBuild]).map((b: unknown) => String(b ?? "").trim()).filter((b: string) => parseWindowsBuild(b));
      if (builds.length === 0) continue;
      const ids: unknown[] = Array.isArray(r?.ProductID) ? r.ProductID : r?.ProductID !== undefined ? [r.ProductID] : [];
      for (const id of ids) {
        const product = names.get(String(id));
        if (!product) continue;
        let list = out.get(product);
        if (!list) { list = []; out.set(product, list); }
        for (const fixedBuild of builds) {
          if (list.some((f) => f.cve === facts.cve && f.kb === kb && f.fixedBuild === fixedBuild)) continue;
          list.push({ cve: facts.cve, kb, fixedBuild, cvss: facts.cvss, severity: facts.severity, title: facts.title, month });
        }
      }
    }
  }
  return out;
}

/**
 * What the agent reads from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion
 * (agent/exsiem-inventory.js WINDOWS_BUILD_SCRIPT): the full build and the
 * facts that name the host's product. Untrusted input, validated here.
 */
export interface WindowsBuildReport {
  /** "10.0.22631.4037": major.minor.CurrentBuild.UBR. */
  build?: unknown;
  /** "23H2" (DisplayVersion, else ReleaseId). */
  displayVersion?: unknown;
  /** "Client", "Server" or "Server Core". */
  installationType?: unknown;
  /** "Windows Server 2022 Datacenter" (a Windows 11 host still says "Windows 10 …" here). */
  productName?: unknown;
  /** The machine's PROCESSOR_ARCHITECTURE: "AMD64", "ARM64" or "x86". */
  architecture?: unknown;
}

export interface WindowsHost {
  build: [number, number, number, number];
  /** "10.0.22631.4037" */
  buildText: string;
  /** The host's MSRC product, normalised ("windows 11 version 23h2 for x64-based systems"). */
  product: string;
}

// Build → release, as MSRC names them. A build not listed falls back to the
// host's DisplayVersion (client) or the year in its ProductName (server).
const CLIENT_RELEASES: Record<number, string> = {
  10240: "", 10586: "1511", 14393: "1607", 15063: "1703", 16299: "1709", 17134: "1803", 17763: "1809",
  18362: "1903", 18363: "1909", 19041: "2004", 19042: "20H2", 19043: "21H1", 19044: "21H2", 19045: "22H2",
  22000: "21H2", 22621: "22H2", 22631: "23H2", 26100: "24H2", 26200: "25H2",
};
const SERVER_RELEASES: Record<number, string> = {
  14393: "Windows Server 2016", 17763: "Windows Server 2019", 20348: "Windows Server 2022",
  25398: "Windows Server 2022, 23H2 Edition", 26100: "Windows Server 2025",
};
const ARCH_SUFFIX: Record<string, string> = { amd64: "x64-based Systems", x64: "x64-based Systems", arm64: "ARM64-based Systems", x86: "32-bit Systems" };

const text = (v: unknown, max = 120): string => (typeof v === "string" ? v.trim().slice(0, max) : "");

/**
 * The host's build and MSRC product from the agent's report; null when either
 * cannot be known — no full build (the registry read failed, an older agent),
 * a Windows before 10 / Server 2016, an unknown installation type or
 * architecture. Null means today's behaviour: the pending KBs' own CVEs only.
 */
export function windowsHostOf(report: WindowsBuildReport | null | undefined): WindowsHost | null {
  if (!report || typeof report !== "object") return null;
  const build = parseWindowsBuild(report.build);
  if (!build || build[0] !== 10 || build[1] !== 0) return null;
  const type = text(report.installationType).toLowerCase();
  const display = text(report.displayVersion, 16);
  let name: string | null = null;
  if (type === "client") {
    const suffix = ARCH_SUFFIX[text(report.architecture).toLowerCase()];
    const family = build[2] >= 22000 ? "Windows 11" : "Windows 10";
    const release = build[2] in CLIENT_RELEASES ? CLIENT_RELEASES[build[2]] : /^(?:\d{4}|\d{2}H\d)$/i.test(display) ? display : null;
    if (suffix && release !== null) name = `${family}${release ? ` Version ${release}` : ""} for ${suffix}`;
  } else if (type === "server" || type === "server core") {
    const year = text(report.productName).match(/\bWindows Server (20\d\d)\b/i);
    const base = SERVER_RELEASES[build[2]] ?? (year ? `Windows Server ${year[1]}` : null);
    if (base) name = type === "server core" ? `${base} (Server Core installation)` : base;
  }
  if (!name) return null;
  return { build, buildText: build.join("."), product: normalizeMsrcProduct(name) };
}

// ── Cache ────────────────────────────────────────────────────────────────────

interface MonthEntry {
  at: number;
  ok: boolean;
  /** The HTTP status; 0 when the fetch threw. 404 is a month not published yet. */
  status: number;
  kb: Map<string, MsrcKbInfo>;
  builds: Map<string, MsrcBuildFix[]>;
}
const monthCache = new Map<string, MonthEntry>();
let offlineLogged = false;

export function clearMsrcCache(): void { monthCache.clear(); offlineLogged = false; }

const defaultFetch: MsrcFetchLike = async (url, init) => {
  const r = await safeFetchJson(url, { headers: init?.headers ?? {}, timeoutMs: 30_000, totalTimeoutMs: 180_000, maxBytes: DOC_MAX_BYTES });
  return { ok: r.ok, status: r.status, json: () => r.json() };
};

async function monthEntry(month: string, fetchFn: MsrcFetchLike): Promise<MonthEntry> {
  const cached = monthCache.get(month);
  const now = Date.now();
  if (cached && now - cached.at < (cached.ok ? MONTH_TTL_MS : FAILURE_RETRY_MS)) return cached;
  const url = `${msrcBaseUrl()}/cvrf/${month}`;
  const started = now;
  const failed = (status: number): MonthEntry => {
    const entry = { at: now, ok: false, status, kb: new Map(), builds: new Map() };
    monthCache.set(month, entry);
    return entry;
  };
  try {
    const res = await fetchFn(url, { headers: { Accept: "application/json" } });
    if (!res.ok) {
      // 404 is normal for a month MSRC has not published yet (the current one,
      // before Patch Tuesday); anything else is a real failure. Both are retried
      // in an hour, neither is an error a scan should see.
      log[res.status === 404 ? "info" : "warn"](`MSRC ${month}: HTTP ${res.status} — no mapping for that month until retried`);
      return failed(res.status);
    }
    const doc = await res.json();
    const kb = parseCvrfDocument(doc, month);
    const builds = parseCvrfBuildFixes(doc, month);
    const entry = { at: now, ok: true, status: res.status, kb, builds };
    monthCache.set(month, entry);
    log.info(`MSRC ${month}: ${kb.size} security update(s) mapped to CVEs, fixed builds for ${builds.size} Windows product(s), in ${Date.now() - started}ms`);
    return entry;
  } catch (e: any) {
    log.warn(`MSRC ${month}: fetch failed (${e?.message ?? String(e)}) — no mapping for that month until retried`);
    return failed(0);
  }
}

async function monthIndex(month: string, fetchFn: MsrcFetchLike): Promise<Map<string, MsrcKbInfo>> {
  return (await monthEntry(month, fetchFn)).kb;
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
    if (!offlineLogged) { log.info("EXSIEM_OFFLINE=true and no MSRC_CVRF_BASE_URL mirror — Windows missing updates are not mapped to CVEs (MSRC is not fetched)"); offlineLogged = true; }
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

export interface MsrcHostFixes {
  /**
   * Every fix for the host's product in a build newer than the host's, from
   * every month in the window — one entry per CVE, KB and build. A CVE whose
   * fix the host already has is not here.
   */
  fixes: MsrcBuildFix[];
  /**
   * Every month in the window answered (the current month may be unpublished).
   * false — offline, a month that failed or is missing from a mirror — means
   * `fixes` may be short: a caller adds them and never shrinks a list from them.
   */
  complete: boolean;
}

/**
 * The CVEs the host is exposed to through updates it lacks, across the last
 * MSRC_LOOKBACK_MONTHS documents (all of them — unlike lookupKbs this cannot
 * stop early, because a host behind since July lacks July's fixes as much as
 * October's). Months are cached as lookupKbs caches them. Never throws.
 */
export async function lookupHostFixes(host: WindowsHost, fetchFn: MsrcFetchLike = defaultFetch, now: Date = new Date()): Promise<MsrcHostFixes> {
  const fixes: MsrcBuildFix[] = [];
  if (msrcOffline()) return { fixes, complete: false };
  let complete = true;
  try {
    for (let back = 0; back < msrcLookbackMonths(); back++) {
      const entry = await monthEntry(msrcMonthId(now, back), fetchFn);
      // Only the current month may be unpublished; an older one that is
      // missing or failed leaves the list short.
      if (!entry.ok && !(back === 0 && entry.status === 404)) complete = false;
      for (const fix of entry.builds.get(host.product) ?? []) {
        const fixed = parseWindowsBuild(fix.fixedBuild);
        if (fixed && windowsBuildIsNewer(fixed, host.build) === true) fixes.push(fix);
      }
    }
  } catch (e: any) {
    complete = false;
    log.warn(`MSRC build lookup failed: ${e?.message ?? String(e)}`);
  }
  return { fixes, complete };
}
