/**
 * NVD matching for installed third-party software (Windows and macOS).
 *
 * Both platforms have been inventoried for a long time: Windows through
 * Get-Package, macOS through its installed applications. Neither was ever
 * MATCHED. OSV has no ecosystem keyed on "Google Chrome 118.0.5993.88", so
 * runAssetScan returned null for those hosts and the software list sat in the
 * asset record doing nothing. A Windows estate's real exposure — an old Chrome,
 * a 7-Zip from 2019, a TeamViewer nobody updated — was invisible.
 *
 * The National Vulnerability Database keys on CPE, and CPE is a vendor/product
 * pair. Turning "Google Chrome (64-bit)" into cpe:2.3:a:google:chrome is the
 * whole problem, and it is where a matcher earns its keep or produces noise:
 *
 *   - Guessing is not allowed. A curated map decides; anything not in it is
 *     counted as UNMATCHED and reported as such. A fuzzy vendor guess turns
 *     "Python Launcher" into Python and files a CVE against the wrong thing,
 *     and one wrong critical costs more trust than ten missing lows.
 *   - The map is keyed on a normalised display name (case, edition suffixes,
 *     architecture markers and version numbers stripped), so "Mozilla Firefox
 *     ESR 115.3.1 (x64 en-GB)" and "Firefox" reach the same entry.
 *   - A match is only a match when NVD says the installed VERSION is in an
 *     affected range. Presence of a CVE for a product is not a finding.
 *
 * Everything is injectable (fetch, clock) and the network is bounded: results
 * are cached per product, requests are rate-limited to NVD's published limits
 * (5 per 30s without a key, 50 with one), and EXSIEM_OFFLINE skips it entirely.
 *
 * #StumpIndustriesLLC;)
 */
import { createChildLogger } from "./logger";
import { safeFetchJson } from "./lib/ssrfGuard";

const nvdLog = createChildLogger("nvd-feed");

const DEFAULT_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CACHE_TTL_MS = 12 * 60 * 60 * 1000;
const FAILURE_TTL_MS = 30 * 60 * 1000;
const MAX_PRODUCTS_PER_SCAN = 120;
// NVD pages its answers. One request used to ask for 200 CVEs and never turn
// the page, and NVD lists a product's CVEs oldest first — so for anything with
// more than 200 (Chrome has several thousand, Firefox and Java likewise) the
// matcher only ever saw the CVEs from the product's first years, whose affected
// ranges no current install falls in. The products the map exists for came back
// clean. A product is now read page by page at NVD's maximum page size, up to a
// ceiling that covers the largest product in the map several times over.
const NVD_PAGE_SIZE = 2000;
const NVD_MAX_PAGES = 5;

export function nvdBaseUrl(): string {
  return (process.env.NVD_API_BASE_URL || DEFAULT_BASE).replace(/\/+$/, "");
}
export function nvdApiKey(): string | null {
  const k = (process.env.NVD_API_KEY ?? "").trim();
  return k ? k : null;
}
export function nvdEnabled(): boolean {
  return process.env.NVD_MATCHING_ENABLED !== "false" && process.env.EXSIEM_OFFLINE !== "true";
}
/** NVD's published rate limit: 5 requests per 30s without a key, 50 with one. */
export function nvdMinRequestGapMs(): number {
  return nvdApiKey() ? 600 : 6000;
}

// ── Name → CPE ───────────────────────────────────────────────────────────────

export interface CpeProduct { vendor: string; product: string; label: string }

/**
 * Normalise an installed-software display name to a lookup key: lower case,
 * with the noise vendors put in display names removed — architecture, edition,
 * language, an embedded version, and the trailing punctuation that survives.
 */
export function normalizeProductName(raw: string | null | undefined): string {
  let s = String(raw ?? "").toLowerCase();
  if (!s.trim()) return "";
  // A parenthesised group that is ONLY noise (architecture, language, both) goes
  // whole: "(x64 en-GB)" is one group, and stripping its tokens one at a time
  // left "en gb" behind attached to the product name.
  s = s.replace(/\(([^)]*)\)/g, (_all, inner: string) =>
    /^[\s,]*(?:(?:x86|x64|amd64|arm64|64[- ]?bit|32[- ]?bit|[a-z]{2}-[a-z]{2}|[a-z]{2}_[a-z]{2})[\s,]*)+$/i.test(inner) ? " " : ` ${inner} `);
  s = s.replace(/\b(?:x86|x64|amd64|arm64|64[- ]?bit|32[- ]?bit)\b/g, " ");
  s = s.replace(/\b[a-z]{2}-[a-z]{2}\b/g, " ");             // language tags outside parentheses
  s = s.replace(/\bversion\b/g, " ");
  s = s.replace(/\bv?\d+(?:\.\d+)+[a-z0-9._-]*/g, " ");     // embedded version numbers
  s = s.replace(/\b(?:esr|lts|msi|installer|setup|update|edition|release)\b/g, " ");
  s = s.replace(/[™®©]/g, " ");
  // Hyphens are KEPT: "7-Zip" and "notepad++" are the product names CPE uses,
  // and collapsing them to "7 zip" is what stopped 7-Zip matching at all.
  s = s.replace(/[^a-z0-9+#.\- ]+/g, " ");
  s = s.replace(/\s*-\s*/g, "-");
  return s.replace(/\s+/g, " ").replace(/^-+|-+$/g, "").trim();
}

/**
 * The curated map. Every entry is a deliberate decision that this display name
 * means this CPE, and nothing reaches NVD that is not here. Endpoint-relevant
 * software an attacker actually uses as a way in: browsers, runtimes, remote
 * access, archivers, media, VPN and the dev tools that ship with a server.
 */
export const CPE_MAP: Record<string, CpeProduct> = Object.fromEntries(([
  // Browsers
  ["google chrome", "google", "chrome", "Google Chrome"],
  ["chrome", "google", "chrome", "Google Chrome"],
  ["mozilla firefox", "mozilla", "firefox", "Mozilla Firefox"],
  ["firefox", "mozilla", "firefox", "Mozilla Firefox"],
  ["microsoft edge", "microsoft", "edge_chromium", "Microsoft Edge"],
  ["brave", "brave", "brave", "Brave"],
  ["opera", "opera", "opera_browser", "Opera"],
  ["vivaldi", "vivaldi", "vivaldi", "Vivaldi"],
  // Runtimes and interpreters
  ["java 8 update", "oracle", "jre", "Oracle Java"],
  ["java", "oracle", "jre", "Oracle Java"],
  ["python", "python", "python", "Python"],
  ["node.js", "nodejs", "node.js", "Node.js"],
  ["nodejs", "nodejs", "node.js", "Node.js"],
  ["php", "php", "php", "PHP"],
  ["ruby", "ruby-lang", "ruby", "Ruby"],
  ["go programming language", "golang", "go", "Go"],
  ["microsoft .net", "microsoft", ".net", "Microsoft .NET"],
  [".net runtime", "microsoft", ".net", "Microsoft .NET"],
  ["adobe acrobat reader dc", "adobe", "acrobat_reader_dc", "Adobe Acrobat Reader"],
  ["adobe acrobat reader", "adobe", "acrobat_reader", "Adobe Acrobat Reader"],
  ["adobe acrobat", "adobe", "acrobat", "Adobe Acrobat"],
  // Remote access and collaboration — the classic entry points
  ["teamviewer", "teamviewer", "teamviewer", "TeamViewer"],
  ["anydesk", "anydesk", "anydesk", "AnyDesk"],
  ["realvnc", "realvnc", "vnc", "RealVNC"],
  ["tightvnc", "tightvnc", "tightvnc", "TightVNC"],
  ["putty", "putty", "putty", "PuTTY"],
  ["winscp", "winscp", "winscp", "WinSCP"],
  ["filezilla", "filezilla-project", "filezilla_client", "FileZilla"],
  ["zoom", "zoom", "zoom", "Zoom"],
  ["slack", "slack", "slack", "Slack"],
  ["microsoft teams", "microsoft", "teams", "Microsoft Teams"],
  // Archivers and media — long-lived, rarely updated, frequently vulnerable
  ["7-zip", "7-zip", "7-zip", "7-Zip"],
  ["winrar", "rarlab", "winrar", "WinRAR"],
  ["winzip", "winzip", "winzip", "WinZip"],
  ["vlc media player", "videolan", "vlc_media_player", "VLC media player"],
  ["vlc", "videolan", "vlc_media_player", "VLC media player"],
  ["irfanview", "irfanview", "irfanview", "IrfanView"],
  ["notepad++", "notepad-plus-plus", "notepad\\+\\+", "Notepad++"],
  // VPN and network
  ["openvpn", "openvpn", "openvpn", "OpenVPN"],
  ["wireguard", "wireguard", "wireguard", "WireGuard"],
  ["cisco anyconnect secure mobility client", "cisco", "anyconnect_secure_mobility_client", "Cisco AnyConnect"],
  ["fortinet forticlient", "fortinet", "forticlient", "FortiClient"],
  ["forticlient", "fortinet", "forticlient", "FortiClient"],
  ["wireshark", "wireshark", "wireshark", "Wireshark"],
  ["nmap", "nmap", "nmap", "Nmap"],
  // Servers and dev tools that end up on endpoints
  ["apache tomcat", "apache", "tomcat", "Apache Tomcat"],
  ["nginx", "f5", "nginx", "nginx"],
  ["docker desktop", "docker", "docker_desktop", "Docker Desktop"],
  ["git", "git-scm", "git", "Git"],
  ["visual studio code", "microsoft", "visual_studio_code", "Visual Studio Code"],
  ["jenkins", "jenkins", "jenkins", "Jenkins"],
  ["postgresql", "postgresql", "postgresql", "PostgreSQL"],
  ["mysql", "oracle", "mysql", "MySQL"],
  ["mongodb", "mongodb", "mongodb", "MongoDB"],
  ["redis", "redis", "redis", "Redis"],
  ["openssl", "openssl", "openssl", "OpenSSL"],
  ["curl", "haxx", "curl", "curl"],
  ["splunk universal forwarder", "splunk", "universal_forwarder", "Splunk Universal Forwarder"],
  // macOS applications
  ["safari", "apple", "safari", "Safari"],
  ["xcode", "apple", "xcode", "Xcode"],
  ["iterm2", "iterm2", "iterm2", "iTerm2"],
  ["libreoffice", "libreoffice", "libreoffice", "LibreOffice"],
  ["dropbox", "dropbox", "dropbox", "Dropbox"],
  ["google drive", "google", "drive", "Google Drive"],
  ["1password", "1password", "1password", "1Password"],
  ["keepass", "keepass", "keepass", "KeePass"],
  ["thunderbird", "mozilla", "thunderbird", "Mozilla Thunderbird"],
] as [string, string, string, string][]).map(([key, vendor, product, label]) => [key, { vendor, product, label }]));

/**
 * The CPE this installed name means, or null when the map does not cover it.
 * Null is a first-class answer: it is counted and reported, never guessed at.
 */
export function cpeFor(name: string | null | undefined): CpeProduct | null {
  const norm = normalizeProductName(name);
  if (!norm) return null;
  if (CPE_MAP[norm]) return CPE_MAP[norm];
  // One controlled fallback: a leading MULTI-WORD match, so "google chrome beta"
  // reaches Chrome. Longest key first, so "adobe acrobat reader dc" wins over
  // "adobe acrobat".
  //
  // Single-word keys are exact-match only, and that restriction is not
  // cosmetic: with a prefix rule, "Python Launcher" — a Windows shim that is
  // not the interpreter — matched "python" and would have been filed with
  // every CPython CVE. A confidently wrong critical costs more trust than a
  // missing low.
  for (const key of CPE_KEYS_BY_LENGTH) {
    if (!key.includes(" ")) continue;
    if (norm.startsWith(`${key} `)) return CPE_MAP[key];
  }
  return null;
}
const CPE_KEYS_BY_LENGTH = Object.keys(CPE_MAP).sort((a, b) => b.length - a.length);

// ── Versions ─────────────────────────────────────────────────────────────────

/** Compare dotted versions numerically, segment by segment. Missing segments are 0. */
export function compareVersions(a: string, b: string): number {
  const norm = (v: string) => String(v ?? "").trim().replace(/^v/i, "").split(/[.+_-]/).filter((x) => x !== "");
  const A = norm(a); const B = norm(b);
  const len = Math.max(A.length, B.length);
  for (let i = 0; i < len; i++) {
    const x = A[i] ?? "0"; const y = B[i] ?? "0";
    const nx = parseInt(x, 10); const ny = parseInt(y, 10);
    if (Number.isFinite(nx) && Number.isFinite(ny)) {
      if (nx !== ny) return nx < ny ? -1 : 1;
      // Equal numbers but different text ("1.0" vs "1.0rc1"): a suffix is older.
      const sx = x.replace(/^\d+/, ""); const sy = y.replace(/^\d+/, "");
      if (sx !== sy) {
        if (!sx) return 1;
        if (!sy) return -1;
        return sx < sy ? -1 : 1;
      }
      continue;
    }
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export interface CpeMatch {
  criteria?: string;
  vulnerable?: boolean;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
}

/** Does `version` fall in the range this cpeMatch describes? */
export function versionInMatch(version: string, m: CpeMatch): boolean {
  const v = String(version ?? "").trim();
  if (!v) return false;
  const exact = typeof m.criteria === "string" ? m.criteria.split(":")[5] : undefined;
  const hasRange = m.versionStartIncluding || m.versionStartExcluding || m.versionEndIncluding || m.versionEndExcluding;
  if (!hasRange) {
    // No range: the criteria's own version field decides. "*" and "-" mean the
    // advisory covers every version of the product, which is real — an
    // unsupported product with no fixed release.
    if (!exact || exact === "*" || exact === "-") return true;
    return compareVersions(v, exact) === 0;
  }
  if (m.versionStartIncluding && compareVersions(v, m.versionStartIncluding) < 0) return false;
  if (m.versionStartExcluding && compareVersions(v, m.versionStartExcluding) <= 0) return false;
  if (m.versionEndIncluding && compareVersions(v, m.versionEndIncluding) > 0) return false;
  if (m.versionEndExcluding && compareVersions(v, m.versionEndExcluding) >= 0) return false;
  return true;
}

// ── NVD documents ────────────────────────────────────────────────────────────

export interface NvdFinding {
  cveId: string;
  severity: "critical" | "high" | "medium" | "low" | "unknown";
  cvssScore: number | null;
  summary: string;
  /** The version NVD says the fix lands in, when the range names one. */
  fixedIn: string | null;
}

const SEV_FROM_SCORE = (s: number | null): NvdFinding["severity"] =>
  s == null ? "unknown" : s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : s > 0 ? "low" : "unknown";

/** Pull every cpeMatch under a CVE's configurations, flattened. */
function cpeMatchesOf(cve: any): CpeMatch[] {
  const out: CpeMatch[] = [];
  for (const conf of Array.isArray(cve?.configurations) ? cve.configurations : []) {
    for (const node of Array.isArray(conf?.nodes) ? conf.nodes : []) {
      for (const m of Array.isArray(node?.cpeMatch) ? node.cpeMatch : []) out.push(m as CpeMatch);
    }
  }
  return out;
}

/**
 * Decide which CVEs in an NVD response actually affect `version` of `product`.
 * Pure — the gate feeds it documents in NVD's published 2.0 shape.
 */
export function matchesForVersion(doc: any, product: CpeProduct, version: string): NvdFinding[] {
  const out: NvdFinding[] = [];
  const wanted = `cpe:2.3:a:${product.vendor}:${product.product}:`;
  for (const entry of Array.isArray(doc?.vulnerabilities) ? doc.vulnerabilities : []) {
    const cve = entry?.cve;
    const id = typeof cve?.id === "string" ? cve.id : null;
    if (!id) continue;
    const relevant = cpeMatchesOf(cve).filter((m) =>
      m?.vulnerable !== false && typeof m.criteria === "string" && m.criteria.toLowerCase().startsWith(wanted.toLowerCase()));
    if (relevant.length === 0) continue;
    const hit = relevant.find((m) => versionInMatch(version, m));
    if (!hit) continue;

    let score: number | null = null;
    const metrics = cve?.metrics ?? {};
    for (const key of ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
      const arr = Array.isArray(metrics[key]) ? metrics[key] : [];
      for (const m of arr) {
        const s = Number(m?.cvssData?.baseScore);
        if (Number.isFinite(s) && (score == null || s > score)) score = s;
      }
      if (score != null) break;   // prefer v3.1 over v3.0 over v2
    }
    const description = (Array.isArray(cve?.descriptions) ? cve.descriptions : [])
      .find((d: any) => d?.lang === "en")?.value ?? "";
    out.push({
      cveId: id,
      severity: SEV_FROM_SCORE(score),
      cvssScore: score,
      summary: String(description).slice(0, 500),
      // versionEndExcluding is the first version NOT affected: the fix.
      fixedIn: hit.versionEndExcluding ?? null,
    });
  }
  // Worst first, and deduplicated by CVE id.
  const seen = new Set<string>();
  return out
    .sort((a, b) => (b.cvssScore ?? -1) - (a.cvssScore ?? -1) || a.cveId.localeCompare(b.cveId))
    .filter((f) => (seen.has(f.cveId) ? false : (seen.add(f.cveId), true)));
}

// ── Lookup ───────────────────────────────────────────────────────────────────

export type NvdFetchLike = (url: string, init?: { headers?: Record<string, string> }) => Promise<{ ok: boolean; status: number; json(): any }>;

interface CacheEntry { at: number; ok: boolean; doc: any }
const productCache = new Map<string, CacheEntry>();
let lastRequestAt = 0;
let offlineLogged = false;

export function clearNvdCache(): void { productCache.clear(); lastRequestAt = 0; offlineLogged = false; }

const defaultFetch: NvdFetchLike = async (url, init) => {
  const r = await safeFetchJson(url, { headers: init?.headers ?? {}, timeoutMs: 30_000, totalTimeoutMs: 120_000, maxBytes: 32 * 1024 * 1024 });
  return { ok: r.ok, status: r.status, json: () => r.json() };
};

/** Every CVE NVD holds for one product, cached. Null when it could not be read. */
export async function fetchProduct(
  product: CpeProduct,
  fetchFn: NvdFetchLike = defaultFetch,
  now: () => number = () => Date.now(),
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
): Promise<any | null> {
  const key = `${product.vendor}:${product.product}`;
  const cached = productCache.get(key);
  const t = now();
  if (cached && t - cached.at < (cached.ok ? CACHE_TTL_MS : FAILURE_TTL_MS)) return cached.ok ? cached.doc : null;

  // NVD publishes a rate limit and enforces it with 403s. Spacing requests is
  // cheaper than being blocked for the rest of the scan — every page counts.
  const throttle = async () => {
    const gap = nvdMinRequestGapMs();
    const since = now() - lastRequestAt;
    if (lastRequestAt > 0 && since < gap) await sleep(gap - since);
    lastRequestAt = now();
  };

  const headers: Record<string, string> = { Accept: "application/json" };
  const apiKey = nvdApiKey();
  if (apiKey) headers.apiKey = apiKey;
  const match = encodeURIComponent(`cpe:2.3:a:${product.vendor}:${product.product}`);
  const vulnerabilities: any[] = [];
  let startIndex = 0;
  let total: number | null = null;
  try {
    for (let page = 0; page < NVD_MAX_PAGES; page++) {
      await throttle();
      const url = `${nvdBaseUrl()}?virtualMatchString=${match}&resultsPerPage=${NVD_PAGE_SIZE}&startIndex=${startIndex}`;
      const res = await fetchFn(url, { headers });
      if (!res.ok) {
        nvdLog[res.status === 403 || res.status === 429 ? "warn" : "info"](
          `NVD ${key}: HTTP ${res.status}${res.status === 403 || res.status === 429 ? " — rate limited; set NVD_API_KEY to raise the limit" : ""}${page > 0 ? ` on page ${page + 1}` : ""}`);
        productCache.set(key, { at: t, ok: false, doc: null });
        return null;
      }
      const doc = await res.json();
      const got = Array.isArray(doc?.vulnerabilities) ? doc.vulnerabilities : [];
      vulnerabilities.push(...got);
      const reported = Number(doc?.totalResults);
      total = Number.isFinite(reported) ? reported : null;
      startIndex += got.length;
      // A document that does not say how many there are, or that has been read
      // to its end, is complete. An empty page ends the walk whatever it says.
      if (total === null || got.length === 0 || startIndex >= total) break;
      if (page === NVD_MAX_PAGES - 1) {
        nvdLog.warn(`NVD ${key}: ${total} CVEs on record, read the first ${startIndex} (${NVD_MAX_PAGES} pages of ${NVD_PAGE_SIZE}); the newest may be missing`);
      }
    }
    const doc = { totalResults: total ?? vulnerabilities.length, vulnerabilities };
    productCache.set(key, { at: t, ok: true, doc });
    return doc;
  } catch (e: any) {
    nvdLog.warn(`NVD ${key}: fetch failed (${e?.message ?? String(e)})`);
    productCache.set(key, { at: t, ok: false, doc: null });
    return null;
  }
}

export interface InstalledSoftware { name: string; version?: string | null }

export interface SoftwareMatch extends NvdFinding {
  product: CpeProduct;
  installedName: string;
  installedVersion: string;
}

export interface SoftwareScanResult {
  matches: SoftwareMatch[];
  /** Inventory entries whose name is in the curated map. */
  recognised: number;
  /** Entries no CPE is known for — reported, never guessed at. */
  unrecognised: number;
  /** Entries recognised but carrying no version, so no range can be evaluated. */
  versionless: number;
  /** True when the product list was capped for this scan. */
  truncated: boolean;
  /**
   * True when at least one product could not be read (the feed was down, rate
   * limited, or unreachable). The caller must NOT resolve findings on an
   * incomplete scan: an unreachable feed is not evidence a host was fixed.
   */
  incomplete: boolean;
  /** True when nothing was queried because matching is off or offline. */
  skipped: boolean;
}

/**
 * Match an installed-software list against NVD. Never throws: a scan has to
 * finish and record what it found even when the feed is unreachable.
 */
export async function matchInstalledSoftware(
  software: InstalledSoftware[],
  fetchFn: NvdFetchLike = defaultFetch,
  opts: { now?: () => number; sleep?: (ms: number) => Promise<void> } = {},
): Promise<SoftwareScanResult> {
  const result: SoftwareScanResult = { matches: [], recognised: 0, unrecognised: 0, versionless: 0, truncated: false, incomplete: false, skipped: false };
  if (!Array.isArray(software) || software.length === 0) return result;
  if (!nvdEnabled()) {
    if (!offlineLogged) {
      offlineLogged = true;
      nvdLog.info(process.env.EXSIEM_OFFLINE === "true"
        ? "EXSIEM_OFFLINE=true — installed software is inventoried but not matched against NVD"
        : "NVD_MATCHING_ENABLED=false — installed software is inventoried but not matched");
    }
    result.skipped = true;
    return result;
  }

  // Group by product so one request covers every host copy of, say, Chrome.
  const byProduct = new Map<string, { product: CpeProduct; installs: { name: string; version: string }[] }>();
  for (const sw of software) {
    const product = cpeFor(sw?.name);
    if (!product) { result.unrecognised++; continue; }
    result.recognised++;
    const version = String(sw?.version ?? "").trim();
    if (!version) { result.versionless++; continue; }
    const key = `${product.vendor}:${product.product}`;
    if (!byProduct.has(key)) byProduct.set(key, { product, installs: [] });
    byProduct.get(key)!.installs.push({ name: String(sw.name), version });
  }

  let queried = 0;
  for (const { product, installs } of byProduct.values()) {
    if (queried >= MAX_PRODUCTS_PER_SCAN) { result.truncated = true; break; }
    queried++;
    const doc = await fetchProduct(product, fetchFn, opts.now, opts.sleep);
    if (!doc) { result.incomplete = true; continue; }
    for (const install of installs) {
      for (const f of matchesForVersion(doc, product, install.version)) {
        result.matches.push({ ...f, product, installedName: install.name, installedVersion: install.version });
      }
    }
  }
  return result;
}
