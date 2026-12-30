/**
 * NVD matching for installed third-party software (Windows and macOS), and for
 * what a Linux host installed outside its distribution (snaps, Flatpaks).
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
 * Everything is injectable (fetch, clock, store) and the network is bounded:
 * results are cached per product, requests are rate-limited to NVD's published
 * limits (5 per 30s without a key, 50 with one), and EXSIEM_OFFLINE never
 * touches the network.
 *
 * The cache is two layers. The in-memory map empties on every restart; behind it
 * server/nvdStore.ts keeps a persistent copy of exactly the products in the
 * curated map, so a restart does not refetch and an unreachable NVD (or
 * EXSIEM_OFFLINE=true) is served from the last copy — labelled with where it
 * came from and how old it is (NvdSource, asOf), never passed off as fresh.
 *
 * #StumpIndustriesLLC;)
 */
import { createChildLogger } from "./logger";
import { safeFetchJson } from "./lib/ssrfGuard";
import {
  nvdStoreEnabled, nvdStoreTtlMs, readStoredProduct, writeStoredProduct, resetNvdStoreState, isRowFresh,
  type NvdProductStore, type NvdSource,
} from "./nvdStore";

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
export const NVD_MAX_PAGES = 5;
/** The most CVEs one product's document can hold: what the page walk will read, and what an import will accept. */
export const NVD_MAX_CVES_PER_PRODUCT = NVD_PAGE_SIZE * NVD_MAX_PAGES;

export function nvdBaseUrl(): string {
  return (process.env.NVD_API_BASE_URL || DEFAULT_BASE).replace(/\/+$/, "");
}
export function nvdApiKey(): string | null {
  const k = (process.env.NVD_API_KEY ?? "").trim();
  return k ? k : null;
}
/** NVD_MATCHING_ENABLED=false is the hard off switch: nothing is read from any source. */
export function nvdMatchingEnabled(): boolean {
  return process.env.NVD_MATCHING_ENABLED !== "false";
}
/** EXSIEM_OFFLINE=true: the network is never contacted, whatever else is configured. */
export function nvdOffline(): boolean {
  return process.env.EXSIEM_OFFLINE === "true";
}
/**
 * Will installed software be matched at all? Offline used to mean no: nothing
 * was cached across a restart, so there was nothing to match against. With the
 * persistent store (NVD_STORE_ENABLED, on by default) an offline manager still
 * matches from the last copy it holds, and still never calls the network.
 */
export function nvdEnabled(): boolean {
  return nvdMatchingEnabled() && (!nvdOffline() || nvdStoreEnabled());
}
/** NVD's published rate limit: 5 requests per 30s without a key, 50 with one. */
export function nvdMinRequestGapMs(): number {
  return nvdApiKey() ? 600 : 6000;
}

// ── Name → CPE ───────────────────────────────────────────────────────────────

export interface CpeProduct {
  vendor: string;
  product: string;
  label: string;
  /** The CPE part: "a" an application (the default), "o" an operating system. */
  part?: "a" | "o";
}

/** "cpe:2.3:<part>:<vendor>:<product>" — what NVD is asked for, and what an entry has to name. */
export function cpeBase(product: CpeProduct): string {
  return `cpe:2.3:${product.part ?? "a"}:${product.vendor}:${product.product}`;
}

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
  // "esr" is KEPT: Firefox ESR is its own CPE (mozilla:firefox_esr), released
  // on its own branch — matched as rapid-release Firefox, a patched ESR 115.16.1
  // read as vulnerable to every Firefox CVE fixed in 116 and later.
  s = s.replace(/\b(?:lts|msi|installer|setup|update|edition|release)\b/g, " ");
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
  ["mozilla firefox esr", "mozilla", "firefox_esr", "Mozilla Firefox ESR"],
  ["firefox esr", "mozilla", "firefox_esr", "Mozilla Firefox ESR"],
  ["microsoft edge", "microsoft", "edge_chromium", "Microsoft Edge"],
  ["brave", "brave", "brave", "Brave"],
  ["brave browser", "brave", "brave", "Brave"],          // the macOS application's name
  ["opera", "opera", "opera_browser", "Opera"],
  ["opera stable", "opera", "opera_browser", "Opera"],   // Windows: "Opera Stable 113.0.5230.47"
  ["vivaldi", "vivaldi", "vivaldi", "Vivaldi"],
  // Runtimes and interpreters. Oracle Java's own display names are recognised
  // by ORACLE_JAVA_NAME (the cleaner leaves "java 8 381" of them) and matched
  // by release line (javaTarget); "java" is the bare name.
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
  ["zoom", "zoom", "zoom", "Zoom"],                      // also read as workplace_desktop and meetings (ALSO_FILED_UNDER)
  ["zoom workplace", "zoom", "zoom", "Zoom"],            // Windows: "Zoom Workplace (64-bit)", the client since 6.0
  ["zoom.us", "zoom", "zoom", "Zoom"],                   // the macOS application's name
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
  ["docker desktop", "docker", "docker_desktop", "Docker Desktop"], // also read as docker:desktop (ALSO_FILED_UNDER)
  ["docker", "docker", "docker_desktop", "Docker Desktop"],         // the macOS application: Docker.app is Docker Desktop
  ["git", "git-scm", "git", "Git"],
  ["visual studio code", "microsoft", "visual_studio_code", "Visual Studio Code"],
  ["microsoft visual studio code", "microsoft", "visual_studio_code", "Visual Studio Code"], // and "(User)"
  ["jenkins", "jenkins", "jenkins", "Jenkins"],
  ["postgresql", "postgresql", "postgresql", "PostgreSQL"],
  ["mysql", "oracle", "mysql", "MySQL"],
  ["mysql server", "oracle", "mysql", "MySQL"],          // Windows: "MySQL Server 8.0"
  ["mongodb", "mongodb", "mongodb", "MongoDB"],
  ["redis", "redis", "redis", "Redis"],
  ["openssl", "openssl", "openssl", "OpenSSL"],
  ["curl", "haxx", "curl", "curl"],
  ["splunk universal forwarder", "splunk", "universal_forwarder", "Splunk Universal Forwarder"],
  // Windows servers: what an administrator installs beside the OS. Their own
  // Uninstall display names, as normalizeProductName leaves them.
  ["powershell", "microsoft", "powershell", "PowerShell 7"],                  // "PowerShell 7-x64" (Windows PowerShell 5.1 is part of the OS, not listed)
  ["microsoft asp.net core", "microsoft", "asp.net_core", "ASP.NET Core"],     // "… Hosting Bundle", "… Runtime"
  ["microsoft asp.net core-shared framework", "microsoft", "asp.net_core", "ASP.NET Core"], // "Microsoft ASP.NET Core 8.0.4 - Shared Framework (x64)"
  ["microsoft windows desktop runtime", "microsoft", ".net", "Microsoft .NET"], // its CVEs are filed under .NET
  ["openssl light", "openssl", "openssl", "OpenSSL"],                         // Shining Light's "OpenSSL 3.2.1 Light (64-bit)"
  ["win64 openssl", "openssl", "openssl", "OpenSSL"],                         // "Win64 OpenSSL v3.2.1"
  ["win64 openssl light", "openssl", "openssl", "OpenSSL"],
  ["win32 openssl", "openssl", "openssl", "OpenSSL"],
  ["win32 openssl light", "openssl", "openssl", "OpenSSL"],
  ["vmware tools", "vmware", "tools", "VMware Tools"],                        // on every VMware guest
  ["apache http server", "apache", "http_server", "Apache HTTP Server"],
  // macOS applications
  ["safari", "apple", "safari", "Safari"],
  ["xcode", "apple", "xcode", "Xcode"],
  ["iterm2", "iterm2", "iterm2", "iTerm2"],
  ["iterm", "iterm2", "iterm2", "iTerm2"],               // iTerm2 installs as iTerm.app
  ["libreoffice", "libreoffice", "libreoffice", "LibreOffice"],
  ["dropbox", "dropbox", "dropbox", "Dropbox"],
  ["google drive", "google", "drive", "Google Drive"],
  ["1password", "1password", "1password", "1Password"],
  ["keepass", "keepass", "keepass", "KeePass"],
  ["keepass password safe", "keepass", "keepass", "KeePass"], // Windows: "KeePass Password Safe 2.55"
  ["thunderbird", "mozilla", "thunderbird", "Mozilla Thunderbird"],
  ["mozilla thunderbird", "mozilla", "thunderbird", "Mozilla Thunderbird"],
] as [string, string, string, string][]).map(([key, vendor, product, label]) => [key, { vendor, product, label }]));

/**
 * The CPE this installed name means, or null when the map does not cover it.
 * Null is a first-class answer: it is counted and reported, never guessed at.
 */
export function cpeFor(name: string | null | undefined): CpeProduct | null {
  if (isComponentNotProduct(name)) return null;
  if (ORACLE_JAVA_NAME.test(String(name ?? "").trim())) return CPE_MAP["java"];
  let norm = normalizeProductName(name);
  if (!norm) return null;
  if (CPE_MAP[norm]) return CPE_MAP[norm];
  // A bare major number after the name — "PostgreSQL 15", "1Password 7" — is
  // part of the version, not the product. Dotted versions are already gone.
  const stem = norm.replace(/ \d+$/, "");
  if (stem !== norm && CPE_MAP[stem]) return CPE_MAP[stem];
  norm = stem;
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

/**
 * Oracle Java as Windows names it — the JRE "Java 8 Update 381" (and
 * "… (64-bit)"), the JDK "Java(TM) SE Development Kit 17.0.9 (64-bit)" and
 * "Java SE Development Kit 8 Update 381 (64-bit)". The name cleaner drops
 * "Update" and leaves "java 8 381", which no key matched: Java, among the most
 * attacked runtimes on a Windows estate, was never matched at all. An updater
 * ("Java Auto Updater") never gets here — isComponentNotProduct comes first —
 * and other vendors' builds of OpenJDK (Temurin, Corretto, Zulu, Microsoft's)
 * are not named "Java …" and are not Oracle's.
 */
const ORACLE_JAVA_NAME = /^java(?:\s*\(tm\))?\s+(?:[5-8]\s+update\s+\d+|se\s+(?:development\s+kit|runtime\s+environment))\b/i;

/**
 * Other CPEs NVD files a product under, read beside its own. Oracle's Java SE
 * advisories name the JRE and the JDK (CVE-2024-20945, CVE-2024-21210 list
 * oracle:jdk 1.8.0 update391, 11.0.21, 17.0.9, 21.0.1, and oracle:jre).
 */
export const ALSO_FILED_UNDER: Readonly<Record<string, CpeProduct[]>> = {
  "oracle:jre": [{ vendor: "oracle", product: "jdk", label: "Oracle Java" }],
  // Adobe's two tracks: Classic under acrobat / acrobat_reader, Continuous
  // under acrobat_dc / acrobat_reader_dc (adobeTarget reads the one the build is on).
  "adobe:acrobat": [{ vendor: "adobe", product: "acrobat_dc", label: "Adobe Acrobat" }],
  "adobe:acrobat_reader": [{ vendor: "adobe", product: "acrobat_reader_dc", label: "Adobe Acrobat Reader" }],
  "adobe:acrobat_reader_dc": [{ vendor: "adobe", product: "acrobat_reader", label: "Adobe Acrobat Reader" }],
  // Zoom's client is cpe:2.3:a:zoom:workplace_desktop:<v>:…:<windows|macos|linux>
  // since 6.0 (CVE-2025-30670: windows, before 6.3.10); its older CVEs are
  // filed as zoom:meetings and zoom:zoom. The version line runs on (5.x → 6.x),
  // so all three are read; target_sw keeps each platform's own.
  "zoom:zoom": [{ vendor: "zoom", product: "workplace_desktop", label: "Zoom" }, { vendor: "zoom", product: "meetings", label: "Zoom" }],
  // Docker Desktop is in NVD as docker:desktop (CVE-2024-6222, before 4.29.0;
  // CVE-2022-38730, …:windows) and as docker:docker_desktop (CVE-2023-0628).
  "docker:docker_desktop": [{ vendor: "docker", product: "desktop", label: "Docker Desktop" }],
};
const cpesOf = (product: CpeProduct): CpeProduct[] => [product, ...(ALSO_FILED_UNDER[productKeyOf(product)] ?? [])];

/**
 * Homebrew formulae and MacPorts ports whose CPE in NVD is certain, by package
 * name with its version suffix removed (packageManagerBase). A package name is
 * not a display name, so it has a map of its own and never reaches the
 * display-name map's cleaner or prefix rule: Homebrew's "docker" is the CLI,
 * not Docker Desktop, and "python-tk@3.12" is not Python.
 */
export const PACKAGE_MANAGER_CPE: Readonly<Record<string, CpeProduct>> = {
  curl: CPE_MAP["curl"], openssl: CPE_MAP["openssl"], git: CPE_MAP["git"], node: CPE_MAP["node.js"], nodejs: CPE_MAP["node.js"],
  python: CPE_MAP["python"], nginx: CPE_MAP["nginx"], postgresql: CPE_MAP["postgresql"], redis: CPE_MAP["redis"],
  php: CPE_MAP["php"], ruby: CPE_MAP["ruby"], go: CPE_MAP["go programming language"], mysql: CPE_MAP["mysql"],
  nmap: CPE_MAP["nmap"], wireshark: CPE_MAP["wireshark"], openvpn: CPE_MAP["openvpn"], tomcat: CPE_MAP["apache tomcat"],
  wget: { vendor: "gnu", product: "wget", label: "GNU Wget" },
  sqlite: { vendor: "sqlite", product: "sqlite", label: "SQLite" },
  libxml2: { vendor: "xmlsoft", product: "libxml2", label: "libxml2" },
};

/** The package managers an inventory names, as a finding names them. */
const PACKAGE_MANAGER_NAME = { homebrew: "Homebrew", macports: "MacPorts", snap: "snap", flatpak: "Flatpak", msix: "MSIX" } as const;

/**
 * Chromium is filed in NVD under Google Chrome's CPE: Chromium's CVEs are
 * written "in Google Chrome prior to <version>" against google:chrome, and the
 * chromium:chromium CPE holds a handful of stray entries from 2011. Chromium's
 * versions are Chrome's (the Flathub builds of both are 156.0.8078.47 on the
 * same days). Its own label, so a finding says Chromium.
 */
const CHROMIUM: CpeProduct = { vendor: "google", product: "chrome", label: "Chromium" };

/**
 * Snaps and Flatpaks whose CPE in NVD is certain — a Linux host's applications
 * installed OUTSIDE its distribution, which the distribution's advisories (OSV)
 * do not cover. Keyed by the snap's name (an instance key, "firefox_esr",
 * dropped: linuxAppBase) and by the Flatpak application ID, exactly. A package
 * ID is not a display name: it never reaches the display-name map's cleaner or
 * prefix rule, and an ID not here is counted as unmatched. Firefox's ESR is
 * read from the version (productForInstall).
 */
export const LINUX_APP_CPE: Readonly<Record<"snap" | "flatpak", Readonly<Record<string, CpeProduct>>>> = {
  snap: {
    firefox: CPE_MAP["firefox"],
    thunderbird: CPE_MAP["thunderbird"],
    chromium: CHROMIUM,
  },
  flatpak: {
    "org.mozilla.firefox": CPE_MAP["firefox"],
    "org.mozilla.Thunderbird": CPE_MAP["thunderbird"],
    "com.google.Chrome": CPE_MAP["google chrome"],
    "org.chromium.Chromium": CHROMIUM,
  },
};

/** The map key of a snap or Flatpak entry: a snap's parallel-install instance key ("firefox_esr" → "firefox") dropped. */
export function linuxAppBase(manager: "snap" | "flatpak", name: string): string {
  const n = String(name ?? "").trim();
  return manager === "snap" ? n.replace(/_[a-z0-9]{1,10}$/, "") : n;
}

/**
 * A snap's or Flatpak's version as the release it packages. The packager's
 * iteration after a hyphen is not part of it: Mozilla's snaps are "131.0.3-1"
 * and "128.3.1esr-1", Flathub's Google Chrome "156.0.8078.47-1". Kept, a
 * patched 131.0.3-1 read as NEWER than an inclusive "131.0.3" bound.
 */
export function linuxAppRelease(version: string): string {
  return String(version ?? "").trim().replace(/^(\d[0-9A-Za-z.]*?)-\d+$/, "$1");
}

/**
 * A snap or Flatpak entry as what it is matched as. A Mozilla beta or nightly
 * ("132.0b9", "133.0a1") is no release NVD's ranges decide — its fixes land
 * before the release they are filed against — so it is recognised, matched to
 * nothing, and keeps its findings.
 */
function linuxAppTarget(manager: "snap" | "flatpak", name: string, version: string): InstallTarget | null {
  const named = LINUX_APP_CPE[manager][linuxAppBase(manager, name)];
  if (!named) return null;
  const release = linuxAppRelease(version);
  const product = productForInstall(named, release);
  const label = `${product.label} (${PACKAGE_MANAGER_NAME[manager]} ${name})`;
  if (product.vendor === "mozilla" && /\d[ab]\d+$/i.test(release)) return { label, cpes: [], version: release, unassessable: true, manager };
  return { label, cpes: cpesOf(product), version: release, manager };
}

/**
 * Store and MSIX packages whose CPE AND version are certain, by the package's
 * identity name. A Store app's version is the package's, which need not be the
 * product's: each entry translates it, or the install is undecided.
 *
 * Only the Store's Python. Its identity is PythonSoftwareFoundation.Python.<X.Y>
 * and its version <X>.<Y>.<micro << 8 | level << 4 | serial>.0 (CPython's
 * PC/layout/support/appxmanifest.py and constants.py: VER_FIELD3 = VER_MICRO
 * << 8 | VER_FIELD4, the last byte of sys.hexversion) — 3.12.2032.0 is 3.12.7.
 * Not mapped: the new Teams (MSTeams; NVD's entries for it mix build schemes),
 * Firefox's MSIX (one identity for the release and ESR, whose version loses
 * its "esr" — 128.3.1esr is 128.3.1.0), Windows Terminal, PowerShell,
 * WhatsApp, Spotify: no CPE and version scheme certain enough.
 */
export const MSIX_PACKAGES: ReadonlyArray<{ name: RegExp; product: CpeProduct; release: (identity: RegExpMatchArray, version: string) => string | null }> = [
  { name: /^PythonSoftwareFoundation\.Python\.(\d+)\.(\d+)$/, product: CPE_MAP["python"], release: storePythonRelease },
];

/**
 * The CPython release a Store Python package version is: "3.12.2032.0" → "3.12.7"
 * (2032 = 7 << 8 | 0xF0, a final release). Null for an alpha, beta or release
 * candidate (level 0xA–0xC), or a version that is not this identity's X.Y.
 */
export function storePythonRelease(identity: RegExpMatchArray, version: string): string | null {
  const v = String(version ?? "").trim().match(/^(\d+)\.(\d+)\.(\d+)\.0$/);
  if (!v || v[1] !== identity[1] || v[2] !== identity[2]) return null;
  const field3 = Number(v[3]);
  if (field3 > 0xffff || (field3 & 0xff) !== 0xf0) return null;
  return `${v[1]}.${v[2]}.${field3 >> 8}`;
}

/**
 * The release a python.org Python on Windows is. Its installer writes the
 * release into the version's third field as micro × 1000 + level × 10 + serial
 * (CPython's PCbuild/python.props, Field3Value: level 10 alpha, 11 beta, 12
 * release candidate, 15 final — "3.5.2a1" is 2101), so the uninstall entry's
 * DisplayVersion for Python 3.12.7 is "3.12.7150.0", for 3.13.0 "3.13.150.0",
 * for 2.7.18 "2.7.18150". Compared as written, 3.12.7150 sat above every fix
 * NVD names, and a python.org Python on Windows was never matched. A third
 * field under 100 is not the encoding (no CPython micro release reaches 100)
 * and is read as written — what another installer, or a Mac's application,
 * reports. Null: an alpha, beta or release candidate, or a level the scheme
 * does not have — undecided, its findings stand.
 */
export function pythonOrgRelease(version: string): string | null {
  const v = String(version ?? "").trim();
  const m = v.match(/^(\d+)\.(\d+)\.(\d+)(?:\.0)?$/);
  if (!m || Number(m[3]) < 100) return v;
  const field3 = Number(m[3]);
  const micro = Math.floor(field3 / 1000), level = Math.floor((field3 % 1000) / 10), serial = field3 % 10;
  if (level !== 15 || serial !== 0) return null;
  return `${m[1]}.${m[2]}.${micro}`;
}

/** A Store or MSIX entry as what it is matched as: "Python (MSIX PythonSoftwareFoundation.Python.3.12)". */
function msixTarget(name: string, version: string): InstallTarget | null {
  for (const entry of MSIX_PACKAGES) {
    const identity = name.match(entry.name);
    if (!identity) continue;
    const label = `${entry.product.label} (${PACKAGE_MANAGER_NAME.msix} ${name})`;
    if (!version) return { label, cpes: cpesOf(entry.product), version: "", manager: "msix" };
    const release = entry.release(identity, version);
    if (!release) return { label, cpes: [], version, unassessable: true, manager: "msix" };
    return { label, cpes: cpesOf(entry.product), version: release, manager: "msix" };
  }
  return null;
}

/**
 * A package's name without the version its name carries. Homebrew writes it
 * after "@" ("python@3.12", "openssl@3", "postgresql@16"); MacPorts runs it
 * into the name ("python312", "nodejs22", "php83", "openssl3", "sqlite3") —
 * only for the stems listed, so "libxml2" stays libxml2 and "php83-openssl"
 * (an extension) is not PHP.
 */
export function packageManagerBase(manager: "homebrew" | "macports", name: string): string {
  const n = String(name ?? "").trim().toLowerCase();
  if (manager === "homebrew") return n.replace(/@[\d.]+$/, "");
  const m = n.match(/^(python|nodejs|postgresql|php|ruby|openssl|mysql|wireshark)\d+$/);
  return m ? m[1] : n === "sqlite3" ? "sqlite" : n;
}

/**
 * Entries that carry a product's NAME but are not the product: its updater, its
 * maintenance service, a reference pack. Each has a version of its own, and
 * matched against the product's CVEs that version is "older than every fix".
 * "Microsoft Edge Update" (1.3.x — present on nearly every Windows 10/11 host)
 * reached microsoft:edge_chromium and filed every Edge CVE, permanently.
 * "Java 8 Update 381" is Java itself: there "Update" is followed by its number.
 * The .NET Framework is serviced through Windows Update (the windows-update
 * scan), and microsoft:.net is .NET 5 and later, whose ranges a 4.8.1 sits under.
 * A plug-in or add-in is another product's extension with its own version:
 * "Microsoft Teams Meeting Add-in for Microsoft Office" (1.x) reached
 * microsoft:teams, and "Zoom Workplace" must not carry its Outlook plug-in.
 */
export function isComponentNotProduct(raw: string | null | undefined): boolean {
  const s = String(raw ?? "").toLowerCase();
  return /\bupdate\b(?!\s*\d)/.test(s)
    || /\b(?:updater|update helper|update service|maintenance service|crash ?(?:handler|reporter))\b/.test(s)
    || /\.net framework\b/.test(s)
    || /\btargeting pack\b/.test(s)
    || /\b(?:plug-?in|add-?in)s?\b/.test(s);
}

/**
 * The product an install is, given its version as well as its name. A Mac's
 * Firefox ESR is "Firefox" like the rapid release, and only its version says
 * which branch it is ("115.16.1esr").
 */
export function productForInstall(product: CpeProduct, version: string): CpeProduct {
  if (product.vendor === "mozilla" && product.product === "firefox" && /esr\s*$/i.test(version)) return CPE_MAP["firefox esr"];
  return product;
}

/** The host platform an NVD configuration is tested against (null: unknown, nothing is filtered). */
export type HostPlatform = "windows" | "macos" | "linux";

/**
 * Linux in an agent's OS string. The agent reports /etc/os-release's
 * PRETTY_NAME and the kernel ("Ubuntu 24.04.1 LTS 6.8.0-45-generic", "Fedora
 * Linux 40 (Workstation Edition) 6.10.6-200.fc40.x86_64", "SteamOS 3.6.19
 * 6.5.0-valve22-1-neptune-65"), or "Linux <kernel>" when it cannot read it —
 * and many distributions' names do not say "Linux".
 */
const LINUX_OS = /\b(?:linux|gnu|ubuntu|kubuntu|xubuntu|debian|raspbian|fedora|centos|rhel|red hat|rocky|almalinux|suse|opensuse|alpine|mint|pop!_os|elementary|zorin|manjaro|endeavouros|garuda|arch|steamos|bazzite|nobara|kali|parrot|gentoo|nixos|void|solus|deepin|neon|mx|amzn|amazon)\b/i;

/** Windows / macOS / Linux from an agent's OS string; null for anything else. */
export function hostPlatformOf(os: string | null | undefined): HostPlatform | null {
  const s = String(os ?? "");
  if (/\bwin(?:dows|32|64)/i.test(s)) return "windows";
  if (/\b(darwin|macos|mac os|osx)\b/i.test(s)) return "macos";
  if (LINUX_OS.test(s)) return "linux";
  return null;
}

// ── The host's own operating system ──────────────────────────────────────────
//
// A Mac's software scan used to match its applications and never its macOS,
// though NVD files hundreds of CVEs a year against the OS itself — the matcher
// only ever asked for, and only ever read, application CPEs (part "a"). macOS
// 11 and later is apple:macos; Mac OS X 10.x is apple:mac_os_x. Windows is not
// here: its OS is assessed by its missing updates, through MSRC (the
// windows-update scan); a Linux host's by its distribution's packages (OSV).
export const MACOS: CpeProduct = { vendor: "apple", product: "macos", label: "macOS", part: "o" };
export const MAC_OS_X: CpeProduct = { vendor: "apple", product: "mac_os_x", label: "macOS", part: "o" };
export const OS_PRODUCTS: readonly CpeProduct[] = [MACOS, MAC_OS_X];

/**
 * The macOS release in an agent's OS string — "macOS 14.2.1 (23C71) Darwin
 * 23.2.0" (the agent's describeMacOs) → "14.2.1". Null when it names none: an
 * agent whose sw_vers could not be read reports the kernel alone ("Darwin
 * 23.2.0"), and a kernel release is not a macOS version.
 */
export function macOsVersionOf(os: string | null | undefined): string | null {
  const m = String(os ?? "").match(/\bmac ?os(?: x)?\s+(\d+(?:\.\d+){0,3})\b/i);
  return m ? m[1] : null;
}

/** The host's macOS as an inventory entry of its own, for the software scan. */
export function macOsInstall(os: string | null | undefined): InstalledSoftware {
  return { name: MACOS.label, version: macOsVersionOf(os), origin: "os" };
}

/** The key a product is cached under, in memory and in the persistent store: `vendor:product`. */
export function productKeyOf(product: CpeProduct): string {
  return `${product.vendor}:${product.product}`;
}

/**
 * Every distinct product the matcher can look up — the whole set the
 * persistent store is allowed to hold, and the set its refresher walks. Several
 * display names share a product ("chrome" and "google chrome"), so this is the
 * map's VALUES, deduplicated, with the operating systems beside them.
 */
export function curatedProducts(): CpeProduct[] {
  const byKey = new Map<string, CpeProduct>();
  // A Firefox snap or Flatpak may be ESR (productForInstall): firefox_esr is a product it can be read as.
  const linuxApps = [...Object.values(LINUX_APP_CPE.snap), ...Object.values(LINUX_APP_CPE.flatpak)].flatMap((p) => [p, productForInstall(p, "esr")]);
  for (const p of [...Object.values(CPE_MAP).flatMap(cpesOf), ...OS_PRODUCTS, ...Object.values(PACKAGE_MANAGER_CPE).flatMap(cpesOf), ...linuxApps.flatMap(cpesOf), ...MSIX_PACKAGES.map((m) => m.product).flatMap(cpesOf)]) {
    if (!byKey.has(productKeyOf(p))) byKey.set(productKeyOf(p), p);
  }
  return [...byKey.values()];
}

// ── Versions ─────────────────────────────────────────────────────────────────

/**
 * A version as display names and bundles write it, reduced to the version.
 *   "5.17.5 (24604)" → "5.17.5"   a build number in parentheses (Zoom, many Mac
 *                                  apps) — kept, it made a patched 5.17.5 read
 *                                  OLDER than the 5.17.5 fix;
 *   "Version 3.0"    → "3.0"      leading text — kept, it compared NEWER than
 *                                  every version, so nothing ever matched;
 *   "115.16.1esr"    → "115.16.1" the ESR marker (the product says ESR).
 */
export function cleanVersion(v: string): string {
  return String(v ?? "").trim()
    .replace(/\s*\([^)]*\)\s*$/, "")
    .replace(/^[^0-9]*(?=[0-9])/, "")
    .replace(/esr\s*$/i, "")
    .trim();
}

/**
 * Compare dotted versions numerically, segment by segment. Missing segments are
 * 0. A pre-release after a hyphen ("10.0.0-rc1") is older than its release.
 */
export function compareVersions(a: string, b: string): number {
  const split = (v: string) => {
    const c = cleanVersion(v);
    const m = c.match(/^(.*?\d)-([a-z][0-9a-z.-]*)$/i);
    return m ? { rel: m[1], pre: m[2].toLowerCase() } : { rel: c, pre: "" };
  };
  const pa = split(a); const pb = split(b);
  const byRelease = compareRelease(pa.rel, pb.rel);
  if (byRelease !== 0 || pa.pre === pb.pre) return byRelease;
  if (!pa.pre) return 1;           // 10.0.0 is newer than 10.0.0-rc1
  if (!pb.pre) return -1;
  return pa.pre < pb.pre ? -1 : 1;
}

function compareRelease(a: string, b: string): number {
  const norm = (v: string) => String(v ?? "").split(/[.+_-]/).filter((x) => x !== "");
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

/** A CPE 2.3 name's fields (cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other). */
function cpeFields(criteria: string): string[] {
  return String(criteria ?? "").split(/(?<!\\):/);
}

/** Does a CPE's target_sw allow this host? "*" and "-" mean any platform. */
function targetSwAllows(criteria: string, platform: HostPlatform | null): boolean {
  if (!platform) return true;
  const t = (cpeFields(criteria)[10] ?? "*").toLowerCase();
  if (t === "*" || t === "-" || t === "") return true;
  return platform === "windows" ? /^windows/.test(t) : platform === "macos" ? /^mac/.test(t) : /^linux/.test(t);
}

/**
 * Can a configuration's "running on" node be this host? An OS node names its
 * platform: Windows for a Windows host, macOS (mac_os, mac_os_x, macos) for a
 * Mac, Linux (linux:linux_kernel, or a distribution: ubuntu_linux,
 * debian_linux, enterprise_linux) for a Linux host; Android, iOS and ChromeOS
 * are none of them. An application or hardware entry cannot be decided from an
 * inventory, so it is not ruled out.
 */
function platformNodeAllows(node: any, platform: HostPlatform): boolean {
  for (const m of Array.isArray(node?.cpeMatch) ? node.cpeMatch : []) {
    const f = cpeFields(String(m?.criteria ?? ""));
    if (f[2] !== "o") return true;
    const vendorProduct = `${f[3]}:${f[4]}`.toLowerCase();
    const runsHere = platform === "windows" ? /^microsoft:windows/.test(vendorProduct)
      : platform === "macos" ? /^apple:mac/.test(vendorProduct)
      : /linux/.test(vendorProduct);
    if (runsHere) return true;
  }
  return false;
}

/**
 * The cpeMatch entries naming `wanted` that can apply to this host. NVD writes
 * "Zoom on Android" and "Chrome on Android" as a configuration that ANDs the
 * application with the platform it runs on, and per-platform products with
 * target_sw; flattening the configurations dropped both, so a Windows Zoom was
 * filed with an Android-only CVE. With the platform unknown nothing is dropped.
 */
function applicableMatches(cve: any, wanted: string, platform: HostPlatform | null, editions?: readonly string[]): CpeMatch[] {
  const out: CpeMatch[] = [];
  const names = (m: any) => m?.vulnerable !== false && typeof m?.criteria === "string" && m.criteria.toLowerCase().startsWith(wanted);
  for (const conf of Array.isArray(cve?.configurations) ? cve.configurations : []) {
    const nodes = Array.isArray(conf?.nodes) ? conf.nodes : [];
    const isProductNode = (node: any) => (Array.isArray(node?.cpeMatch) ? node.cpeMatch : []).some(names);
    if (platform && String(conf?.operator ?? "").toUpperCase() === "AND"
      && !nodes.filter((node: any) => !isProductNode(node)).every((node: any) => platformNodeAllows(node, platform))) continue;
    for (const node of nodes) {
      for (const m of Array.isArray(node?.cpeMatch) ? node.cpeMatch : []) {
        if (names(m) && targetSwAllows(m.criteria, platform) && editionAllows(m.criteria, editions)) out.push(m as CpeMatch);
      }
    }
  }
  return out;
}

/**
 * Is a CPE's sw_edition (field 9) one this install can be? "*", "-" and an
 * empty field name no edition and always can; with no list, every edition can
 * (the matcher's behaviour for every product that has no editions to tell
 * apart). A specific edition outside the list is another build of the product.
 */
function editionAllows(criteria: string, editions: readonly string[] | undefined): boolean {
  if (!editions) return true;
  const e = (cpeFields(criteria)[9] ?? "*").toLowerCase();
  return e === "*" || e === "-" || e === "" || editions.includes(e);
}

/** How one install is read against NVD's entries beyond the plain version rules. */
export interface MatchRules {
  /** The sw_edition values (CPE field 9) that are this install's; see editionAllows. */
  editions?: readonly string[];
  /**
   * "os": an operating system release. An exact entry that also names an update
   * level ("10.15.7:security_update_2021-004_catalina", "13.4.1:-") is about a
   * security-update level of that release, which the OS string never carries:
   * at that release it is undecided, never a match and never a clean bill.
   *
   * "oracle-java": Oracle's Critical Patch Updates name only the LAST affected
   * release of each line ("8u391, 11.0.21, 17.0.9, 21.0.1"), and NVD writes
   * them as exact entries ("jdk:1.8.0:update391", "jdk:17.0.9"). Such an entry
   * is an inclusive upper bound within its line — that release and every
   * earlier one of the same line (8, 11, 17, 21) — never equality: read as
   * equality only an install at exactly 8u391 was affected, and 8u381 not.
   */
  scheme?: "os" | "oracle-java";
}

type Verdict = "yes" | "no" | "undecided";

function verdictFor(version: string, m: CpeMatch, rules: MatchRules): Verdict {
  if (rules.scheme === "oracle-java") {
    const hasRange = m.versionStartIncluding || m.versionStartExcluding || m.versionEndIncluding || m.versionEndExcluding;
    const f = cpeFields(String(m.criteria ?? ""));
    const exact = f[5] ?? "*";
    if (!hasRange && exact !== "*" && exact !== "-") {
      const bound = javaReleaseOfEntry(exact, f[6] ?? "*");
      const mine = javaReleaseOf("", version);
      if (!mine) return "undecided";
      if (!bound || bound.line !== mine.line) return "no";          // another line's release (or none this can place)
      if (mine.line <= 8 && bound.update === null) return "undecided"; // this line, at an update level it cannot read
      const atOrBelow = mine.line <= 8 ? (mine.update ?? 0) <= (bound.update ?? 0) : compareVersions(mine.text, bound.text) <= 0;
      return atOrBelow ? "yes" : "no";
    }
  }
  if (rules.scheme === "os") {
    const f = cpeFields(String(m.criteria ?? ""));
    const hasRange = m.versionStartIncluding || m.versionStartExcluding || m.versionEndIncluding || m.versionEndExcluding;
    const exact = f[5] ?? "*"; const update = f[6] ?? "*";
    if (!hasRange && exact !== "*" && exact !== "-" && update !== "*" && update !== "") {
      return compareVersions(version, exact) === 0 ? "undecided" : "no";
    }
  }
  return versionInMatch(version, m) ? "yes" : "no";
}

/** What NVD's entries say about one version of one CPE: the CVEs that affect it, and the ones they cannot decide. */
export interface Assessment { findings: NvdFinding[]; undecided: string[] }

/**
 * Decide which CVEs in an NVD response actually affect `version` of `product`.
 * Pure — the gate feeds it documents in NVD's published 2.0 shape.
 */
export function matchesForVersion(doc: any, product: CpeProduct, version: string, platform: HostPlatform | null = null, rules: MatchRules = {}): NvdFinding[] {
  return assessVersion(doc, product, version, platform, rules).findings;
}

/** matchesForVersion, and the CVEs whose entries could not decide this version (MatchRules.scheme). */
export function assessVersion(doc: any, product: CpeProduct, version: string, platform: HostPlatform | null = null, rules: MatchRules = {}): Assessment {
  const out: NvdFinding[] = [];
  const undecided: string[] = [];
  const wanted = `${cpeBase(product)}:`.toLowerCase();
  for (const entry of Array.isArray(doc?.vulnerabilities) ? doc.vulnerabilities : []) {
    const cve = entry?.cve;
    const id = typeof cve?.id === "string" ? cve.id : null;
    if (!id) continue;
    const relevant = applicableMatches(cve, wanted, platform, rules.editions);
    if (relevant.length === 0) continue;
    let hit: CpeMatch | undefined;
    let unsure = false;
    for (const m of relevant) {
      const v = verdictFor(version, m, rules);
      if (v === "yes") { hit = m; break; }
      if (v === "undecided") unsure = true;
    }
    if (!hit) { if (unsure && !undecided.includes(id)) undecided.push(id); continue; }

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
  return { findings: worstFirst(out), undecided };
}

/** Worst first, and deduplicated by CVE id — the first copy of a CVE that names a fix keeps it. */
function worstFirst<T extends NvdFinding>(findings: T[]): T[] {
  const byId = new Map<string, T>();
  for (const f of findings) {
    const held = byId.get(f.cveId);
    if (!held) byId.set(f.cveId, f);
    else if (held.fixedIn === null && f.fixedIn !== null) byId.set(f.cveId, { ...held, fixedIn: f.fixedIn });
  }
  return [...byId.values()].sort((a, b) => (b.cvssScore ?? -1) - (a.cvssScore ?? -1) || a.cveId.localeCompare(b.cveId));
}

// ── Lookup ───────────────────────────────────────────────────────────────────

export type NvdFetchLike = (url: string, init?: { headers?: Record<string, string> }) => Promise<{ ok: boolean; status: number; json(): any }>;

/** What a product read came from, and how old the data is (epoch ms). */
export interface ProductRead { doc: any; source: NvdSource; asOf: number }

/**
 * A product document that holds fewer CVEs than NVD said it has (OPS-17): the
 * page ceiling was reached. Such a document can still produce real findings,
 * but it cannot prove a host clean — the CVEs it lacks are the newest.
 */
export function isPartialProductDoc(doc: any): boolean {
  const total = Number(doc?.totalResults);
  const have = Array.isArray(doc?.vulnerabilities) ? doc.vulnerabilities.length : 0;
  return Number.isFinite(total) && have < total;
}

/** `read: null` is a remembered failure — the product could not be read and is not retried until `expiresAt`. */
interface CacheEntry { expiresAt: number; read: ProductRead | null }
const productCache = new Map<string, CacheEntry>();
let lastRequestAt = 0;
let offlineLogged = false;

export function clearNvdCache(): void { productCache.clear(); lastRequestAt = 0; offlineLogged = false; resetNvdStoreState(); }
/** Forget the in-memory copy of these products (all when none are named), so the next read looks at the store again. */
export function invalidateProductCache(keys?: string[]): void {
  if (!keys) { productCache.clear(); return; }
  for (const k of keys) productCache.delete(k);
}

const defaultFetch: NvdFetchLike = async (url, init) => {
  const r = await safeFetchJson(url, { headers: init?.headers ?? {}, timeoutMs: 30_000, totalTimeoutMs: 120_000, maxBytes: 32 * 1024 * 1024 });
  return { ok: r.ok, status: r.status, json: () => r.json() };
};

/**
 * One product, read from NVD page by page. Paced against the process-wide
 * request clock (so a scan and the background refresher never double the rate
 * between them) and bounded at NVD_MAX_PAGES. Null when any page could not be
 * read — half a product is never returned as the whole. Touches no cache: the
 * caller decides what a success or a failure is remembered as.
 */
export async function fetchProductFromNetwork(
  product: CpeProduct,
  fetchFn: NvdFetchLike = defaultFetch,
  now: () => number = () => Date.now(),
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
): Promise<{ doc: { totalResults: number; vulnerabilities: any[] }; pages: number } | null> {
  const key = productKeyOf(product);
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
  // The product's own part: an OS is cpe:2.3:o:…, and asked for as cpe:2.3:a:… NVD answers nothing.
  const match = encodeURIComponent(cpeBase(product));
  const vulnerabilities: any[] = [];
  let startIndex = 0;
  let total: number | null = null;
  let pages = 0;
  try {
    for (let page = 0; page < NVD_MAX_PAGES; page++) {
      await throttle();
      const url = `${nvdBaseUrl()}?virtualMatchString=${match}&resultsPerPage=${NVD_PAGE_SIZE}&startIndex=${startIndex}`;
      const res = await fetchFn(url, { headers });
      if (!res.ok) {
        nvdLog[res.status === 403 || res.status === 429 ? "warn" : "info"](
          `NVD ${key}: HTTP ${res.status}${res.status === 403 || res.status === 429 ? " — rate limited; set NVD_API_KEY to raise the limit" : ""}${page > 0 ? ` on page ${page + 1}` : ""}`);
        return null;
      }
      const doc = await res.json();
      pages++;
      const got = Array.isArray(doc?.vulnerabilities) ? doc.vulnerabilities : [];
      vulnerabilities.push(...got);
      const reported = Number(doc?.totalResults);
      total = Number.isFinite(reported) ? reported : null;
      startIndex += got.length;
      // A document that does not say how many there are, or that has been read
      // to its end, is complete. An empty page ends the walk whatever it says.
      if (total === null || got.length === 0 || startIndex >= total) break;
      if (page === NVD_MAX_PAGES - 1) {
        nvdLog.warn(`NVD ${key}: ${total} CVEs on record, read the first ${startIndex} (${NVD_MAX_PAGES} pages of ${NVD_PAGE_SIZE}); the newest are missing — the document is PARTIAL and any scan using it is incomplete`);
      }
    }
    return { doc: { totalResults: total ?? vulnerabilities.length, vulnerabilities }, pages: Math.max(1, pages) };
  } catch (e: any) {
    nvdLog.warn(`NVD ${key}: fetch failed (${e?.message ?? String(e)})`);
    return null;
  }
}

/**
 * Every CVE NVD holds for one product, and where it came from. In order of
 * preference:
 *   1. the in-memory copy, while it is fresh;
 *   2. the persisted row, while it is younger than NVD_STORE_TTL_HOURS
 *      (source "store");
 *   3. NVD itself — never when EXSIEM_OFFLINE=true — which refreshes BOTH the
 *      memory copy and the persisted row (source "network");
 *   4. the persisted row however old it is, when NVD could not be read or the
 *      manager is offline (source "stale-store", asOf = when it was read).
 * Null when no source has the product. Stale data is always labelled: a caller
 * that reports what it found reports `source` and `asOf` with it.
 */
export async function fetchProductDetailed(
  product: CpeProduct,
  fetchFn: NvdFetchLike = defaultFetch,
  now: () => number = () => Date.now(),
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
  store?: NvdProductStore,
): Promise<ProductRead | null> {
  const key = productKeyOf(product);
  const t = now();
  const cached = productCache.get(key);
  if (cached && t < cached.expiresAt) return cached.read;

  const useStore = nvdStoreEnabled();
  const ttl = nvdStoreTtlMs();
  const row = useStore ? await readStoredProduct(key, store) : null;
  if (row && isRowFresh(row.fetchedAt, t, ttl)) {
    const read: ProductRead = { doc: row.doc, source: "store", asOf: row.fetchedAt };
    productCache.set(key, { expiresAt: Math.min(t + CACHE_TTL_MS, row.fetchedAt + ttl), read });
    return read;
  }

  let networkFailed = false;
  if (!nvdOffline()) {
    const net = await fetchProductFromNetwork(product, fetchFn, now, sleep);
    if (net) {
      const read: ProductRead = { doc: net.doc, source: "network", asOf: t };
      productCache.set(key, { expiresAt: t + CACHE_TTL_MS, read });
      // A partial read never replaces a COMPLETE stored document (OPS-17); it
      // is still served — labelled partial by its own totalResults — so the
      // scan that uses it is marked incomplete rather than clean.
      const partial = isPartialProductDoc(net.doc);
      if (useStore && (!partial || !row || isPartialProductDoc(row.doc))) {
        await writeStoredProduct({ productKey: key, doc: net.doc, fetchedAt: t, cveCount: net.doc.vulnerabilities.length, pages: net.pages, source: "network" }, store);
      }
      return read;
    }
    networkFailed = true;
  }

  if (row) {
    // Past its TTL and NVD cannot be asked (down, rate limited, or offline).
    // Serve it, labelled, and look at the network again after the failure TTL.
    const read: ProductRead = { doc: row.doc, source: "stale-store", asOf: row.fetchedAt };
    productCache.set(key, { expiresAt: t + FAILURE_TTL_MS, read });
    return read;
  }
  // Offline with nothing stored is not cached: an import must be visible on the next read.
  if (networkFailed) productCache.set(key, { expiresAt: t + FAILURE_TTL_MS, read: null });
  return null;
}

/** Every CVE NVD holds for one product, cached. Null when it could not be read. See fetchProductDetailed for where it came from. */
export async function fetchProduct(
  product: CpeProduct,
  fetchFn: NvdFetchLike = defaultFetch,
  now: () => number = () => Date.now(),
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
): Promise<any | null> {
  return (await fetchProductDetailed(product, fetchFn, now, sleep))?.doc ?? null;
}

export interface InstalledSoftware {
  name: string;
  version?: string | null;
  /**
   * "os": the host's own operating system (macOsInstall), not an application.
   * "homebrew" / "macports": a package a Mac's package manager installed, by
   * its formula or port name (PACKAGE_MANAGER_CPE).
   * "snap" / "flatpak": a Linux application installed outside the
   * distribution, by its snap name or Flatpak application ID (LINUX_APP_CPE).
   * "msix": a Windows Store or MSIX app, by its package identity name (MSIX_PACKAGES).
   */
  origin?: "os" | "homebrew" | "macports" | "snap" | "flatpak" | "msix";
}

/**
 * What one inventory entry is matched as. `label` is the finding's package
 * name, which with the CVE is the key a finding is reconciled on, so it must be
 * the same for the same install on every scan.
 */
export interface InstallTarget {
  label: string;
  /** Every CPE NVD files this install under, each read once; a CVE listed under more than one is one finding. */
  cpes: CpeProduct[];
  /** The version compared against NVD's entries; "" when the inventory gave none. */
  version: string;
  rules?: MatchRules;
  /** Recognised, with a version, but nothing NVD holds can decide it: matched to nothing, and its findings stand. */
  unassessable?: boolean;
  /** The package manager it came from, when it did not come from an application listing. */
  manager?: "homebrew" | "macports" | "snap" | "flatpak" | "msix";
}

/** What `sw` is matched as, or null when the map does not cover it (counted, never guessed at). */
export function targetFor(sw: InstalledSoftware): InstallTarget | null {
  const version = String(sw?.version ?? "").trim();
  if (sw?.origin === "os") return osTarget(String(sw.name ?? ""), version);
  if (sw?.origin === "homebrew" || sw?.origin === "macports") {
    const name = String(sw.name ?? "").trim();
    const product = PACKAGE_MANAGER_CPE[packageManagerBase(sw.origin, name)];
    if (!product) return null;
    // The finding says where the operator patches it: "OpenSSL (Homebrew
    // openssl@3)" — `brew upgrade openssl@3` — not an application of that name.
    return { label: `${product.label} (${PACKAGE_MANAGER_NAME[sw.origin]} ${name})`, cpes: cpesOf(product), version, manager: sw.origin };
  }
  // A snap or Flatpak: "Mozilla Firefox (snap firefox)" — `snap refresh firefox`.
  if (sw?.origin === "snap" || sw?.origin === "flatpak") return linuxAppTarget(sw.origin, String(sw.name ?? "").trim(), version);
  // A Store or MSIX app: by its identity name, never by the display-name map.
  if (sw?.origin === "msix") return msixTarget(String(sw.name ?? "").trim(), version);
  const named = cpeFor(sw?.name);
  if (!named) return null;
  if (productKeyOf(named) === "oracle:jre") return javaTarget(named, String(sw.name ?? ""), version);
  if (ADOBE_TRACKED.has(productKeyOf(named))) return adobeTarget(named, version);
  if (productKeyOf(named) === "python:python") {
    const release = pythonOrgRelease(version);
    if (release === null) return { label: named.label, cpes: [], version, unassessable: true };
    return { label: named.label, cpes: cpesOf(named), version: release };
  }
  const product = productForInstall(named, version);
  return { label: product.label, cpes: cpesOf(product), version };
}

function osTarget(name: string, version: string): InstallTarget | null {
  if (name.toLowerCase() !== MACOS.label.toLowerCase()) return null;
  const major = parseInt(version, 10);
  const cpe = major >= 11 ? MACOS : major === 10 ? MAC_OS_X : null;
  // No release in the OS string, or one older than any CPE NVD files macOS
  // under: nothing is matched, and nothing filed against the OS is resolved.
  if (!cpe) return { label: MACOS.label, cpes: [], version, unassessable: version !== "" };
  return { label: MACOS.label, cpes: [cpe], version, rules: { scheme: "os" } };
}

// ── Oracle Java ──────────────────────────────────────────────────────────────

/** One Java release: its line (8, 11, 17, 21 …) and, within it, the update (8 and before) or the dotted version (9 and later). */
interface JavaRelease { line: number; update: number | null; text: string }

const legacyJava = (line: number, update: number): JavaRelease => ({ line, update, text: `1.${line}.0_${update}` });
const modernJava = (major: string, minor?: string, patch?: string): JavaRelease =>
  ({ line: Number(major), update: null, text: `${Number(major)}.${Number(minor ?? 0)}.${Number(patch ?? 0)}` });

/**
 * The Java release an install is, from its version or, failing that, its name:
 *   "8.0.3810.9" → 8u381   Oracle's MSI DisplayVersion: the update ×10, then the build
 *   "1.8.0_381"  → 8u381   as `java -version` writes it (also the form the scan records)
 *   "17.0.9.0"   → 17.0.9  the fourth segment is not part of the release
 *   "Java 8 Update 381", "Java(TM) SE Development Kit 17.0.9" — from the name.
 * Compared as written, "8.0.3810.9" sat above every "1.8.0" NVD names.
 */
export function javaReleaseOf(name: string, version: string): JavaRelease | null {
  const v = String(version ?? "").trim();
  let m = v.match(/^1\.([5-8])\.0[._](\d+)/);
  if (m) return legacyJava(Number(m[1]), Number(m[2]));
  m = v.match(/^([5-8])\.0\.(\d+)(?:\.\d+)?$/);
  if (m) return legacyJava(Number(m[1]), Math.floor(Number(m[2]) / 10));
  m = v.match(/^(9|[1-9]\d)(?:\.(\d+))?(?:\.(\d+))?(?:\.\d+)?$/);
  if (m) return modernJava(m[1], m[2], m[3]);
  const n = String(name ?? "");
  m = n.match(/\b([5-8])\s+update\s+(\d+)\b/i);
  if (m) return legacyJava(Number(m[1]), Number(m[2]));
  m = n.match(/\b(?:kit|environment)\s+(9|[1-9]\d)(?:\.(\d+))?(?:\.(\d+))?\b/i);
  return m ? modernJava(m[1], m[2], m[3]) : null;
}

/**
 * The release an exact NVD entry names: "1.8.0" with update "update391" or
 * "update_212" ("*": every update of the line; "-": the line's first
 * release), "17.0.9", and NVD's oldest forms ("1.4.2_10" — another line). The
 * update level of a 1.x entry that cannot be read is null.
 */
function javaReleaseOfEntry(version: string, update: string): JavaRelease | null {
  const legacy = version.match(/^1\.(\d)(?:\.\d+)?(?:[._](\d+))?$/);
  if (legacy) {
    const line = Number(legacy[1]);
    if (legacy[2] !== undefined) return legacyJava(line, Number(legacy[2]));
    if (update === "*" || update === "") return { line, update: Number.POSITIVE_INFINITY, text: version };
    if (update === "-") return legacyJava(line, 0);
    const u = update.match(/^update_?(\d+)/i);
    return u ? legacyJava(line, Number(u[1])) : { line, update: null, text: version };
  }
  const modern = version.match(/^(9|[1-9]\d)(?:\.(\d+))?(?:\.(\d+))?(?:\.\d+)?$/);
  return modern ? modernJava(modern[1], modern[2], modern[3]) : null;
}

/**
 * An Oracle Java install, matched against both oracle:jre and oracle:jdk, by
 * its line. The finding names the line ("Oracle Java 8", "Oracle Java 17"):
 * each line is its own release train with its own fix, so a host's Java 8 and
 * Java 17 are two installs with two findings, and a Java 8 updated from 8u381
 * to a still-affected 8u391 keeps its finding. Oracle's Enterprise Performance
 * Pack is a separate build (sw_edition enterprise_performance_pack), not this
 * one; only entries without an edition apply.
 */
function javaTarget(product: CpeProduct, name: string, version: string): InstallTarget {
  const release = javaReleaseOf(name, version);
  const cpes = cpesOf(product);
  if (!release) return { label: product.label, cpes, version, unassessable: version !== "" };
  return { label: `${product.label} ${release.line}`, cpes, version: release.text, rules: { scheme: "oracle-java", editions: [] } };
}

// ── Adobe Acrobat and Reader ─────────────────────────────────────────────────

const ADOBE_TRACKED = new Set(["adobe:acrobat", "adobe:acrobat_reader", "adobe:acrobat_reader_dc"]);

/**
 * The Adobe track a build is on, from its third segment: Continuous builds are
 * 2xxxx (24.003.20180), Classic 3xxxx (20.005.30636, 24.001.30xxx). A version
 * from before the tracks (Acrobat XI, 11.0.23, and earlier) is "legacy". Null:
 * a version that places the build on no track.
 */
export function adobeTrackOf(version: string): "continuous" | "classic" | "legacy" | null {
  const v = String(version ?? "").trim();
  const m = v.match(/^(\d+)\.\d+\.(\d)\d{4}(?:\.\d+)?$/);
  if (m) return m[2] === "2" ? "continuous" : m[2] === "3" ? "classic" : null;
  const major = parseInt(v, 10);
  return Number.isFinite(major) && major <= 11 && /^\d+(?:\.\d+)*$/.test(v) ? "legacy" : null;
}

/**
 * An Acrobat or Reader install, matched on its own track. NVD files the
 * Continuous track (Acrobat DC, Reader DC — monthly) as acrobat_dc /
 * acrobat_reader_dc with sw_edition "continuous", and the Classic track
 * (Acrobat 2017/2020/2024 — quarterly) as acrobat / acrobat_reader with
 * sw_edition "classic". A display name does not say which ("Adobe Acrobat
 * (64-bit)" is either; "Adobe Acrobat Reader - 64-bit" is usually Continuous),
 * and the tracks' numbers overlap — a Classic 20.005.30636 sits inside the
 * Continuous range 15.008.20082–25.001.20531 — so the build decides the CPE,
 * and only entries for that track (or for none) apply. "Adobe Acrobat
 * (64-bit)" used to reach adobe:acrobat, the Classic CPE, and a Continuous
 * 24.x was never matched. Findings keep their names ("Adobe Acrobat", "Adobe
 * Acrobat Reader"), so existing findings reconcile. A build on no track is
 * matched to nothing and keeps its findings.
 */
function adobeTarget(product: CpeProduct, version: string): InstallTarget {
  const track = adobeTrackOf(version);
  if (!track) return { label: product.label, cpes: [], version, unassessable: version !== "" };
  const both = cpesOf(product);
  const classic = both.find((c) => !c.product.endsWith("_dc"))!;
  if (track === "legacy") return { label: product.label, cpes: [classic], version };
  if (track === "classic") return { label: product.label, cpes: [classic], version, rules: { editions: ["classic"] } };
  return { label: product.label, cpes: [both.find((c) => c.product.endsWith("_dc"))!], version, rules: { editions: ["continuous"] } };
}

export interface SoftwareMatch extends NvdFinding {
  /** The CPE whose entry matched. */
  product: CpeProduct;
  /** The finding's package name: InstallTarget.label. */
  packageName: string;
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
  /**
   * The products (CpeProduct labels) that appeared only without a version. Their
   * findings were not re-assessed by this scan, so the caller must not resolve
   * them — a product listed without a version is not a product that was fixed.
   */
  versionlessProducts: string[];
  /**
   * The products (finding package names) this scan could not decide: listed at
   * a version NVD's entries do not settle (MatchRules "os": an exact release
   * qualified by a security-update level), or that nothing NVD holds covers.
   * Like versionlessProducts, the caller resolves none of their findings.
   */
  unassessedProducts: string[];
  /** True when the product list was capped for this scan. */
  truncated: boolean;
  /**
   * True when at least one product could not be read (the feed was down, rate
   * limited, or unreachable). The caller must NOT resolve findings on an
   * incomplete scan: an unreachable feed is not evidence a host was fixed.
   */
  incomplete: boolean;
  /**
   * True when nothing was matched because matching is off, or because the
   * manager is offline and holds nothing for the products in this inventory.
   */
  skipped: boolean;
  /**
   * Where the NVD data this scan matched against came from: "network" (read
   * from NVD during or just before this scan), "store" (the persisted copy,
   * inside NVD_STORE_TTL_HOURS) or "stale-store" (the persisted copy past its
   * TTL, because NVD could not be read or the manager is offline). When the
   * products came from different places this is the least current of them, so
   * "stale-store" if ANY product was. Null when no product was read at all.
   */
  source: NvdSource | null;
  /** The oldest time (epoch ms) any product's data was read from NVD. Null when no product was read. */
  asOf: number | null;
  /** The same, per product, so a caller can say which one was stale. */
  productSources: Array<{ productKey: string; source: NvdSource; asOf: number }>;
}

const SOURCE_RANK: Record<NvdSource, number> = { network: 0, store: 1, "stale-store": 2 };

/**
 * Match an installed-software list against NVD. Never throws: a scan has to
 * finish and record what it found even when the feed is unreachable.
 */
export async function matchInstalledSoftware(
  software: InstalledSoftware[],
  fetchFn: NvdFetchLike = defaultFetch,
  opts: { now?: () => number; sleep?: (ms: number) => Promise<void>; store?: NvdProductStore; platform?: HostPlatform | null } = {},
): Promise<SoftwareScanResult> {
  const result: SoftwareScanResult = {
    matches: [], recognised: 0, unrecognised: 0, versionless: 0, versionlessProducts: [], unassessedProducts: [], truncated: false, incomplete: false, skipped: false,
    source: null, asOf: null, productSources: [],
  };
  const note = (list: string[], label: string) => { if (!list.includes(label)) list.push(label); };
  if (!Array.isArray(software) || software.length === 0) return result;
  if (!offlineLogged && nvdOffline() && nvdEnabled()) {
    offlineLogged = true;
    nvdLog.info("EXSIEM_OFFLINE=true — installed software is matched against the local NVD store; NVD is not contacted");
  }
  if (!nvdEnabled()) {
    if (!offlineLogged) {
      offlineLogged = true;
      nvdLog.info(!nvdMatchingEnabled()
        ? "NVD_MATCHING_ENABLED=false — installed software is inventoried but not matched"
        : "EXSIEM_OFFLINE=true and NVD_STORE_ENABLED=false — installed software is inventoried but not matched against NVD");
    }
    result.skipped = true;
    return result;
  }

  const installs: Array<{ name: string; target: InstallTarget }> = [];
  for (const sw of software) {
    const target = targetFor(sw);
    if (!target) { result.unrecognised++; continue; }
    result.recognised++;
    if (!target.version) { result.versionless++; note(result.versionlessProducts, target.label); continue; }
    if (target.unassessable) { note(result.unassessedProducts, target.label); continue; }
    installs.push({ name: String(sw.name), target });
  }
  // One install listed twice is one finding. Homebrew's python@3.12 carries the
  // Python.app that system_profiler lists beside the formula, at the formula's
  // version: the same product at the same version from an application listing
  // and from a package manager is the package manager's — the name that says
  // where to patch it. Two versions are two installs, and each is matched.
  // A snap, Flatpak or Store app puts no application of its own into another
  // listing — a Store Python beside a python.org one is two installs — so only
  // Homebrew's and MacPorts' entries stand in for one.
  const sameInstall = (t: InstallTarget) => `${t.cpes.map(productKeyOf).join("+")}|${cleanVersion(t.version).replace(/(?:\.0+)+$/, "")}`;
  const listsAnApplication = (t: InstallTarget) => t.manager === "homebrew" || t.manager === "macports";
  const managed = new Set(installs.filter((i) => listsAnApplication(i.target)).map((i) => sameInstall(i.target)));
  const assessed = installs.filter((i) => i.target.manager || !managed.has(sameInstall(i.target)));

  // Each CPE is read once, so one request covers every host copy of, say,
  // Chrome — and every install NVD files under more than one CPE.
  const cpes = new Map<string, CpeProduct>();
  for (const { target } of assessed) for (const c of target.cpes) if (!cpes.has(productKeyOf(c))) cpes.set(productKeyOf(c), c);
  const reads = new Map<string, ProductRead>();
  let queried = 0;
  for (const [key, product] of cpes) {
    if (queried >= MAX_PRODUCTS_PER_SCAN) { result.truncated = true; break; }
    queried++;
    const read = await fetchProductDetailed(product, fetchFn, opts.now, opts.sleep, opts.store);
    if (!read) { result.incomplete = true; continue; }
    // OPS-17: a document cut off by the page ceiling cannot show that an
    // install is unaffected by the CVEs it does not hold.
    if (isPartialProductDoc(read.doc)) {
      result.incomplete = true;
      nvdLog.warn(`NVD ${key}: ${read.doc.vulnerabilities.length} of ${read.doc.totalResults} CVEs held — scan marked incomplete`);
    }
    reads.set(key, read);
    result.productSources.push({ productKey: key, source: read.source, asOf: read.asOf });
  }
  for (const { name, target } of assessed) {
    const found: Array<NvdFinding & { product: CpeProduct }> = [];
    for (const product of target.cpes) {
      const read = reads.get(productKeyOf(product));
      if (!read) continue;                       // unread: the scan is already incomplete or truncated
      const a = assessVersion(read.doc, product, target.version, opts.platform ?? null, target.rules);
      if (a.undecided.length > 0) note(result.unassessedProducts, target.label);
      for (const f of a.findings) found.push({ ...f, product });
    }
    for (const f of worstFirst(found)) {
      result.matches.push({ ...f, packageName: target.label, installedName: name, installedVersion: target.version });
    }
  }
  for (const u of result.productSources) {
    if (result.source === null || SOURCE_RANK[u.source] > SOURCE_RANK[result.source]) result.source = u.source;
    if (result.asOf === null || u.asOf < result.asOf) result.asOf = u.asOf;
  }
  // Offline, and the store holds none of the products this inventory needs:
  // nothing was matched, which is "not assessed", not "clean".
  if (nvdOffline() && queried > 0 && result.productSources.length === 0) result.skipped = true;
  return result;
}
