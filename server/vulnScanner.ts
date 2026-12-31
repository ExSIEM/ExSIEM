/**
 * CVE / OSV vulnerability matcher (agent-inventory-based).
 *
 * Agents already POST their installed-package inventory to
 * /api/agents/inventory. This module correlates those package lists against
 * the OSV.dev vulnerability database (https://osv.dev) and reconciles the
 * results into the vulnerability_findings table:
 *
 *   inventory snapshot ──▶ mapOsToEcosystem ──▶ scanPackagesDetailed (OSV
 *   querybatch on the SOURCE package + per-vuln detail, 24h in-memory cache)
 *   ──▶ runAssetScan reconcile (upsert what was confirmed; resolve stale
 *   findings only when the scan completed).
 *
 * Ecosystem coverage is honest: OSV publishes distro-package advisories for
 * Ubuntu, Debian, Alpine, Rocky Linux, AlmaLinux, openSUSE/SUSE and Red Hat
 * Enterprise Linux. Windows and macOS inventories have no OSV ecosystem, so
 * this path skips them — runSoftwareScan matches their installed software
 * against NVD by CPE and runWindowsUpdateScan records a Windows host's
 * missing security updates with the CVEs MSRC says they fix.
 *
 * Network failures never propagate into the ingest path: an OSV error marks
 * the scan incomplete, which records what was confirmed and resolves nothing.
 *
 * #StumpIndustriesLLC;)
 */

import { createChildLogger } from "./logger";
import { lookupKbs, lookupHostFixes, windowsHostOf, parseWindowsBuild, windowsBuildIsNewer, type MsrcFetchLike, type MsrcKbInfo, type WindowsBuildReport } from "./msrcFeed";
import { raiseVulnerabilityAlerts, type NewFinding } from "./vulnerabilityAlerts";
import { canonicalPackageName } from "./osvAppVersion";
import { compareVersions as compareSchemeVersions, schemeForEcosystem, versionInRanges } from "./osvVersion";
import { matchInstalledSoftware, hostPlatformOf, macOsInstall, type InstalledSoftware, type NvdFetchLike } from "./nvdFeed";
import type { VulnerabilityFinding, InsertVulnerabilityFinding } from "@shared/schema";
import type { MirrorAnswer } from "./osvMirrorLookup";

const vulnLog = createChildLogger("vuln-scanner");

/**
 * The manager's own OSV mirror, loaded on first use rather than when this module is imported: the
 * mirror's store opens the database, and this module is imported by tools and by tests that have
 * none (the typecheck job's vuln-scanner gate died on "DATABASE_URL must be set" the moment it
 * was imported statically). A mirror that cannot be loaded answers nothing, so the scan asks
 * api.osv.dev exactly as it did before there was a mirror.
 */
async function lookupMirrorIfAvailable(ecosystem: string, candidates: ReadonlyArray<{ name: string; version: string }>, release: HostRelease | null = null): Promise<MirrorAnswer | null> {
  try {
    const { lookupMirror } = await import("./osvMirrorLookup");
    return await lookupMirror(ecosystem, candidates, { release });
  } catch (err) {
    vulnLog.debug(`OSV mirror unavailable, asking api.osv.dev: ${err instanceof Error ? err.message : String(err)}`);
    return null;
  }
}

// ── Types ────────────────────────────────────────────────────────────────────

export interface InventoryPackage {
  name: string;
  version?: string | null;
  /**
   * The SOURCE package the binary was built from, when it differs (dpkg
   * `${source:Package}`, the rpm SOURCERPM name, apk's origin). Distribution
   * advisories are keyed on it — "openssl", "glibc", "util-linux" — and a
   * binary such as libssl3, libc6 or bsdutils matches nothing under its own
   * name. See agent/exsiem-inventory.js for what the agent reports.
   */
  source?: string | null;
  /** The source package's version, when it differs from the binary's (epoch, binNMU). */
  sourceVersion?: string | null;
  /**
   * Where the package came from when it is NOT the OS package database's
   * (dpkg, rpm, apk) or an installed application's. A Mac's package managers
   * ("homebrew": read from its Cellar; "macports": `port -q installed`), the
   * name then the formula or port ("python@3.12"); a Linux host's snaps and
   * Flatpaks ("snap", "flatpak"), the name then the snap or the application ID
   * ("org.mozilla.firefox"); a Windows host's Store and MSIX apps ("msix",
   * Get-AppxPackage -AllUsers), the name then the package's identity name
   * ("PythonSoftwareFoundation.Python.3.12"). Such a package is NVD's to match
   * (runSoftwareScan), never a distribution advisory's (runAssetScan).
   */
  manager?: "homebrew" | "macports" | "snap" | "flatpak" | "msix" | null;
}

/**
 * A Linux host's applications installed outside its distribution. OSV's
 * distribution advisories do not cover them — an OSV Ubuntu query for the snap
 * "firefox 131.0.3-1" asks Ubuntu's tracker about a package Ubuntu does not
 * ship at that version — so they are matched against NVD instead.
 */
export function isOutsideTheDistribution(p: InventoryPackage | null | undefined): boolean {
  return p?.manager === "snap" || p?.manager === "flatpak";
}

/** The OS package database's own entries (dpkg, rpm, apk): an entry from anywhere else carries `manager`. */
export function distributionPackages(packages: InventoryPackage[]): InventoryPackage[] {
  return packages.filter((p) => !p?.manager);
}

export interface VulnMatch {
  vulnId: string;
  cveIds: string[];
  packageName: string;
  packageVersion: string | null;
  severity: "critical" | "high" | "medium" | "low" | "unknown";
  cvssScore: number | null;
  summary: string | null;
  fixedIn: string | null;
}

// fetch is injectable so tests can run against fixture responses with no
// live network. Defaults to the global fetch (Node >= 18).
export type FetchLike = (url: string, init?: any) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<any>;
}>;

// The slice of the storage layer runAssetScan needs — structural, so tests
// can pass a plain mock object instead of the full DatabaseStorage.
export interface VulnFindingStore {
  getVulnerabilityFindings(
    tenantId: string,
    filters?: { severity?: string; hostname?: string; status?: string; source?: string; limit?: number },
  ): Promise<VulnerabilityFinding[]>;
  createVulnerabilityFinding(finding: InsertVulnerabilityFinding): Promise<VulnerabilityFinding>;
  updateVulnerabilityFinding(id: string, data: Partial<VulnerabilityFinding>): Promise<VulnerabilityFinding>;
  /**
   * Optional so a scan test can pass a three-method mock. The real
   * DatabaseStorage has it, and server/vulnerabilityAlerts.ts is a no-op
   * without it — a scan still records everything it found either way.
   */
  createAlert?(alert: any): Promise<any>;
}

export interface AssetScanInput {
  tenantId: string;
  assetId?: string | null;
  hostname: string;
  agentId?: string | null;
  operatingSystem?: string | null;
  packages: InventoryPackage[];
  /**
   * false: the list is PART of what is installed — a listing command the agent
   * cut off at its timeout, a list over the route's cap. Its matches are
   * recorded; nothing is resolved, because a package the list never reached is
   * not a package that was fixed. Unset (an agent from before the flag): complete.
   */
  packagesComplete?: boolean;
}

// ── OS → OSV ecosystem mapping ───────────────────────────────────────────────

/**
 * Map an agent-reported operating system string to an OSV ecosystem.
 *
 * Supported (OSV publishes distro advisories for these):
 *   "Ubuntu 22.04.3 LTS"        → "Ubuntu:22.04"
 *   "Debian GNU/Linux 12 ..."   → "Debian:12"
 *   "Alpine Linux v3.18"        → "Alpine:v3.18"
 *   "Rocky Linux 9.2"           → "Rocky Linux:9"
 *   "AlmaLinux 8.8"             → "AlmaLinux:8"
 *   "openSUSE Leap 15.5" / SUSE → "openSUSE" / "SUSE"
 *
 * Returns null for anything unmappable — notably Windows (Get-Package) and
 * macOS (pkgutil), whose package identifiers have no OSV ecosystem. Those
 * hosts are skipped honestly instead of producing garbage matches.
 */
export function mapOsToEcosystem(os: string | null | undefined): string | null {
  if (!os || typeof os !== "string") return null;
  const s = os.trim();
  const lower = s.toLowerCase();

  // Explicitly unsupported platforms — no OSV distro ecosystem exists.
  if (/\b(windows|win32|win64|darwin|macos|mac os|osx)\b/i.test(lower)) return null;

  if (lower.includes("ubuntu")) {
    const m = s.match(/(\d{2}\.\d{2})/); // 22.04 from "Ubuntu 22.04.3 LTS"
    return m ? `Ubuntu:${m[1]}` : "Ubuntu";
  }
  if (lower.includes("debian")) {
    // Major release: "Debian GNU/Linux 12 (bookworm)" → 12. The number has to
    // follow the product name: the agent appends the kernel release to the
    // string, so a testing box ("Debian GNU/Linux trixie/sid 6.12.0-1-amd64")
    // used to read as Debian:6 and be matched against squeeze's advisories.
    const m = s.match(/debian(?:\s+gnu\/linux)?(?:\s+release)?\s+(\d+)/i);
    return m ? `Debian:${m[1]}` : "Debian";
  }
  if (lower.includes("alpine")) {
    const m = s.match(/v?(\d+\.\d+)/); // "Alpine Linux v3.18.4" → v3.18
    return m ? `Alpine:v${m[1]}` : "Alpine";
  }
  if (lower.includes("rocky")) {
    const m = s.match(/(\d+)/); // OSV keys Rocky advisories by major release
    return m ? `Rocky Linux:${m[1]}` : "Rocky Linux";
  }
  if (lower.includes("almalinux") || lower.includes("alma linux")) {
    const m = s.match(/(\d+)/);
    return m ? `AlmaLinux:${m[1]}` : "AlmaLinux";
  }
  if (lower.includes("opensuse")) return "openSUSE";
  if (lower.includes("suse")) return "SUSE";
  // Red Hat Enterprise Linux. OSV carries Red Hat's own OSV-format advisories,
  // keyed by the package NVR rather than by release, so the ecosystem has no
  // version suffix (unlike Ubuntu and Debian).
  if (/\brhel\b/.test(lower) || (lower.includes("red hat") && lower.includes("enterprise"))) return "Red Hat";

  return null;
}

/**
 * Whether the OS-package path can assess this host at all, and why not when it
 * cannot. The scanner used to return 0 for an unmappable OS and log a line
 * nobody reads, so a RHEL-derivative box with inventory reporting showed the
 * same "no findings" as a genuinely clean Ubuntu host. A host nothing assessed
 * has to LOOK different from a host that was assessed and came back clean.
 *
 * The distributions below are named rather than guessed at. Where a
 * distribution has no OSV ecosystem, this says so instead of pointing the scan
 * at a near neighbour: matching CentOS or Oracle Linux packages against Red
 * Hat's advisories compares build strings that are deliberately different, and
 * a wrong "fixed in" version is worse than an honest gap.
 */
export type OsvCoverage =
  | { covered: true; ecosystem: string }
  | { covered: false; ecosystem: null; reason: string };

export function osvCoverage(os: string | null | undefined): OsvCoverage {
  const ecosystem = mapOsToEcosystem(os);
  if (ecosystem) return { covered: true, ecosystem };
  const lower = String(os ?? "").toLowerCase();
  if (!lower.trim()) return { covered: false, ecosystem: null, reason: "the agent has not reported an operating system yet" };
  if (/\b(windows|win32|win64)/.test(lower)) {
    return { covered: false, ecosystem: null, reason: "Windows has no OSV package ecosystem; this host is assessed through its missing security updates (source \"windows-update\", mapped to CVEs via MSRC) and its installed software matched against NVD by CPE (source \"nvd\")" };
  }
  if (/\b(darwin|macos|mac os|osx)\b/.test(lower)) {
    return { covered: false, ecosystem: null, reason: "macOS has no OSV package ecosystem; its installed applications are matched against NVD by CPE instead (source \"nvd\"), which covers the products in the curated map and reports the rest as unmatched" };
  }
  if (lower.includes("centos")) {
    return { covered: false, ecosystem: null, reason: "CentOS has no OSV ecosystem of its own. Its packages are NOT matched against Red Hat advisories: the build strings differ on purpose, and a wrong fixed-in version is worse than an honest gap" };
  }
  if (lower.includes("oracle")) {
    return { covered: false, ecosystem: null, reason: "Oracle Linux publishes its own ELSA advisories, which OSV does not carry" };
  }
  if (lower.includes("amazon") || lower.includes("amzn")) {
    return { covered: false, ecosystem: null, reason: "Amazon Linux publishes ALAS advisories, which OSV does not carry" };
  }
  if (lower.includes("fedora")) {
    return { covered: false, ecosystem: null, reason: "Fedora advisories are not carried by OSV" };
  }
  return { covered: false, ecosystem: null, reason: `no OSV package ecosystem is known for "${String(os).slice(0, 80)}"` };
}

/**
 * The host's own release inside a vendor-wide ecosystem. Ubuntu, Debian,
 * Alpine, Rocky and Alma are already queried by release ("Ubuntu:22.04"). Three
 * vendors are not, because OSV files every release beneath the vendor's name in
 * a shape no one prefix can pick out:
 *   openSUSE  "openSUSE:Leap 15.5", "openSUSE:Leap Micro 5.5", "openSUSE:Tumbleweed";
 *   SUSE      one ecosystem per product and module of a service pack —
 *             "SUSE:Linux Enterprise Module for Basesystem 15 SP5",
 *             "SUSE:Linux Enterprise Server 15 SP5-LTSS", … about twenty for 15 SP5;
 *   Red Hat   "Red Hat:enterprise_linux:9::appstream" (RHEL 9 and before, per
 *             repository), "Red Hat:enterprise_linux:10.2" (RHEL 10, per minor),
 *             the minor-pinned EUS/AUS/E4S/TUS streams, and other products
 *             entirely — JBoss, OpenShift, Satellite, Hummingbird.
 * Every one of those entries used to apply to every host of the vendor, so a
 * package was "affected" when it sat below ANY release's fix. Measured on OSV's
 * own archives, a host carrying exactly its own release's fix was still flagged
 * on 0.5 % of RHEL 9's advisory/package pairs, 1.4 % of RHEL 8's and 0.4 % of
 * openSUSE Leap 15.5's — RHEL 9's fixed java-11-openjdk 1:11.0.24.0.8-2.el9
 * because RHEL 8's fix is …-3.el8 — and an unpatched host could be told to
 * install another release's build.
 *
 * Null when the OS string does not name a release this can read: the scan then
 * reads the whole family, as before. A RHEL host is read as mainline: an EUS
 * subscription is not visible in the OS string, and EUS fixes are their own
 * stream. Pure.
 */
export interface HostRelease {
  /** What the scan's log names. */
  label: string;
  /** Whether an advisory entry's ecosystem is this host's release. */
  matches: (entryEcosystem: string) => boolean;
  /**
   * The mirror prefixes (OSV_MIRROR_ECOSYSTEMS) that hold every entry of this
   * release, where there are any: a mirror narrowed to them answers this host
   * (decideMirrorUse). None for a SUSE service pack (about twenty products and
   * modules each) or RHEL 10 (one ecosystem per minor release): those hosts are
   * answered locally only by a mirror holding the whole family.
   */
  prefixes?: readonly string[];
}

export function hostReleaseOf(os: string | null | undefined): HostRelease | null {
  const s = String(os ?? "");
  const family = mapOsToEcosystem(s);
  const exactly = (want: string): HostRelease => ({ label: want, matches: (e) => e === want, prefixes: [want] });
  if (family === "openSUSE") {
    let m = s.match(/\bopensuse\s+leap\s+micro\s+(\d+\.\d+)\b/i);
    if (m) return exactly(`openSUSE:Leap Micro ${m[1]}`);
    m = s.match(/\bopensuse\s+leap\s+(\d+\.\d+)\b/i);
    if (m) return exactly(`openSUSE:Leap ${m[1]}`);
    if (/\bopensuse\s+tumbleweed\b/i.test(s)) return exactly("openSUSE:Tumbleweed");
    return null;
  }
  if (family === "SUSE") {
    // SLE Micro 5.x and its successor SUSE Linux Micro 6.x number their own
    // releases; SUSE Manager's client tools for SLE Micro 5 serve every 5.x.
    let m = s.match(/\bsuse\s+linux\s+(enterprise\s+)?micro\s+(\d+)\.(\d+)\b/i);
    if (m) {
      const name = `Linux ${m[1] ? "Enterprise " : ""}Micro`;
      const micro = new RegExp(`^SUSE:${name}(?: Extras)? ${m[2]}\\.${m[3]}$`);
      const tools = new RegExp(`^SUSE:(?:Manager Client Tools for SLE Micro ${m[2]}|Multi Linux Manager Tools SLE-Micro-${m[2]})$`);
      return { label: `SUSE:${name} ${m[2]}.${m[3]}`, matches: (e) => micro.test(e) || tools.test(e) };
    }
    // Server, Desktop, for SAP Applications, High Performance Computing … 15 SP5:
    // every SUSE product and module of that service pack, with its -LTSS, -ESPOS
    // and -BCL support streams (an SP's updates continue under LTSS once general
    // support ends) — not -TERADATA, the build SUSE makes for Teradata's
    // appliances — and SUSE Manager's client tools, which are published once
    // for every service pack of a major release. The service pack follows the
    // major release; the kernel release the agent appends after it is not one.
    m = s.match(/\bsuse\s+linux\s+enterprise\b[^\d]*?\b(1[1-9])(?:\s+sp(\d+))?\b/i);
    if (m) {
      const sp = `${m[1]}${m[2] ? ` SP${m[2]}` : ""}`;
      const pack = new RegExp(`^SUSE:.+ ${sp}(?:-(?:LTSS|ESPOS|BCL))?$`);
      const tools = new RegExp(`^SUSE:(?:Manager Client Tools ${m[1]}|Multi Linux Manager Tools SLE-${m[1]})$`);
      return { label: `SUSE ${sp}`, matches: (e) => pack.test(e) || tools.test(e) };
    }
    return null;
  }
  if (family === "Red Hat") {
    const m = s.match(/\b(?:red\s+hat\s+enterprise\s+linux(?:\s+(?:server|workstation|client|computenode))?|rhel)\s*(\d+)(?:\.\d+)?\b/i);
    if (!m) return null;
    const major = m[1];
    const mainline = new RegExp(`^Red Hat:enterprise_linux:${major}(?:::.+|\\.\\d+)?$`);
    // RHEL 9 and before are "…:9::<repository>", all under one prefix; RHEL 10's
    // "…:10.2" is not under "…:10" (a prefix extends past a colon).
    return { label: `Red Hat:enterprise_linux:${major}`, matches: (e) => mainline.test(e), ...(Number(major) <= 9 ? { prefixes: [`Red Hat:enterprise_linux:${major}`] } : {}) };
  }
  return null;
}

/**
 * Whether one advisory affects `version` of `packageName` in the host's own
 * release: an entry for the package in that release lists the version or has a
 * range containing it. An advisory with no entry for the release does not
 * affect it — the same answer a release-keyed ecosystem ("Ubuntu:22.04") gives.
 */
function affectsHostRelease(vuln: any, ecosystem: string, packageName: string, version: string, release: HostRelease): boolean {
  const scheme = schemeForEcosystem(ecosystem);
  if (!scheme) return true;
  const want = canonicalPackageName(ecosystem, packageName).toLowerCase();
  for (const a of Array.isArray(vuln?.affected) ? vuln.affected : []) {
    if (!release.matches(String(a?.package?.ecosystem ?? ""))) continue;
    if (canonicalPackageName(ecosystem, String(a?.package?.name ?? "")).toLowerCase() !== want) continue;
    if (Array.isArray(a?.versions) && a.versions.includes(version)) return true;
    if (versionInRanges(scheme, version, Array.isArray(a?.ranges) ? a.ranges : [])) return true;
  }
  return false;
}

// ── CVSS v3 vector parsing ───────────────────────────────────────────────────

/**
 * Compute the CVSS v3.0/v3.1 base score from a vector string, per the
 * first.org specification. Returns null when the vector is missing required
 * metrics or is not a v3 vector.
 */
export function parseCvssBaseScore(vector: string | null | undefined): number | null {
  if (!vector || !/^CVSS:3\.[01]\//.test(vector)) return null;
  const metrics: Record<string, string> = {};
  for (const part of vector.split("/").slice(1)) {
    const [k, v] = part.split(":");
    if (k && v) metrics[k] = v;
  }
  const { AV, AC, PR, UI, S, C, I, A } = metrics;
  if (!AV || !AC || !PR || !UI || !S || !C || !I || !A) return null;

  const avW: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acW: Record<string, number> = { L: 0.77, H: 0.44 };
  const prW: Record<string, number> = S === "C"
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 };
  const uiW: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaW: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

  const av = avW[AV], ac = acW[AC], pr = prW[PR], ui = uiW[UI];
  const c = ciaW[C], i = ciaW[I], a = ciaW[A];
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined)) return null;

  // Roundup as defined in CVSS v3.1 spec appendix A — avoids float drift.
  const roundup = (x: number): number => {
    const int = Math.round(x * 100000);
    return int % 10000 === 0 ? int / 100000 : (Math.floor(int / 10000) + 1) / 10;
  };

  // The scope-changed modified-impact term differs between spec versions: v3.0 uses
  // (ISC-0.02)^15, v3.1 uses (ISC*0.9731-0.02)^13. Using the v3.0 form for a CVSS:3.1
  // vector (the majority of modern CVEs) mis-scores every scope-changed advisory,
  // occasionally crossing a severity boundary (e.g. 6.9→7.0 = medium vs high).
  const isV31 = /^CVSS:3\.1\//.test(vector);
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = S === "C"
    ? (isV31
        ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss * 0.9731 - 0.02, 13)
        : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15))
    : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;

  if (impact <= 0) return 0;
  return S === "C"
    ? roundup(Math.min(1.08 * (impact + exploitability), 10))
    : roundup(Math.min(impact + exploitability, 10));
}

export function severityFromScore(score: number | null): VulnMatch["severity"] {
  if (score === null || Number.isNaN(score)) return "unknown";
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score > 0) return "low";
  return "unknown"; // a 0.0 base score carries no signal
}

function severityFromLabel(label: unknown): VulnMatch["severity"] | null {
  if (typeof label !== "string") return null;
  const l = label.toLowerCase();
  if (l === "critical") return "critical";
  if (l === "high" || l === "important") return "high";
  if (l === "medium" || l === "moderate") return "medium";
  if (l === "low" || l === "negligible" || l === "minor") return "low";
  return null;
}

// ── In-memory TTL cache (24h) ────────────────────────────────────────────────

const CACHE_TTL_MS = 24 * 60 * 60 * 1000;

interface CacheEntry<T> { expires: number; value: T }

// batch results: "ecosystem|name|version" → vuln IDs hitting that package
const batchCache = new Map<string, CacheEntry<string[]>>();
// vuln details: OSV id → full vuln record
const vulnDetailCache = new Map<string, CacheEntry<any>>();

function cacheGet<T>(map: Map<string, CacheEntry<T>>, key: string): T | undefined {
  const hit = map.get(key);
  if (!hit) return undefined;
  if (hit.expires < Date.now()) { map.delete(key); return undefined; }
  return hit.value;
}

// Hard ceiling on distinct cache entries. batchCache keys are
// "ecosystem|name|version" — fully attacker-controlled by a compromised agent that
// can submit fresh unique package strings every check-in. Eviction is otherwise
// lazy-only (a key never queried again is never freed), so without a size bound the
// maps grow without limit → OOM affecting every tenant on the node. Map preserves
// insertion order, so deleting the first key evicts the oldest (FIFO).
const MAX_CACHE_ENTRIES = 50_000;

function cacheSet<T>(map: Map<string, CacheEntry<T>>, key: string, value: T): void {
  if (map.size >= MAX_CACHE_ENTRIES && !map.has(key)) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, { expires: Date.now() + CACHE_TTL_MS, value });
}

/** Test hook: reset both TTL caches. */
export function clearVulnCaches(): void {
  batchCache.clear();
  vulnDetailCache.clear();
}

// ── OSV extraction helpers ───────────────────────────────────────────────────

function extractCveIds(vuln: any): string[] {
  const ids = new Set<string>();
  if (typeof vuln?.id === "string" && /^CVE-\d{4}-\d+$/i.test(vuln.id)) ids.add(vuln.id.toUpperCase());
  // DEBIAN-CVE-…, UBUNTU-CVE-… and ALPINE-CVE-… records name the CVE they track in
  // `upstream` (Alma and Rocky in `related`), not in `aliases`; reading only
  // aliases left those findings with no CVE on them. An Ubuntu security notice
  // (USN-…) goes one step further and lists only those per-CVE records —
  // "UBUNTU-CVE-2026-8924" — so the CVE is read out of the reference too.
  for (const field of [vuln?.aliases, vuln?.upstream, vuln?.related]) {
    for (const alias of Array.isArray(field) ? field : []) {
      if (typeof alias !== "string") continue;
      if (/^CVE-\d{4}-\d+$/i.test(alias)) { ids.add(alias.toUpperCase()); continue; }
      const m = /^[A-Z][A-Z0-9]*-(CVE-\d{4}-\d+)$/i.exec(alias);
      if (m) ids.add(m[1].toUpperCase());
    }
  }
  return Array.from(ids);
}

/**
 * A distribution security NOTICE (Ubuntu USN-…, Debian DSA-… / DLA-…) bundles
 * the per-CVE records OSV also publishes (UBUNTU-CVE-…, DEBIAN-CVE-…): one fix,
 * listed twice. Reported as-is, every fixed CVE on a host appeared as its own
 * finding AND inside a notice finding that carried no severity — 143 of them on
 * one Ubuntu 24.04 host, each "unknown" in every severity count.
 *
 * Pure. Drops a notice once ANY of its CVEs is reported by a per-CVE record
 * (an id naming a CVE) for the same package. A notice lists the CVEs it fixes
 * across EVERY release it covers — USN-8487-1 names CVE-2026-8926, which affects
 * only 25.10 and 26.04 — while the per-CVE records say, release by release,
 * which apply here and from which version; with the "all of them" rule first
 * written, 38 of 58 such notices survived on the measured 24.04 host. Kept: a
 * record naming a CVE in its own id; a notice none of whose CVEs is otherwise
 * reported (it is the only evidence); a notice with no CVEs (an update that
 * fixes no CVE, e.g. ca-certificates); and every notice where none of these
 * records exist (Red Hat, Alma and Rocky publish only notices).
 */
export function dropBundledNotices<T extends { vulnId: string; cveIds: string[] }>(matches: readonly T[]): T[] {
  return matches.filter((m, i) => {
    if (m.cveIds.length === 0 || /CVE-\d{4}-\d+/i.test(m.vulnId)) return true;
    const elsewhere = new Set<string>();
    matches.forEach((o, j) => { if (j !== i && /CVE-\d{4}-\d+/i.test(o.vulnId)) for (const c of o.cveIds) elsewhere.add(c); });
    return !m.cveIds.some((c) => elsewhere.has(c));
  });
}

/**
 * Kernel advisories on a host that does not run a distribution kernel.
 *
 * Every Ubuntu and Debian kernel CVE is filed against the kernel SOURCE package
 * ("linux", "linux-hwe-6.11", "linux-aws", …), and so are the userspace headers
 * built from it: linux-libc-dev, linux-headers-*, linux-tools-*. On a host
 * running the distribution's kernel that is a fair proxy — on Debian the signed
 * image reports another source ("linux-signed-amd64"), so the headers are the
 * only package that carries the kernel's version at all. But a container, WSL2
 * (Microsoft's kernel), or a cloud image with its own kernel has linux-libc-dev
 * installed and no distribution kernel running: one such Ubuntu 24.04 host
 * reported 6,028 kernel findings, 87 % of everything it had, for a kernel that
 * was not there.
 *
 * Pure. The running kernel is the release the agent appends to the OS string
 * ("Ubuntu 24.04.4 LTS 6.8.0-45-generic"). When no installed linux-image-<release>
 * (dpkg) or kernel / kernel-core package (rpm) is that release, packages built
 * from a kernel source that are not themselves a kernel — headers, libc-dev,
 * tools, documentation — are left out of the OS scan. Installed kernel images
 * and modules always stay: they are bootable. An OS string with no kernel
 * release changes nothing.
 */
export function withoutHeadersOfAForeignKernel(packages: InventoryPackage[], operatingSystem: string | null | undefined): { packages: InventoryPackage[]; skipped: string[]; running: string | null } {
  const tokens = String(operatingSystem ?? "").trim().split(/\s+/);
  const last = tokens[tokens.length - 1] ?? "";
  const running = /^\d+\.\d+(?:\.\d+)*[-+.~_a-zA-Z0-9]*$/.test(last) && tokens.length > 1 ? last : null;
  if (!running) return { packages, skipped: [], running: null };
  const isDebKernelSource = (src: string) => src === "linux" || (/^linux-/.test(src) && !/^linux-(firmware|base|meta|signed|restricted|atm|sound)/.test(src));
  const isRpmKernelSource = (src: string) => src === "kernel" || /^kernel-(rt|64k|uki)?$/.test(src);
  const srcOf = (p: InventoryPackage) => (typeof p.source === "string" && p.source ? p.source : p.name);
  let distroKernelRunning = false;
  for (const p of packages) {
    const m = /^linux-image-(?:unsigned-)?(.+)$/.exec(p.name);
    if (m && m[1] === running) { distroKernelRunning = true; break; }
    if ((p.name === "kernel" || p.name === "kernel-core") && typeof p.version === "string" && p.version) {
      const v = p.version.replace(/^\d+:/, "");
      if (running === v || running.startsWith(`${v}.`)) { distroKernelRunning = true; break; }
    }
  }
  if (distroKernelRunning) return { packages, skipped: [], running };
  const skipped: string[] = [];
  const kept = packages.filter((p) => {
    const src = srcOf(p);
    const kernelBuilt = isDebKernelSource(src) || isRpmKernelSource(src);
    if (!kernelBuilt) return true;
    const isKernelItself = /^linux-(image|modules)(-|$)/.test(p.name) || /^kernel(-core|-modules.*)?$/.test(p.name);
    if (isKernelItself) return true;
    skipped.push(p.name);
    return false;
  });
  return { packages: kept, skipped, running };
}

function extractSeverity(vuln: any): { severity: VulnMatch["severity"]; cvssScore: number | null } {
  // Preferred: a CVSS v3 vector in the top-level severity[] array.
  for (const entry of Array.isArray(vuln?.severity) ? vuln.severity : []) {
    if (typeof entry?.score !== "string") continue;
    if (entry.type === "CVSS_V3" || /^CVSS:3\./.test(entry.score)) {
      const score = parseCvssBaseScore(entry.score);
      if (score !== null) return { severity: severityFromScore(score), cvssScore: score };
    }
  }
  // Next: a distribution's own rating in severity[]. Ubuntu publishes its
  // priority there — {type: "Ubuntu", score: "medium"} — often beside a CVSS v4
  // vector this scanner does not score; reading only v3 left 137 findings on one
  // Ubuntu 24.04 host "unknown" that Ubuntu itself rates low to high.
  for (const entry of Array.isArray(vuln?.severity) ? vuln.severity : []) {
    if (typeof entry?.score !== "string" || /^CVSS:/i.test(entry.score)) continue;
    const rated = severityFromLabel(entry.score);
    if (rated) return { severity: rated, cvssScore: null };
  }
  // Fallback: distro-published label (e.g. Ubuntu's database_specific.severity).
  const label = severityFromLabel(vuln?.database_specific?.severity);
  if (label) return { severity: label, cvssScore: null };
  return { severity: "unknown", cvssScore: null };
}

/**
 * First "fixed" version published for this (ecosystem, package) in the
 * advisory's affected ranges.
 *
 * A distribution advisory lists every release it covers, oldest first, each
 * with its own fixed version — a USN for openssl names focal's 1.1.1f-1ubuntu2.20
 * and jammy's 3.0.2-0ubuntu1.12. This used to accept the first entry whose
 * ecosystem shared the base name, so a jammy host was told to deploy focal's
 * 1.1.1 build, and the alert, the report and the finding all carried that
 * version. The host's own release is preferred: an entry whose ecosystem is the
 * query's ("Ubuntu:22.04") or extends it ("Ubuntu:22.04:LTS"). When the query
 * has no release ("Red Hat", "openSUSE") or the advisory has no entry for it,
 * the base-name match remains the fallback — and when the host's release IS
 * listed but has no fix yet, that is the answer: null, not another release's.
 * For those three vendors the host's release is `release` (hostReleaseOf).
 */
function extractFixedIn(vuln: any, ecosystem: string, packageName: string, installedVersion?: string, release?: HostRelease | null): string | null {
  // The fix in the installed version's OWN line first. An advisory that fixes
  // several release lines carries one range each (qs: 6.10.3, 6.9.7, … 6.7.3),
  // and "the first fixed event" told a qs 6.7.0 host to install 6.10.3 — a
  // major upgrade it does not need, where 6.7.3 is the fix in its line.
  const own = installedVersion ? fixedInContainingRange(vuln, ecosystem, packageName, installedVersion, release) : undefined;
  if (own !== undefined) return own;
  const ecoLower = ecosystem.toLowerCase();
  const ecoBase = ecoLower.split(":")[0];
  // PyPI names compare by PEP 503 ("typing_extensions" is "typing-extensions"),
  // others without case; canonicalPackageName is the identity for a distro.
  const pkgLower = canonicalPackageName(ecosystem, packageName).toLowerCase();
  const firstFixed = (affected: any): string | null => {
    for (const range of Array.isArray(affected?.ranges) ? affected.ranges : []) {
      for (const event of Array.isArray(range?.events) ? range.events : []) {
        if (typeof event?.fixed === "string" && event.fixed) return event.fixed;
      }
    }
    return null;
  };
  let sawRelease = false;
  let baseFallback: string | null = null;
  for (const affected of Array.isArray(vuln?.affected) ? vuln.affected : []) {
    const affEco = String(affected?.package?.ecosystem ?? "").toLowerCase();
    const affName = String(affected?.package?.name ?? "");
    if (canonicalPackageName(ecosystem, affName).toLowerCase() !== pkgLower) continue;
    if (release ? release.matches(String(affected?.package?.ecosystem ?? "")) : (affEco === ecoLower || affEco.startsWith(`${ecoLower}:`))) {
      sawRelease = true;
      const fixed = firstFixed(affected);
      if (fixed) return fixed;
      continue;
    }
    if (affEco.split(":")[0] !== ecoBase) continue;
    if (baseFallback === null) baseFallback = firstFixed(affected);
  }
  return sawRelease ? null : baseFallback;
}

/**
 * The earliest fix after `version` in the range that contains it, for the
 * host's release first and then its family; null when the containing range
 * has no fix yet; undefined when no range contains the version (a version OSV
 * only lists) or the ecosystem has no ordering — the caller then falls back to
 * the first fixed event.
 */
function fixedInContainingRange(vuln: any, ecosystem: string, packageName: string, version: string, release?: HostRelease | null): string | null | undefined {
  const scheme = schemeForEcosystem(ecosystem);
  if (!scheme || !version) return undefined;
  const ecoLower = ecosystem.toLowerCase();
  const ecoBase = ecoLower.split(":")[0];
  const want = canonicalPackageName(ecosystem, packageName).toLowerCase();
  const entries = (Array.isArray(vuln?.affected) ? vuln.affected : []).filter((a: any) =>
    canonicalPackageName(ecosystem, String(a?.package?.name ?? "")).toLowerCase() === want);
  const own = entries.filter((a: any) => {
    const raw = String(a?.package?.ecosystem ?? ""); const e = raw.toLowerCase();
    return release ? release.matches(raw) : (e === ecoLower || e.startsWith(`${ecoLower}:`));
  });
  const family = entries.filter((a: any) => String(a?.package?.ecosystem ?? "").toLowerCase().split(":")[0] === ecoBase);
  // With the host's release known, another release's range never names the fix.
  for (const group of release ? [own] : [own, family]) {
    for (const a of group) {
      for (const range of Array.isArray(a?.ranges) ? a.ranges : []) {
        if (!versionInRanges(scheme, version, [range])) continue;
        const order = String(range?.type ?? "").toUpperCase() === "SEMVER" ? "semver" : scheme;
        const fixes = (Array.isArray(range?.events) ? range.events : [])
          .map((e: any) => (typeof e?.fixed === "string" ? e.fixed : null))
          .filter((f: string | null): f is string => !!f && compareSchemeVersions(order, f, version) > 0)
          .sort((x: string, y: string) => compareSchemeVersions(order, x, y));
        return fixes[0] ?? null;
      }
    }
  }
  return undefined;
}

// ── OSV API queries ──────────────────────────────────────────────────────────

const OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns";
const OSV_TIMEOUT_MS = 15_000;
// A first sight of a host fans out one GET per advisory id. The bound used to
// be 200, and hitting it threw the WHOLE scan away (null → nothing recorded,
// nothing resolved). A real Ubuntu host returns several hundred ids — every
// open UBUNTU-CVE record of every package, fixed or not — so the hosts with
// the most to report were exactly the ones that recorded nothing, and because
// the detail cache expires on the same 24h rhythm as the inventory the next
// scan started from scratch. The cap is now a cap on THIS scan's fetches: what
// was fetched is recorded, the rest is picked up next time, and the scan is
// marked incomplete so nothing is resolved off it.
const OSV_MAX_DETAIL_FETCHES = 1_000;
const OSV_DETAIL_CONCURRENCY = 6;
const BATCH_CHUNK_SIZE = 500;

/** What one OSV pass over an inventory produced. */
export interface PackageScanOutcome {
  /** Every match confirmed by an advisory detail. */
  matches: VulnMatch[];
  /**
   * False when a batch chunk or a detail fetch was shed, failed, timed out or
   * fell past the per-scan cap. The matches are still real; a package that is
   * NOT in them may simply not have been assessed, so a caller must not resolve
   * anything off an incomplete outcome.
   */
  complete: boolean;
  /** Distinct (package, version) pairs sent to OSV. 0 means nothing was assessable. */
  assessed: number;
  /**
   * Where the answer came from: the manager's own OSV mirror (server/osvMirror*.ts)
   * or api.osv.dev. A mirror answer carries the moment its archive was last synced.
   */
  via?: "mirror" | "online";
  /** Hits whose every entry for the package is another release's (hostReleaseOf): not this host's, not matched. */
  otherReleaseOnly?: number;
  mirrorAsOf?: Date;
  /** The mirror answered from an archive past its freshness window because the manager is offline. */
  mirrorStale?: boolean;
  /** EXSIEM_OFFLINE and no mirror answer: api.osv.dev was not asked, nothing was assessed. */
  offline?: boolean;
}

/** EXSIEM_OFFLINE: the manager never asks api.osv.dev; only its own mirror answers. */
function osvOffline(): boolean {
  return String(process.env.EXSIEM_OFFLINE ?? "").trim().toLowerCase() === "true";
}
let osvOfflineLogged = false;

/**
 * Match a package list against OSV for the given ecosystem. Uses the batch
 * query endpoint (chunked at 500 queries) to find hits, then the per-vuln
 * detail endpoint for the metadata the batch response omits. Both layers sit
 * behind a 24h in-memory TTL cache, so steady-state agent check-ins with an
 * unchanged package set cost zero OSV calls.
 *
 * Each package is queried as the SOURCE package the agent reports for it
 * (falling back to its own name and version), because that is what the
 * distribution advisories are keyed on; the binaries of one source collapse
 * into one query and the match names the source. Never throws.
 */
export async function scanPackagesDetailed(
  ecosystem: string,
  packages: InventoryPackage[],
  fetchFn: FetchLike = fetch as unknown as FetchLike,
  release: HostRelease | null = null,
): Promise<PackageScanOutcome> {
  try {
    let incomplete = false;
    // Only versioned packages are matchable — an unversioned OSV query
    // returns every advisory ever filed for the package, which is noise.
    const keyOf = (p: { name: string; version: string }) => `${ecosystem}|${p.name}|${p.version}`;
    const byKey = new Map<string, { name: string; version: string }>();
    for (const p of packages) {
      if (!p || typeof p.name !== "string" || !p.name) continue;
      const name = typeof p.source === "string" && p.source ? p.source : p.name;
      const version = typeof p.sourceVersion === "string" && p.sourceVersion ? p.sourceVersion
        : (typeof p.version === "string" && p.version ? p.version : "");
      if (!version) continue;
      const q = { name, version };
      if (!byKey.has(keyOf(q))) byKey.set(keyOf(q), q);
    }
    const candidates = [...byKey.values()];
    // No versioned package to match ⇒ the scan couldn't assess anything (empty
    // inventory or names without versions). Signal "did not run", not "clean".
    if (candidates.length === 0) return { matches: [], complete: false, assessed: 0 };

    // Resolve per-package vuln ID lists. The manager's own OSV mirror answers
    // first when it honestly can (null means it cannot: ask online); otherwise
    // from the 24h cache, then api.osv.dev.
    const hitsByPackage = new Map<string, string[]>(); // cache key → vuln ids
    const uncached: Array<{ name: string; version: string }> = [];
    const details = new Map<string, any>();
    const mirror = await lookupMirrorIfAvailable(ecosystem, candidates, release);
    // Offline, with no mirror answer, there is nothing to ask: api.osv.dev is
    // the network. It used to be asked anyway, so every Linux inventory on an
    // air-gapped manager waited out failing requests before reporting the
    // scan incomplete — which is what it now reports at once, and says why.
    if (!mirror && osvOffline()) {
      if (!osvOfflineLogged) {
        osvOfflineLogged = true;
        vulnLog.info(`OSV: EXSIEM_OFFLINE is set and the local OSV mirror has no ${ecosystem} archive to answer from — package vulnerability scans are not run (import an archive into the mirror to assess them offline)`);
      }
      return { matches: [], complete: false, assessed: 0, offline: true };
    }
    if (mirror) {
      candidates.forEach((pkg, idx) => hitsByPackage.set(keyOf(pkg), mirror.hits[idx] ?? []));
      for (const [id, vuln] of mirror.details) details.set(id, vuln);
    } else {
      for (const pkg of candidates) {
        const cached = cacheGet(batchCache, keyOf(pkg));
        if (cached !== undefined) hitsByPackage.set(keyOf(pkg), cached);
        else uncached.push(pkg);
      }
    }

    for (let i = 0; i < uncached.length; i += BATCH_CHUNK_SIZE) {
      const chunk = uncached.slice(i, i + BATCH_CHUNK_SIZE);
      const body = {
        queries: chunk.map((p) => ({
          package: { name: p.name, ecosystem },
          version: p.version,
        })),
      };
      let resp: Awaited<ReturnType<FetchLike>>;
      try {
        resp = await fetchFn(OSV_QUERYBATCH_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(OSV_TIMEOUT_MS),
        });
      } catch (err: any) {
        vulnLog.warn(`OSV querybatch failed for ecosystem ${ecosystem}: ${err?.message ?? String(err)}; skipping chunk`);
        incomplete = true;
        continue;
      }
      if (!resp.ok) {
        vulnLog.warn(`OSV querybatch returned HTTP ${resp.status} for ecosystem ${ecosystem}; skipping chunk`);
        incomplete = true; // a shed chunk means we can't trust a "no match" as remediation
        continue;
      }
      const data = await resp.json();
      const results = Array.isArray(data?.results) ? data.results : [];
      chunk.forEach((pkg, idx) => {
        const vulns = Array.isArray(results[idx]?.vulns) ? results[idx].vulns : [];
        const ids = vulns.map((v: any) => String(v?.id ?? "")).filter(Boolean);
        cacheSet(batchCache, keyOf(pkg), ids);
        hitsByPackage.set(keyOf(pkg), ids);
      });
    }

    // Fetch details for every unique vuln id we haven't cached yet, a bounded
    // number per scan and a few at a time. A stalled OSV connection held a
    // socket for undici's 300 s default, hence the per-request timeout.
    const uniqueIds = new Set<string>();
    for (const ids of hitsByPackage.values()) for (const id of ids) uniqueIds.add(id);
    const toFetch: string[] = [];
    for (const id of uniqueIds) {
      if (details.has(id)) continue;
      const cached = cacheGet(vulnDetailCache, id);
      if (cached !== undefined) details.set(id, cached);
      else toFetch.push(id);
    }
    if (toFetch.length > OSV_MAX_DETAIL_FETCHES) {
      vulnLog.warn(`OSV: ${toFetch.length} advisories to read for ecosystem ${ecosystem}; reading ${OSV_MAX_DETAIL_FETCHES} this scan, the rest next time (nothing will be resolved until the scan is complete)`);
      toFetch.length = OSV_MAX_DETAIL_FETCHES;
      incomplete = true;
    }
    let cursor = 0;
    const readOne = async (id: string): Promise<void> => {
      try {
        const resp = await fetchFn(`${OSV_VULN_URL}/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(OSV_TIMEOUT_MS) });
        if (!resp.ok) {
          vulnLog.warn(`OSV vuln detail ${id} returned HTTP ${resp.status}; skipping`);
          incomplete = true; // couldn't confirm a known-hit vuln → don't let it look resolved
          return;
        }
        const vuln = await resp.json();
        cacheSet(vulnDetailCache, id, vuln);
        details.set(id, vuln);
      } catch (err: any) {
        vulnLog.warn(`OSV vuln detail fetch failed for ${id}: ${err?.message ?? String(err)}`);
        incomplete = true;
      }
    };
    const workers = Array.from({ length: Math.min(OSV_DETAIL_CONCURRENCY, toFetch.length) }, async () => {
      while (cursor < toFetch.length) await readOne(toFetch[cursor++]);
    });
    await Promise.all(workers);

    // Assemble matches. For a vendor-wide ecosystem the hit is the vendor's
    // (the mirror's prefix, OSV's own query), so it is checked again against
    // the host's release: another release's fix is not this host's (hostReleaseOf).
    const matches: VulnMatch[] = [];
    let otherReleaseOnly = 0;
    for (const pkg of candidates) {
      const ids = hitsByPackage.get(keyOf(pkg)) ?? [];
      const forPackage: VulnMatch[] = [];
      for (const id of ids) {
        const vuln = details.get(id);
        if (!vuln) continue; // detail not read — skip rather than emit an empty finding
        if (release && !affectsHostRelease(vuln, ecosystem, pkg.name, pkg.version, release)) { otherReleaseOnly++; continue; }
        const { severity, cvssScore } = extractSeverity(vuln);
        forPackage.push({
          vulnId: id,
          cveIds: extractCveIds(vuln),
          packageName: pkg.name,
          packageVersion: pkg.version,
          severity,
          cvssScore,
          summary: typeof vuln.summary === "string" && vuln.summary
            ? vuln.summary
            : (typeof vuln.details === "string" ? vuln.details.slice(0, 500) : null),
          fixedIn: extractFixedIn(vuln, ecosystem, pkg.name, pkg.version, release),
        });
      }
      // One finding per CVE: a notice that only bundles CVEs this package
      // already has a record for is the same fix listed twice.
      matches.push(...dropBundledNotices(forPackage));
    }
    return mirror
      ? { matches, complete: !incomplete, assessed: candidates.length, via: "mirror", mirrorAsOf: mirror.asOf, mirrorStale: mirror.stale, otherReleaseOnly }
      : { matches, complete: !incomplete, assessed: candidates.length, via: "online", otherReleaseOnly };
  } catch (err: any) {
    vulnLog.error(`scanPackages failed for ecosystem ${ecosystem}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return { matches: [], complete: false, assessed: 0 };
  }
}

/**
 * The matches for an inventory, or `null` when the scan did NOT complete (no
 * versioned candidates, a shed OSV request, the detail cap, an exception).
 * `[]` means the scan ran and genuinely found nothing. The reconcilers use
 * scanPackagesDetailed so that a partial scan still records what it read;
 * this shape remains for callers that only need a complete answer.
 */
export async function scanPackages(
  ecosystem: string,
  packages: InventoryPackage[],
  fetchFn: FetchLike = fetch as unknown as FetchLike,
): Promise<VulnMatch[] | null> {
  const outcome = await scanPackagesDetailed(ecosystem, packages, fetchFn);
  return outcome.complete ? outcome.matches : null;
}

// ── Reconcile against the findings table ─────────────────────────────────────

/**
 * Run a full vulnerability scan for one asset's inventory snapshot and
 * reconcile the results into vulnerability_findings:
 *
 *   - new (vulnId, packageName) matches → insert as status 'active'
 *   - matches already active            → refresh lastSeen + metadata
 *   - previously-active findings for this tenant+hostname that no longer
 *     match → flip to status 'resolved'
 *
 * Returns the number of active matches found. Unmappable OSes (Windows,
 * macOS, unknown) return 0 without touching existing findings — no scan
 * happened, so nothing can honestly be resolved.
 */
export async function runAssetScan(
  input: AssetScanInput,
  storage: VulnFindingStore,
  fetchFn: FetchLike = fetch as unknown as FetchLike,
): Promise<number> {
  return serializedPerHost(input.tenantId, input.hostname, "osv", () => runAssetScanUnlocked(input, storage, fetchFn));
}

// ── One scan of one (tenant, host, source) at a time ─────────────────────────
//
// Every reconciler reads the host's active set, then inserts what is new and
// resolves what is gone — and vulnerability_findings has no unique key on
// (tenant, host, vuln, package, source). Two scans of one host in flight at
// once (an agent retrying a slow inventory POST, a manual rescan landing while
// the check-in's fire-and-forget scan runs) both read "no prior", both insert,
// and the host carries two rows for one finding until the next scan resolves
// one of them as if it had been fixed. In-process and therefore per-worker;
// it fails toward the duplicate the database was always able to produce
// rather than toward blocking a scan.
const scanQueues = new Map<string, Promise<unknown>>();

async function serializedPerHost<T>(tenantId: string, hostname: string, source: string, fn: () => Promise<T>): Promise<T> {
  const key = `${tenantId}|${String(hostname ?? "").toLowerCase()}|${source}`;
  const prior = scanQueues.get(key) ?? Promise.resolve();
  const run = prior.then(fn, fn);
  const tail = run.then(() => undefined, () => undefined);
  scanQueues.set(key, tail);
  try {
    return await run;
  } finally {
    if (scanQueues.get(key) === tail) scanQueues.delete(key);
  }
}

async function runAssetScanUnlocked(
  input: AssetScanInput,
  storage: VulnFindingStore,
  fetchFn: FetchLike,
): Promise<number> {
  const ecosystem = mapOsToEcosystem(input.operatingSystem);
  if (!ecosystem) {
    vulnLog.info(`Vuln scan skipped for ${input.hostname}: ${osvCoverage(input.operatingSystem).covered ? "no ecosystem" : (osvCoverage(input.operatingSystem) as any).reason}`);
    return 0;
  }

  // Only the distribution's packages: a snap or Flatpak is not in its advisories
  // (distributionPackages; runSoftwareScan matches those). A host whose running
  // kernel is not the distribution's: its kernel headers are not a kernel
  // (withoutHeadersOfAForeignKernel).
  const kernel = withoutHeadersOfAForeignKernel(distributionPackages(input.packages ?? []), input.operatingSystem);
  if (kernel.skipped.length > 0) {
    vulnLog.info(`Vuln scan for ${input.hostname}: running kernel ${kernel.running} is not an installed ${ecosystem} kernel; ${kernel.skipped.length} kernel header/tool package(s) left out of the scan (${kernel.skipped.slice(0, 5).join(", ")}${kernel.skipped.length > 5 ? ", …" : ""})`);
  }
  const release = hostReleaseOf(input.operatingSystem);
  const outcome = await scanPackagesDetailed(ecosystem, kernel.packages, fetchFn, release);
  // Nothing assessable (empty or unversioned inventory): leave existing
  // findings untouched rather than resolving them off a non-scan.
  if (outcome.assessed === 0) {
    vulnLog.info(outcome.offline
      ? `Vuln scan for ${input.hostname} (${ecosystem}): not run — EXSIEM_OFFLINE and no local OSV mirror archive; existing findings left untouched`
      : `Vuln scan for ${input.hostname} (${ecosystem}): no versioned packages in the inventory — existing findings left untouched`);
    return 0;
  }
  // An incomplete scan (an OSV request shed, the detail cap) still RECORDS
  // every match it confirmed; it only must not resolve, because a finding it
  // did not see again may sit behind the request it never made.
  const matches = outcome.matches;
  // Reconcile only within the OS-package namespace (source "osv"), so this
  // scan never resolves app-dependency ("osv-dep") or missing-KB
  // ("windows-update") findings for the same host.
  const existing = await storage.getVulnerabilityFindings(input.tenantId, {
    hostname: input.hostname,
    status: "active",
    source: "osv",
    // limit:0 = read the FULL host-scoped active set. The default 1000-row display
    // cap would leave a host's overflow findings permanently unresolved (never flipped
    // to `resolved` when patched) and re-insert still-present matches beyond the window
    // as duplicates (no unique key on tenant+vuln+package+source). Reconcile needs all.
    limit: 0,
  });

  const now = new Date();
  const keyOf = (vulnId: string, packageName: string) => `${vulnId}|${packageName}`;
  const existingByKey = new Map(existing.map((f) => [keyOf(f.vulnId, f.packageName), f]));
  const matchedKeys = new Set<string>();
  // Findings this scan CREATES, for server/vulnerabilityAlerts.ts.
  const created: NewFinding[] = [];

  for (const m of matches) {
    const key = keyOf(m.vulnId, m.packageName);
    if (matchedKeys.has(key)) continue; // same vuln+package listed twice in inventory
    matchedKeys.add(key);
    const prior = existingByKey.get(key);
    if (prior) {
      await storage.updateVulnerabilityFinding(prior.id, {
        lastSeen: now,
        packageVersion: m.packageVersion,
        packageEcosystem: ecosystem,
        severity: m.severity,
        cvssScore: m.cvssScore,
        summary: m.summary,
        fixedIn: m.fixedIn,
        cveIds: m.cveIds,
        assetId: input.assetId ?? prior.assetId,
        agentId: input.agentId ?? prior.agentId,
      });
    } else {
      await storage.createVulnerabilityFinding({
        tenantId: input.tenantId,
        assetId: input.assetId ?? null,
        hostname: input.hostname,
        agentId: input.agentId ?? null,
        source: "osv",
        vulnId: m.vulnId,
        cveIds: m.cveIds,
        packageName: m.packageName,
        packageVersion: m.packageVersion,
        packageEcosystem: ecosystem,
        severity: m.severity,
        cvssScore: m.cvssScore,
        summary: m.summary,
        fixedIn: m.fixedIn,
        status: "active",
      });
      // NEW findings only: a finding seen again on the next inventory is the
      // same finding and must not alert again.
      created.push({ vulnId: m.vulnId, severity: m.severity, cveIds: m.cveIds, cvssScore: m.cvssScore,
        packageName: m.packageName, packageVersion: m.packageVersion, fixedIn: m.fixedIn, source: "osv", summary: m.summary });
    }
  }

  // Anything active that a COMPLETE scan of a COMPLETE list no longer sees is fixed/removed.
  let resolved = 0;
  if (outcome.complete && input.packagesComplete !== false) {
    for (const f of existing) {
      if (!matchedKeys.has(keyOf(f.vulnId, f.packageName))) {
        await storage.updateVulnerabilityFinding(f.id, { status: "resolved", lastSeen: now });
        resolved++;
      }
    }
  }

  await raiseVulnerabilityAlerts(storage as any, {
    tenantId: input.tenantId, hostname: input.hostname, assetId: input.assetId ?? null, agentId: input.agentId ?? null,
  }, created, now);

  vulnLog.info(`Vuln scan for ${input.hostname} (${ecosystem}): ${matchedKeys.size} active finding(s), ${created.length} new, ${resolved} resolved${!outcome.complete ? " — OSV incomplete, so nothing was resolved" : input.packagesComplete === false ? " — the inventory's package list is partial, so nothing was resolved" : ""}${outcome.via === "mirror" ? ` — answered from the local mirror as of ${outcome.mirrorAsOf?.toISOString() ?? "unknown"}${outcome.mirrorStale ? " (past its freshness window; manager is offline)" : ""}` : ""}${release ? ` — matched against ${release.label}${outcome.otherReleaseOnly ? `; ${outcome.otherReleaseOnly} advisory hit(s) for other releases only, not this host's` : ""}` : ""}`);
  return matchedKeys.size;
}

// ── Application-dependency (SCA) scan ─────────────────────────────────────────

/**
 * A code dependency parsed from a lockfile or a Java archive's pom.properties
 * (see agent/exsiem-deps.js).
 * Carries its own OSV ecosystem — unlike OS packages, one host mixes many
 * (npm + PyPI + Go + …), so the ecosystem can't be derived from the OS.
 */
export interface DependencyPackage {
  name: string;
  version?: string | null;
  ecosystem: string; // OSV ecosystem: npm, PyPI, Maven, Go, RubyGems, Packagist, crates.io, NuGet
}

export interface DependencyScanInput {
  tenantId: string;
  assetId?: string | null;
  hostname: string;
  agentId?: string | null;
  dependencies: DependencyPackage[];
  /**
   * Whether the agent's walk of the code roots finished (agent/exsiem-deps.js
   * stops at its directory, file and time budgets and says so).
   *   false      the list is PART of what is on the host: nothing is resolved,
   *              because a dependency the walk never reached is not a fixed one;
   *   true / undefined  findings are resolved only in the ecosystems the list
   *              contains (invariant 328): an ecosystem absent from the list is
   *              never evidence, or an agent could clear its own findings by
   *              sending an empty or junk list. A removed app's findings
   *              therefore stay open until resolved by hand.
   */
  walkComplete?: boolean;
  /**
   * Ecosystems the agent reports REMOVED, from a finished walk: every lockfile
   * that listed them on its previous finished walk is gone from disk
   * (agent/exsiem-deps.js removedEcosystems; removedDependencyEcosystems()
   * reads the claim). Their findings resolve. This is positive evidence named
   * by path — never the absence of an ecosystem from the list, which stays no
   * evidence at all (invariant 328).
   */
  removedEcosystems?: string[];
  /**
   * Ecosystems the agent's walk reached but could not read in full — a Java
   * archive, pom.properties or lockfile it passed and could not parse
   * (agent/exsiem-deps.js incompleteEcosystems; incompleteDependencyEcosystems()
   * reads the claim). What the list holds for them is recorded; none of their
   * existing findings is resolved off it, and none of them reads as removed.
   */
  incompleteEcosystems?: string[];
}

/**
 * Whether an inventory's dependency list is the agent's FINISHED walk, for
 * DependencyScanInput.walkComplete. `dependencyScan` is what the agent sent
 * ({ truncated }); `submitted` the raw list, `accepted` how many entries the
 * route kept. A walk the agent cut short, or a list the route had to filter or
 * cap, is not complete. An agent that sent nothing about its walk: undefined.
 */
export function dependencyWalkComplete(dependencyScan: unknown, submitted: unknown, accepted: number): boolean | undefined {
  if (!dependencyScan || typeof dependencyScan !== "object" || typeof (dependencyScan as any).truncated !== "boolean") return undefined;
  return !(dependencyScan as any).truncated && accepted === (Array.isArray(submitted) ? submitted.length : 0);
}

/**
 * The ecosystems an inventory's dependencyScan reports removed, for
 * DependencyScanInput.removedEcosystems — only from a walk the agent finished,
 * only real dependency ecosystems, only with the lockfile paths that are gone.
 */
export function removedDependencyEcosystems(dependencyScan: unknown): string[] {
  const d = dependencyScan as any;
  if (!d || typeof d !== "object" || d.truncated !== false || !Array.isArray(d.removed)) return [];
  const out = new Set<string>();
  for (const r of d.removed.slice(0, 20)) {
    if (r && typeof r.ecosystem === "string" && APP_DEP_ECOSYSTEMS.has(r.ecosystem)
      && Array.isArray(r.lockfiles) && r.lockfiles.some((p: unknown) => typeof p === "string" && p.length > 0)) out.add(r.ecosystem);
  }
  return [...out];
}

/**
 * The ecosystems an inventory's dependencyScan reports read only in part
 * (dependencyScan.incomplete), for DependencyScanInput.incompleteEcosystems.
 * Only real dependency ecosystems; a malformed claim is no claim.
 */
export function incompleteDependencyEcosystems(dependencyScan: unknown): string[] {
  const d = dependencyScan as any;
  if (!d || typeof d !== "object" || !Array.isArray(d.incomplete)) return [];
  const out = new Set<string>();
  for (const e of d.incomplete.slice(0, 20)) if (typeof e === "string" && APP_DEP_ECOSYSTEMS.has(e)) out.add(e);
  return [...out];
}

/** The set of OSV ecosystems endpoint dep-scan is allowed to query. */
export const APP_DEP_ECOSYSTEMS: ReadonlySet<string> = new Set([
  "npm", "PyPI", "Maven", "Go", "RubyGems", "Packagist", "crates.io", "NuGet",
]);

const DEP_SOURCE = "osv-dep";

/**
 * Correlate an asset's application dependencies against OSV, GROUPED BY
 * ecosystem (one scanPackages call per distinct ecosystem — the OSV batch
 * endpoint keys queries by a single ecosystem). Reconciles into
 * vulnerability_findings within the "osv-dep" namespace only, so it never
 * touches OS-package ("osv") or missing-KB ("windows-update") findings.
 *
 * Reconcile key is (vulnId, packageName, ecosystem): the same package name can
 * legitimately appear in two ecosystems on one host. Returns the active match
 * count. Never throws.
 */
export async function runDependencyScan(
  input: DependencyScanInput,
  storage: VulnFindingStore,
  fetchFn: FetchLike = fetch as unknown as FetchLike,
): Promise<number> {
  return serializedPerHost(input.tenantId, input.hostname, DEP_SOURCE, () => runDependencyScanUnlocked(input, storage, fetchFn));
}

async function runDependencyScanUnlocked(
  input: DependencyScanInput,
  storage: VulnFindingStore,
  fetchFn: FetchLike,
): Promise<number> {
  // Group valid deps by ecosystem.
  const byEcosystem = new Map<string, InventoryPackage[]>();
  for (const d of input.dependencies ?? []) {
    if (!d || typeof d.name !== "string" || !d.name) continue;
    if (typeof d.version !== "string" || !d.version) continue;
    const eco = typeof d.ecosystem === "string" ? d.ecosystem : "";
    if (!APP_DEP_ECOSYSTEMS.has(eco)) continue;
    if (!byEcosystem.has(eco)) byEcosystem.set(eco, []);
    byEcosystem.get(eco)!.push({ name: d.name, version: d.version });
  }

  // One OSV scan per ecosystem, tagging each match with its ecosystem.
  const tagged: Array<VulnMatch & { ecosystem: string }> = [];
  // Ecosystems whose scan did not complete — what they DID confirm is still
  // recorded, but their existing findings must not be resolved (a failed or
  // partial pull is not a clean bill of health).
  const incompleteEcos = new Set<string>();
  // Ecosystems the agent itself could not read in full (an unreadable Java
  // archive, a malformed lockfile): a partial list for them is not evidence
  // that a finding's package is gone (AGT-01).
  const agentIncomplete = new Set((input.incompleteEcosystems ?? []).filter((e) => APP_DEP_ECOSYSTEMS.has(e)));
  for (const eco of agentIncomplete) incompleteEcos.add(eco);
  for (const [eco, pkgs] of byEcosystem) {
    const outcome = await scanPackagesDetailed(eco, pkgs, fetchFn);
    if (!outcome.complete) incompleteEcos.add(eco);
    for (const m of outcome.matches) tagged.push({ ...m, ecosystem: eco });
  }

  const existing = await storage.getVulnerabilityFindings(input.tenantId, {
    hostname: input.hostname,
    status: "active",
    source: DEP_SOURCE,
    limit: 0, // read the FULL host-scoped active set (see runAssetScan) — avoid the
              // 1000-row display cap that left overflow findings unresolved/duplicated.
  });

  const now = new Date();
  const keyOf = (vulnId: string, pkg: string, eco: string) => `${vulnId}|${pkg}|${eco}`;
  const existingByKey = new Map(
    existing.map((f) => [keyOf(f.vulnId, f.packageName, (f as any).packageEcosystem ?? ""), f]),
  );
  const matchedKeys = new Set<string>();
  // Findings this scan CREATES, for server/vulnerabilityAlerts.ts.
  const created: NewFinding[] = [];

  for (const m of tagged) {
    const key = keyOf(m.vulnId, m.packageName, m.ecosystem);
    if (matchedKeys.has(key)) continue;
    matchedKeys.add(key);
    const prior = existingByKey.get(key);
    if (prior) {
      await storage.updateVulnerabilityFinding(prior.id, {
        lastSeen: now,
        packageVersion: m.packageVersion,
        packageEcosystem: m.ecosystem,
        severity: m.severity,
        cvssScore: m.cvssScore,
        summary: m.summary,
        fixedIn: m.fixedIn,
        cveIds: m.cveIds,
        assetId: input.assetId ?? prior.assetId,
        agentId: input.agentId ?? prior.agentId,
      });
    } else {
      await storage.createVulnerabilityFinding({
        tenantId: input.tenantId,
        assetId: input.assetId ?? null,
        hostname: input.hostname,
        agentId: input.agentId ?? null,
        source: DEP_SOURCE,
        vulnId: m.vulnId,
        cveIds: m.cveIds,
        packageName: m.packageName,
        packageVersion: m.packageVersion,
        packageEcosystem: m.ecosystem,
        severity: m.severity,
        cvssScore: m.cvssScore,
        summary: m.summary,
        fixedIn: m.fixedIn,
        status: "active",
      });
      created.push({ vulnId: m.vulnId, severity: m.severity, cveIds: m.cveIds, cvssScore: m.cvssScore,
        packageName: m.packageName, packageVersion: m.packageVersion, fixedIn: m.fixedIn, source: DEP_SOURCE, summary: m.summary });
    }
  }

  // Ecosystems actually assessed this run (had valid, supported deps submitted).
  // An ecosystem that was never scanned — because every dep was filtered out as
  // unsupported (line 568) or version-less (line 566), so it never entered
  // `byEcosystem` — must NOT have its findings resolved: a non-scan is not a
  // clean bill of health (mirrors the OS path, which returns null/0 on an empty
  // inventory rather than resolving). Otherwise a compromised agent could clear
  // all of its own open app-dependency findings by submitting a junk-ecosystem
  // (or version-less) dependency list — a vuln-visibility evasion.
  const scannedEcos = new Set(byEcosystem.keys());
  // A removed app: the agent says, from a finished walk, that every lockfile of
  // this ecosystem is gone from disk. Never inferred from absence.
  const removedEcos = new Set(input.walkComplete === true ? (input.removedEcosystems ?? []).filter((e) => !scannedEcos.has(e) && !agentIncomplete.has(e)) : []);
  let removedResolved = 0;
  for (const f of existing) {
    if (input.walkComplete === false) break;   // a cut-short walk confirms nothing gone
    const feco = (f as any).packageEcosystem ?? "";
    if (removedEcos.has(feco)) {
      await storage.updateVulnerabilityFinding(f.id, { status: "resolved", lastSeen: now });
      removedResolved++;
      continue;
    }
    // Skip resolving findings for an ecosystem that wasn't assessed, or whose
    // scan didn't complete.
    if (!scannedEcos.has(feco) || incompleteEcos.has(feco)) continue;
    const key = keyOf(f.vulnId, f.packageName, feco);
    if (!matchedKeys.has(key)) {
      await storage.updateVulnerabilityFinding(f.id, { status: "resolved", lastSeen: now });
    }
  }

  await raiseVulnerabilityAlerts(storage as any, {
    tenantId: input.tenantId, hostname: input.hostname, assetId: input.assetId ?? null, agentId: input.agentId ?? null,
  }, created, now);

  // An ecosystem OSV could not answer was not assessed: "0 active" alone read
  // as a clean host when api.osv.dev was unreachable.
  vulnLog.info(`Dependency scan for ${input.hostname}: ${matchedKeys.size} active finding(s) across ${byEcosystem.size} ecosystem(s)${agentIncomplete.size > 0 ? ` — the agent could not read every ${[...agentIncomplete].join("/")} lockfile or archive, so nothing in ${agentIncomplete.size === 1 ? "it" : "them"} was resolved` : ""}${[...incompleteEcos].some((e) => !agentIncomplete.has(e)) ? ` — OSV could not be read for ${[...incompleteEcos].filter((e) => !agentIncomplete.has(e)).join(", ")}, so those were not assessed and nothing in them was resolved` : ""}${input.walkComplete === false ? " — the walk was cut short, so nothing was resolved" : ""}${removedResolved > 0 ? ` — ${removedResolved} resolved because the agent reports every ${[...removedEcos].join("/")} lockfile and installed tree removed from disk` : ""}`);
  return matchedKeys.size;
}

// ── Windows "missing security updates" (KB → CVE through MSRC) ────────────────

/** Missing/pending Windows update as reported by the Windows Update Agent. */
export interface PendingWindowsUpdate {
  kb?: string | null;
  title?: string | null;
  severity?: string | null;        // MsrcSeverity: Critical/Important/Moderate/Low
  classification?: string | null;  // e.g. "Security Updates", "Critical Updates"
}

export interface WindowsPatchInventory {
  packageManager?: string;
  pending?: PendingWindowsUpdate[];
  pendingAvailable?: boolean;      // did the WUA scan actually run?
  /** The host's full build and product, from the registry; absent when it could not be read. */
  windowsBuild?: WindowsBuildReport | null;
}

export interface WindowsUpdateScanInput {
  tenantId: string;
  assetId?: string | null;
  hostname: string;
  agentId?: string | null;
  operatingSystem?: string | null;
  patches?: WindowsPatchInventory | null;
}

const WINDOWS_UPDATE_SOURCE = "windows-update";
/** The finding for a Windows build behind on fixes no pending update carries. */
export const OS_BEHIND_ID = "WIN-OS-BEHIND";
const SEVERITY_RANK: Record<VulnMatch["severity"], number> = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
const higherScore = (a: number | null, b: number | null): number | null => (a === null ? b : b === null ? a : Math.max(a, b));

/**
 * Surface *missing security updates* for a Windows host as findings.
 *
 * OSV has no Windows-OS ecosystem, so this takes the Windows Update Agent's
 * list of pending (not-yet-installed) updates and records one finding per
 * named update (source "windows-update"). Each KB is then mapped to the CVEs
 * it fixes through Microsoft's own security-release feed (server/msrcFeed.ts):
 * the finding carries the CVE ids, the highest CVSS base score among them,
 * and the update as its fix — the same shape as an OSV finding, so the
 * vulnerability report treats a Windows host like any other.
 *
 * Honest guardrails:
 *   - Pending-update findings come only from a WUA search that completed
 *     (patches.pendingAvailable === true). If it couldn't run, no KB finding
 *     is created or resolved (a failed search is not a clean bill of health).
 *   - The host's build is evidence on its own. A server on WSUS whose newer
 *     updates are not approved is offered nothing, and a host whose search
 *     failed reports nothing pending; either can be months behind. With the
 *     build and MSRC, a host lacking fixes that no pending update carries gets
 *     one WIN-OS-BEHIND finding: every CVE of the window fixed in a newer
 *     build, the newest cumulative update as its fix. It is resolved only by a
 *     scan that read every month and found the host current, or when a
 *     pending cumulative update carries those CVEs instead.
 *   - Severity comes from the update's MsrcSeverity label; when the agent
 *     did not supply one, from MSRC's rating for the CVEs it fixes; else from
 *     the CVSS score; else "unknown". No CVSS is fabricated: a KB the feed
 *     does not know (older than MSRC_LOOKBACK_MONTHS, offline, feed down)
 *     keeps `cveIds: []` and no score, and a refresh never erases ids a
 *     previous scan attached.
 *   - A host behind on updates is offered only the latest cumulative update,
 *     and that update's own month lists only that month's CVEs. With the
 *     host's full build and product (patches.windowsBuild), the pending update
 *     that carries the newest fixed build for the product — the cumulative
 *     update — also carries every CVE of the window fixed in a build the host
 *     lacks, up to its own; a CVE fixed in a build the host has is not
 *     attached. Without the build, today's mapping alone. The finding stays
 *     keyed by its KB, so a re-scan updates it; only a scan that read the
 *     build and every month recomputes a list — any other only adds to it.
 *
 * Returns the active missing-update count. Never throws.
 */
export async function runWindowsUpdateScan(
  input: WindowsUpdateScanInput,
  storage: VulnFindingStore,
  opts: { msrcFetch?: MsrcFetchLike; now?: Date } = {},
): Promise<number> {
  return serializedPerHost(input.tenantId, input.hostname, WINDOWS_UPDATE_SOURCE, () => runWindowsUpdateScanUnlocked(input, storage, opts));
}

async function runWindowsUpdateScanUnlocked(
  input: WindowsUpdateScanInput,
  storage: VulnFindingStore,
  opts: { msrcFetch?: MsrcFetchLike; now?: Date },
): Promise<number> {
  const os = input.operatingSystem ?? "";
  // No trailing \b: the agent emits Node's os.type() string "Windows_NT 10.0.19045"
  // (agent/exsiem-inventory.js), and "_" is a word char, so /\bwindows\b/ failed to
  // match — Windows missing-update scans never ran for any real agent.
  const isWindows = /\bwin(?:dows|32|64)/i.test(os);
  const patches = input.patches ?? {};
  // Whether Windows Update's own search completed. Without it the pending-
  // update findings are left as they are; the build can still be assessed.
  const searched = patches.pendingAvailable === true;
  const host = windowsHostOf(patches.windowsBuild);
  if (!isWindows || (!searched && !host)) {
    // No trustworthy evidence — leave existing findings untouched.
    return 0;
  }

  const pending = searched && Array.isArray(patches.pending) ? patches.pending : [];
  const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);

  interface MissingUpdate { vulnId: string; title: string; severity: VulnMatch["severity"]; classification: string | null; }
  const updates: MissingUpdate[] = [];
  const seenVuln = new Set<string>();
  for (const u of pending) {
    // Normalize the KB id here too, so we're robust whether or not the agent
    // already prefixed it (e.g. "5001234" and "KB5001234" collapse to one id).
    const rawKb = typeof u?.kb === "string" && u.kb.trim() ? u.kb.trim() : null;
    const kb = rawKb ? (/^KB/i.test(rawKb) ? rawKb.toUpperCase() : `KB${rawKb}`) : null;
    const title = typeof u?.title === "string" && u.title ? u.title : (kb ?? null);
    if (!kb && !title) continue;
    const vulnId = kb ?? `WUA-${slug(title!)}`;
    if (seenVuln.has(vulnId)) continue;
    seenVuln.add(vulnId);
    updates.push({
      vulnId,
      title: title ?? vulnId,
      severity: severityFromLabel(u?.severity) ?? "unknown",
      classification: typeof u?.classification === "string" && u.classification ? u.classification : null,
    });
  }

  // KB → CVE through MSRC. Only KB-shaped ids can be mapped; a titled update
  // with no KB stays a named patch gap. Never throws, empty when unavailable.
  const kbIds = updates.map((u) => u.vulnId).filter((id) => /^KB\d{5,8}$/.test(id));
  const msrc: Map<string, MsrcKbInfo> = kbIds.length ? await lookupKbs(kbIds, opts.msrcFetch, opts.now ?? new Date()) : new Map();

  // What the host lacks beyond each update's own month: every CVE of the
  // window whose fix for the host's product is in a build newer than the
  // host's. It hangs off the pending update with the newest such build — the
  // cumulative update, which fixes them — and stops at that update's build: a
  // fix in a newer build than the one offered is not what this update fixes.
  const hostFixes = host ? await lookupHostFixes(host, opts.msrcFetch, opts.now ?? new Date()) : null;
  // Only a scan that read the host's build and every month recomputes a
  // finding's CVE list; any other (no build, offline, a month that failed)
  // only adds to what an earlier scan attached.
  const exact = hostFixes?.complete === true;
  const pendingKbs = new Set(kbIds);
  let carrier: { kb: string; build: [number, number, number, number] } | null = null;
  for (const f of hostFixes?.fixes ?? []) {
    const b = parseWindowsBuild(f.fixedBuild);
    if (b && pendingKbs.has(f.kb) && (!carrier || windowsBuildIsNewer(b, carrier.build) === true)) carrier = { kb: f.kb, build: b };
  }
  const carried = { cves: new Set<string>(), maxCvss: null as number | null, severity: "unknown" as VulnMatch["severity"] };
  for (const f of carrier ? hostFixes!.fixes : []) {
    const b = parseWindowsBuild(f.fixedBuild);
    if (!b || windowsBuildIsNewer(b, carrier!.build) !== false) continue;
    carried.cves.add(f.cve);
    if (f.cvss !== null && (carried.maxCvss === null || f.cvss > carried.maxCvss)) carried.maxCvss = f.cvss;
    if (SEVERITY_RANK[f.severity] < SEVERITY_RANK[carried.severity]) carried.severity = f.severity;
  }

  const existing = await storage.getVulnerabilityFindings(input.tenantId, {
    hostname: input.hostname,
    status: "active",
    source: WINDOWS_UPDATE_SOURCE,
    limit: 0, // read the FULL host-scoped active set (see runAssetScan) — avoid the
              // 1000-row display cap that left overflow findings unresolved/duplicated.
  });

  const now = opts.now ?? new Date();
  const PKG = "windows-update";
  const existingByKey = new Map(existing.map((f) => [f.vulnId, f]));
  const matchedKeys = new Set<string>();
  // Findings this scan CREATES, for server/vulnerabilityAlerts.ts.
  const created: NewFinding[] = [];

  for (const u of updates) {
    if (matchedKeys.has(u.vulnId)) continue;
    matchedKeys.add(u.vulnId);
    const info = msrc.get(u.vulnId);
    const prior = existingByKey.get(u.vulnId);
    const isKb = /^KB\d{5,8}$/.test(u.vulnId);
    const own: string[] = info?.cveIds ?? [];
    const isCarrier = carrier?.kb === u.vulnId;
    // The cumulative update also fixes what earlier months fixed and this host lacks.
    const earlier = isCarrier ? [...carried.cves].filter((c) => !own.includes(c)) : [];
    const cveIds = [...own, ...earlier];
    let cvssScore = higherScore(info?.maxCvss ?? null, isCarrier ? carried.maxCvss : null);
    // A scan that could not recompute the list (exact above) keeps what an
    // earlier one attached alongside what it found: a host whose build could
    // not be read this time has not installed the updates it lacked.
    if (!exact && cveIds.length && prior && Array.isArray(prior.cveIds)) {
      const kept = prior.cveIds.filter((c) => !cveIds.includes(c));
      if (kept.length) { cveIds.push(...kept); cvssScore = higherScore(cvssScore, prior.cvssScore ?? null); }
    }
    const rated: VulnMatch["severity"] = isCarrier && SEVERITY_RANK[carried.severity] < SEVERITY_RANK[info?.severity ?? "unknown"]
      ? carried.severity : (info?.severity ?? "unknown");
    // Severity: the agent's MsrcSeverity label, else MSRC's rating for the
    // CVEs the update fixes, else the CVSS score, else what the finding
    // already had (a lookup that fails today must not demote yesterday's).
    const severity: VulnMatch["severity"] =
      u.severity !== "unknown" ? u.severity
      : rated !== "unknown" ? rated
      : cvssScore !== null ? severityFromScore(cvssScore)
      : (prior?.severity ?? "unknown");
    let summary = u.classification ? `${u.title} (${u.classification})` : u.title;
    if (cveIds.length) {
      const shown = cveIds.slice(0, 5).join(", ");
      summary += ` — fixes ${shown}${cveIds.length > 5 ? ` and ${cveIds.length - 5} more` : ""}`;
      if (earlier.length) summary += `; ${earlier.length} of them first fixed in earlier updates this host also lacks (it is at build ${host!.buildText})`;
    }
    if (prior) {
      await storage.updateVulnerabilityFinding(prior.id, {
        lastSeen: now,
        severity,
        assetId: input.assetId ?? prior.assetId,
        agentId: input.agentId ?? prior.agentId,
        // The fix for a missing update is the update itself.
        ...(isKb ? { fixedIn: u.vulnId } : {}),
        // Enrichment only ever adds: a lookup that finds nothing this time
        // (offline, feed down) must not erase what an earlier scan attached,
        // so the ids, score and the CVE-bearing summary are kept as they were.
        ...(cveIds.length || !(Array.isArray(prior.cveIds) && prior.cveIds.length) ? { summary } : {}),
        ...(cveIds.length ? { cveIds, cvssScore } : {}),
      });
    } else {
      await storage.createVulnerabilityFinding({
        tenantId: input.tenantId,
        assetId: input.assetId ?? null,
        hostname: input.hostname,
        agentId: input.agentId ?? null,
        source: WINDOWS_UPDATE_SOURCE,
        vulnId: u.vulnId,
        cveIds,
        packageName: PKG,
        packageVersion: null,
        packageEcosystem: WINDOWS_UPDATE_SOURCE,
        severity,
        cvssScore,
        summary,
        fixedIn: isKb ? u.vulnId : null,
        status: "active",
      });
      created.push({ vulnId: u.vulnId, severity, cveIds, cvssScore, packageName: PKG,
        fixedIn: isKb ? u.vulnId : null, source: WINDOWS_UPDATE_SOURCE, summary });
    }
  }

  // The build behind with no pending update carrying its fixes (WSUS without
  // the approvals, a failed or empty search): one finding for the build.
  const behindPrior = existingByKey.get(OS_BEHIND_ID);
  let behindActive = false;
  const uncarried = carrier ? [] : (hostFixes?.fixes ?? []);
  if (host && uncarried.length) {
    behindActive = true;
    let newest: { kb: string; build: [number, number, number, number]; text: string } | null = null;
    const cveSet = new Set<string>();
    let maxCvss: number | null = null;
    let worst: VulnMatch["severity"] = "unknown";
    for (const f of uncarried) {
      const b = parseWindowsBuild(f.fixedBuild);
      if (!b) continue;
      if (!newest || windowsBuildIsNewer(b, newest.build) === true) newest = { kb: f.kb, build: b, text: f.fixedBuild };
      cveSet.add(f.cve);
      if (f.cvss !== null && (maxCvss === null || f.cvss > maxCvss)) maxCvss = f.cvss;
      if (SEVERITY_RANK[f.severity] < SEVERITY_RANK[worst]) worst = f.severity;
    }
    const cveIds = [...cveSet];
    if (!exact && behindPrior && Array.isArray(behindPrior.cveIds)) {
      for (const c of behindPrior.cveIds) if (!cveSet.has(c)) cveIds.push(c);
      maxCvss = higherScore(maxCvss, behindPrior.cvssScore ?? null);
    }
    const severity: VulnMatch["severity"] = worst !== "unknown" ? worst
      : maxCvss !== null ? severityFromScore(maxCvss) : (behindPrior?.severity ?? "unknown");
    const why = !searched ? "Windows Update could not be searched on this host"
      : pending.length ? "no update Windows Update offers carries these fixes"
      : "Windows Update offered no updates — on WSUS, the newer updates may not be approved";
    const shown = cveIds.slice(0, 5).join(", ");
    const summary = `Windows is at build ${host.buildText}; ${cveIds.length} CVE(s) are fixed in newer builds, up to ${newest?.text ?? "?"}` +
      `${newest ? ` (${newest.kb})` : ""}: ${shown}${cveIds.length > 5 ? ` and ${cveIds.length - 5} more` : ""} (${why})`;
    const fields = { severity, cveIds, cvssScore: maxCvss, summary, fixedIn: newest?.kb ?? null, packageVersion: host.buildText };
    matchedKeys.add(OS_BEHIND_ID);
    if (behindPrior) {
      await storage.updateVulnerabilityFinding(behindPrior.id, {
        ...fields, lastSeen: now,
        assetId: input.assetId ?? behindPrior.assetId, agentId: input.agentId ?? behindPrior.agentId,
      });
    } else {
      await storage.createVulnerabilityFinding({
        tenantId: input.tenantId, assetId: input.assetId ?? null, hostname: input.hostname, agentId: input.agentId ?? null,
        source: WINDOWS_UPDATE_SOURCE, vulnId: OS_BEHIND_ID, packageName: PKG, packageEcosystem: WINDOWS_UPDATE_SOURCE,
        status: "active", ...fields,
      });
      created.push({ vulnId: OS_BEHIND_ID, severity, cveIds, cvssScore: maxCvss, packageName: PKG,
        fixedIn: fields.fixedIn, source: WINDOWS_UPDATE_SOURCE, summary });
    }
  }

  for (const f of existing) {
    if (matchedKeys.has(f.vulnId)) continue;
    if (f.vulnId === OS_BEHIND_ID) {
      // Fixed only when a pending cumulative update now carries those CVEs, or
      // a scan that read every month found nothing newer than the host's build.
      if (!behindActive && (carrier || (exact && host))) {
        await storage.updateVulnerabilityFinding(f.id, { status: "resolved", lastSeen: now });
      }
      continue;
    }
    // A pending update is fixed only by a search that completed without it.
    if (searched) await storage.updateVulnerabilityFinding(f.id, { status: "resolved", lastSeen: now });
  }

  await raiseVulnerabilityAlerts(storage as any, {
    tenantId: input.tenantId, hostname: input.hostname, assetId: input.assetId ?? null, agentId: input.agentId ?? null,
  }, created, now);

  const behind = !host ? "; the host's full build is unknown, so each update carries its own month's CVEs"
    : carrier ? `; at build ${host.buildText}, ${carrier.kb} also carries ${carried.cves.size} CVE(s) fixed since then${exact ? "" : " (not every MSRC month answered: nothing removed)"}`
    : behindActive ? `; at build ${host.buildText}, behind by ${uncarried.length} fix(es) no pending update carries (${OS_BEHIND_ID})`
    : `; at build ${host.buildText}, no pending update is a cumulative update MSRC lists for this host's product`;
  vulnLog.info(`Missing-update scan for ${input.hostname}: ${matchedKeys.size} pending update finding(s), ${msrc.size} mapped to CVEs via MSRC${behind}`);
  return matchedKeys.size;
}


// ── Installed third-party software (Windows, macOS, Linux snaps and Flatpaks) ─

export const SOFTWARE_SOURCE = "nvd";

export interface SoftwareScanInput {
  tenantId: string;
  assetId?: string | null;
  hostname: string;
  agentId?: string | null;
  operatingSystem?: string | null;
  /** The inventory's package list; on Windows and macOS this is installed software, on Linux its snaps and Flatpaks among the distribution's packages. */
  packages?: InventoryPackage[] | null;
  /** false: a partial list — record, resolve nothing (AssetScanInput.packagesComplete). */
  packagesComplete?: boolean;
}

/**
 * Match the installed software on a Windows or macOS host against NVD, and a
 * Linux host's snaps and Flatpaks.
 *
 * Only what the OS-package path cannot assess: a Linux host's distribution
 * packages are runAssetScan's, and matching them against NVD's CPE names as
 * well would produce a second, worse-quality copy of the same findings. Its
 * snaps and Flatpaks are in no distribution's advisories. A Linux host with
 * neither, and no finding of one to close, returns null.
 *
 * Only software in server/nvdFeed.ts's curated map is looked up; the rest is
 * counted and reported, never guessed at. Returns the active finding count, or
 * null when nothing was assessed — an empty inventory, matching disabled, or an
 * unreachable feed — which is NOT the same as zero findings, and the caller
 * must not resolve anything on a null.
 */
export async function runSoftwareScan(
  input: SoftwareScanInput,
  storage: VulnFindingStore,
  fetchFn?: NvdFetchLike,
): Promise<number | null> {
  return serializedPerHost(input.tenantId, input.hostname, SOFTWARE_SOURCE, () => runSoftwareScanUnlocked(input, storage, fetchFn));
}

async function runSoftwareScanUnlocked(
  input: SoftwareScanInput,
  storage: VulnFindingStore,
  fetchFn?: NvdFetchLike,
): Promise<number | null> {
  const os = String(input.operatingSystem ?? "");
  const isWindowsOrMac = hostPlatformOf(os) === "windows" || hostPlatformOf(os) === "macos";
  const packages = Array.isArray(input.packages) ? input.packages : [];
  if (packages.length === 0) return null;        // no inventory is not a clean host
  // A Linux host's distribution packages are OSV's (runAssetScan) and are never
  // matched here — a second, worse copy of the same findings. What it installed
  // OUTSIDE the distribution, its snaps and Flatpaks, no distribution advisory
  // covers, and those are matched here.
  const assessed = isWindowsOrMac ? packages : packages.filter(isOutsideTheDistribution);
  // A host whose OS string names no platform (empty, or one this does not know)
  // and that lists no snap or Flatpak is not this scan's: read as a Linux host
  // without snaps, it would close every NVD finding a Windows host or a Mac had.
  if (!isWindowsOrMac && hostPlatformOf(os) !== "linux" && assessed.length === 0) return null;
  // An inventory with no versions at all assesses nothing. A Mac whose
  // system_profiler output could not be read falls back to `pkgutil --pkgs`
  // (bundle identifiers only); this used to match nothing, count as a complete
  // scan and RESOLVE every NVD finding on the Mac — an active Chrome CVE
  // disappeared because the inventory had lost its versions.
  if (assessed.length > 0 && !assessed.some((p) => String(p?.version ?? "").trim())) return null;

  // A package manager's entry is matched by its package name (a formula, port,
  // snap, application ID or Store package), and its finding names where it is patched.
  const software: InstalledSoftware[] = assessed.map((p) => ({
    name: p.name, version: p.version, ...(p.manager === "homebrew" || p.manager === "macports" || p.manager === "msix" || isOutsideTheDistribution(p) ? { origin: p.manager! } : {}),
  }));
  // A Mac's own macOS release is matched as well (apple:macos, apple:mac_os_x):
  // its applications were, and the OS NVD files hundreds of CVEs a year against
  // never was. An OS string without a release ("Darwin 23.2.0") is a versionless
  // entry, so it resolves nothing. Windows is assessed by its updates (MSRC).
  if (hostPlatformOf(os) === "macos") software.push(macOsInstall(os));
  const scan = await matchInstalledSoftware(
    software,
    fetchFn,
    // A CVE for another platform's build is not this host's. A snap or Flatpak
    // runs on Linux whatever the OS string calls the distribution.
    { platform: isWindowsOrMac ? hostPlatformOf(os) : "linux" },
  );
  if (scan.skipped) return null;                 // matching is off: assessed nothing

  const now = new Date();
  const existing = await storage.getVulnerabilityFindings(input.tenantId, {
    hostname: input.hostname,
    status: "active",
    source: SOFTWARE_SOURCE,
    limit: 0,
  });
  // A Linux host with no snap or Flatpak, and none of their findings to close: nothing was assessed here.
  if (!isWindowsOrMac && software.length === 0 && existing.length === 0) return null;
  const keyOf = (vulnId: string, pkg: string) => `${vulnId}|${pkg}`;
  const existingByKey = new Map(existing.map((f) => [keyOf(f.vulnId, f.packageName), f]));
  const matchedKeys = new Set<string>();
  const created: NewFinding[] = [];

  for (const m of scan.matches) {
    const key = keyOf(m.cveId, m.packageName);
    if (matchedKeys.has(key)) continue;
    matchedKeys.add(key);
    const prior = existingByKey.get(key);
    if (prior) {
      await storage.updateVulnerabilityFinding(prior.id, {
        lastSeen: now,
        severity: m.severity,
        cvssScore: m.cvssScore,
        summary: m.summary,
        fixedIn: m.fixedIn,
        packageVersion: m.installedVersion,
        cveIds: [m.cveId],
        assetId: input.assetId ?? prior.assetId,
        agentId: input.agentId ?? prior.agentId,
      });
    } else {
      await storage.createVulnerabilityFinding({
        tenantId: input.tenantId,
        assetId: input.assetId ?? null,
        hostname: input.hostname,
        agentId: input.agentId ?? null,
        source: SOFTWARE_SOURCE,
        vulnId: m.cveId,
        cveIds: [m.cveId],
        packageName: m.packageName,
        packageVersion: m.installedVersion,
        packageEcosystem: SOFTWARE_SOURCE,
        severity: m.severity,
        cvssScore: m.cvssScore,
        summary: m.summary,
        fixedIn: m.fixedIn,
        status: "active",
      });
      created.push({ vulnId: m.cveId, severity: m.severity, cveIds: [m.cveId], cvssScore: m.cvssScore,
        packageName: m.packageName, packageVersion: m.installedVersion, fixedIn: m.fixedIn, source: SOFTWARE_SOURCE, summary: m.summary });
    }
  }

  // Resolve only when the scan was COMPLETE. A truncated product list means
  // some products were never queried; an incomplete one means the feed could
  // not be read for at least one. Either way those findings have not been
  // re-confirmed, and an unreachable feed is not evidence the host was fixed.
  if (!scan.truncated && !scan.incomplete && input.packagesComplete !== false) {
    // A product the inventory listed WITHOUT a version was not re-assessed:
    // its findings stand. Neither was one NVD's entries could not decide (a
    // Mac OS X release recorded by its security-update level). A product absent
    // from a versioned inventory was uninstalled, and its findings resolve.
    const notReassessed = new Set([...(scan.versionlessProducts ?? []), ...(scan.unassessedProducts ?? [])]);
    for (const f of existing) {
      if (notReassessed.has(f.packageName)) continue;
      if (!matchedKeys.has(keyOf(f.vulnId, f.packageName))) {
        await storage.updateVulnerabilityFinding(f.id, { status: "resolved", lastSeen: now });
      }
    }
  }

  await raiseVulnerabilityAlerts(storage as any, {
    tenantId: input.tenantId, hostname: input.hostname, assetId: input.assetId ?? null, agentId: input.agentId ?? null,
  }, created, now);

  // Stale data is said to be stale: the copy in the local store was read at
  // asOf, and the scan was matched against it because NVD could not be asked.
  const readAt = scan.asOf === null ? "" : new Date(scan.asOf).toISOString();
  const dataNote = scan.source === "stale-store" ? `; NVD data is STALE — the stored copy read ${readAt}, NVD could not be asked`
    : scan.source === "store" ? `; NVD data from the local store, read ${readAt}`
    : "";
  vulnLog.info(`Software scan for ${input.hostname}: ${matchedKeys.size} active finding(s) across ${scan.recognised} recognised product(s); ${scan.unrecognised} not in the CPE map, ${scan.versionless} without a version${scan.unassessedProducts.length ? `, not decided by NVD's entries (findings kept): ${scan.unassessedProducts.join(", ")}` : ""}${scan.truncated ? ", product list truncated" : ""}${scan.incomplete ? ", feed incomplete so nothing was resolved" : ""}${input.packagesComplete === false ? ", the inventory's package list is partial so nothing was resolved" : ""}${dataNote}`);
  return matchedKeys.size;
}
