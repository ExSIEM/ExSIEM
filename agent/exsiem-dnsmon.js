/**
 * ExSIEM DNS-activity monitor (MITRE T1568.002 Domain Generation Algorithms;
 * T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol; T1071.004 Application
 * Layer Protocol: DNS).
 *
 * DNS is the endpoint's first and quietest covert channel. Malware families use a
 * Domain Generation Algorithm (DGA) to reach a rendezvous point that changes every
 * hour (T1568.002), tunnel a command-and-control session inside DNS queries and
 * responses (T1071.004), and exfiltrate data one base32/hex label at a time under
 * a single attacker-owned parent (T1048.003). None of these drop a file FIM would
 * catch, and the network monitor sees a UDP/53 flow but not the SHAPE of the names
 * being resolved. This module is the agent's first DNS-layer visibility: no other
 * ExSIEM module — and no default capability in the common agent-based HIDS — tied
 * the RESOLVED DOMAIN NAMES on a host into one cross-OS stream and scored them for
 * DGA / tunneling / exfil / C2.
 *
 * Emit model (UNLIKE the sibling poll modules): each poll gathers the domains the
 * host has recently resolved, diffs them against a bounded "already-seen" set to
 * find only the NEW domains, and then emits ONLY the new domains a heuristic flags
 * as suspicious. A benign new lookup produces NO event — the SIEM is never flooded
 * with every DNS query. The first poll seeds the seen-set SILENTLY (a baseline, log
 * a count only). The seen-set is bounded (cap, evict oldest) so memory can't grow
 * without limit on a busy host.
 *
 * Sources per platform (each collector is best-effort and independently wrapped —
 * a broken/absent surface warns once and yields nothing; the source is reported at
 * start()):
 *   Windows: `ipconfig /displaydns` → the "Record Name . . . : <domain>" lines
 *     (parseDisplayDns). Universal on every Windows edition, no extra tooling.
 *   Linux: a configurable DNS query log at queryLogPath (config dnsQueryLogPath) —
 *     dnsmasq-style `query[A] <domain> from <ip>` / `reply <domain> is <ip>` lines
 *     (parseDnsmasqLog). Only the last N KB (a tail) is read so a large log is not
 *     re-parsed in full each cycle. If NO queryLogPath is configured or the file is
 *     absent, the module logs that DNS sourcing is unavailable on this host and
 *     emits nothing — an honest no-op. It does NOT invent a source.
 *   macOS: best-effort `dscacheutil -cachedump -entries Host` parsed for host cache
 *     entries (parseDsCacheHosts). Minimal and clearly best-effort.
 *
 * The DETECTION HEURISTICS are the core value and are pure functions
 * (shannonEntropy, registrableDomain, scoreDga, detectTunneling, classifyDomain) —
 * fully unit-testable with no live OS. The registrable-domain split uses a SMALL
 * built-in public-suffix approximation (no external PSL dependency); it is a
 * best-effort heuristic, documented as such below.
 *
 * Poll-driven only (isPollDriven() === true): the agent drives poll() on a managed
 * interval, exactly like exsiem-usbmon.js / exsiem-fwmon.js / exsiem-kmod.js. It is
 * strictly READ-ONLY — it only observes resolved names; it never resolves, blocks
 * or rewrites DNS. Emits are rate-limited with a periodic dropped-count summary.
 *
 * NOTE: a resolved domain is NOT a process / connection / container, so — as with
 * the USB / firewall / kernel monitors — this module does NOT feed the
 * pre-detection evalProcess. It only emits normalized DNS-detection events. OFF BY
 * DEFAULT.
 *
 * Zero dependencies (Node core only). All impurity (exec, fs reads, clock, emit) is
 * injectable via createDnsMon() so the enumeration / parse / score / diff logic is
 * fully unit-testable — same testability pattern as the sibling modules.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_EXEC_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_EVENTS_PER_SEC = 20;   // emit cap; excess is summarized
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000;
const DEFAULT_SEEN_CAP = 50_000;         // bound the already-seen domain set
const DEFAULT_TAIL_BYTES = 256 * 1024;   // Linux query-log tail window (last N KB)
const DEFAULT_MAX_DOMAINS_PER_POLL = 20_000; // cap domains parsed per cycle
const MAX_FIELD_LEN = 300;               // per-field string cap (a FQDN is ≤253)
const DEFAULT_DGA_THRESHOLD = 0.75;      // scoreDga gate (0..1)
const TUNNEL_SUBDOMAIN_CARDINALITY = 30; // distinct TUNNEL-SHAPED subdomains/parent → tunneling
const MAX_TUNNEL_PARENTS = 4096;         // bound the cardinality map (memory)

// True when a subdomain (the labels left of the registrable parent) THEMSELVES
// look like DNS-tunnel/exfil payload — long, hex/base32, or high-entropy. Only
// such subdomains count toward the cardinality signal, so a high-fanout CDN
// (googlevideo/cloudfront/s3 with hundreds of ORDINARY distinct subdomains) does
// not trip a false "exfil channel" alert; a real tunnel emits payload-shaped
// labels. Defined here so both detection and the seen-set bookkeeping agree.
function looksTunnelSubdomain(sub) {
  if (!sub) return false;
  for (const l of String(sub).split(".")) {
    if (l.length >= 20) return true;
    if (/^[a-f0-9]{20,}$/i.test(l)) return true;
    if (/^[a-z2-7]{25,}$/i.test(l)) return true;
    if (l.length >= 12) {
      const e = shannonEntropy(l);
      if (e / Math.log2(l.length) >= 0.93) return true; // near-max entropy
    }
  }
  return false;
}

// MITRE ATT&CK technique names for every technique this module surfaces.
const TECHNIQUES = {
  "T1071": "Application Layer Protocol",
  "T1071.004": "Application Layer Protocol: DNS",
  "T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol",
  "T1568.002": "Domain Generation Algorithms",
};

// Small curated set of high-abuse TLDs. A suspicious TLD is a LOW-signal
// contributor only — never sufficient on its own to raise an event.
const SUSPICIOUS_TLDS = new Set([
  "tk", "top", "xyz", "gq", "ml", "cf", "ga", "work", "zip", "mov",
  "click", "link", "loan", "country", "kim", "science", "party", "gdn",
]);

// A SMALL built-in list of two-level public suffixes so registrableDomain() can
// take three labels for e.g. "example.co.uk". This is a deliberate APPROXIMATION
// of the Mozilla Public Suffix List — it covers the common country second-level
// registries and is intentionally NOT exhaustive (no external PSL dependency). A
// miss only degrades the registrable split to the last two labels, which is a
// conservative, non-fatal fallback.
const TWO_LEVEL_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
  "co.nz", "net.nz", "org.nz", "govt.nz",
  "co.za", "org.za", "net.za", "gov.za",
  "com.br", "net.br", "org.br", "gov.br",
  "co.in", "net.in", "org.in", "gen.in", "firm.in", "gov.in",
  "com.cn", "net.cn", "org.cn", "gov.cn",
  "com.mx", "com.tr", "com.sg", "com.hk", "com.tw", "com.ar", "com.pl",
  "co.kr", "or.kr", "co.id", "co.th", "in.th", "com.ua", "co.il",
]);

// A best-effort whitelist of obviously-benign registrable SLD shapes / common
// CDNs & platforms. This only SUPPRESSES the DGA score (cutting false positives)
// — it does not suppress blocklist or tunneling signal. Kept small on purpose.
const BENIGN_SLDS = new Set([
  "google", "youtube", "gmail", "googleapis", "gstatic", "googleusercontent",
  "facebook", "fbcdn", "instagram", "whatsapp", "microsoft", "windows",
  "office", "office365", "live", "outlook", "azure", "azureedge", "windowsupdate",
  "apple", "icloud", "amazon", "amazonaws", "aws", "cloudfront", "akamai",
  "akamaiedge", "akamaihd", "cloudflare", "fastly", "netflix", "spotify",
  "github", "githubusercontent", "gitlab", "twitter", "twimg", "linkedin",
  "wikipedia", "wikimedia", "reddit", "yahoo", "bing", "mozilla", "ubuntu",
  "debian", "redhat", "fedora", "centos", "digicert", "letsencrypt", "sectigo",
  "cdn", "edgekey", "edgesuite", "doubleclick", "googlesyndication", "ntp",
  "adobe", "dropbox", "slack", "zoom", "salesforce", "oracle", "ibm", "intel",
]);

/** Technique family from a (sub-)technique id ("T1071.004" → "T1071"). */
function techniqueFamily(id) {
  const s = String(id || "");
  const dot = s.indexOf(".");
  return dot === -1 ? s : s.slice(0, dot);
}

/** Clamp a string field to MAX_FIELD_LEN, collapsing whitespace. Null-safe. */
function clampField(s) {
  if (s == null) return null;
  const t = String(s).replace(/\s+/g, " ").trim();
  if (!t) return null;
  return t.length > MAX_FIELD_LEN ? t.slice(0, MAX_FIELD_LEN) : t;
}

/**
 * Normalize a hostname/FQDN for comparison: lower-cased, a single trailing dot
 * stripped, surrounding whitespace removed. Returns null for anything that is not
 * a plausible domain (empty, no dot, illegal chars, over-long). Never throws.
 */
function normalizeDomain(raw) {
  if (raw == null) return null;
  let s = String(raw).trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/\.$/, "");                    // drop a single FQDN trailing dot
  if (!s || s.length > 253) return null;
  if (s.indexOf(".") === -1) return null;      // a bare label is not a FQDN
  // Allowed: DNS label chars + dots + underscore (SRV/DKIM) + hyphen.
  if (!/^[a-z0-9_.-]+$/.test(s)) return null;
  if (s.startsWith(".") || s.endsWith(".")) return null;
  if (s.indexOf("..") !== -1) return null;
  return s;
}

// ── Pure detection heuristics (THE core value) ────────────────────────────────

/**
 * Shannon entropy of a string in bits per character. An empty/one-char string is
 * 0. High entropy (≈ ≥ 3.8 bits/char over a longish label) is a hallmark of a
 * random DGA / base32 label. Never throws.
 */
function shannonEntropy(str) {
  const s = String(str == null ? "" : str);
  const n = s.length;
  if (n <= 1) return 0;
  const counts = Object.create(null);
  for (let i = 0; i < n; i++) counts[s[i]] = (counts[s[i]] || 0) + 1;
  let h = 0;
  for (const k in counts) {
    const p = counts[k] / n;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Split a FQDN into { registrable, subdomain, tld, sld } using the SMALL built-in
 * public-suffix approximation (TWO_LEVEL_SUFFIXES). The registrable domain is the
 * last two labels, or the last three when the final two form a known two-level
 * public suffix (e.g. "example.co.uk"). subdomain is everything to the left ("" if
 * none). This is a best-effort heuristic, NOT a full PSL. Never throws.
 */
function registrableDomain(fqdn) {
  const norm = normalizeDomain(fqdn);
  if (!norm) return { registrable: null, subdomain: null, tld: null, sld: null };
  const labels = norm.split(".");
  if (labels.length < 2) {
    return { registrable: norm, subdomain: "", tld: null, sld: norm };
  }
  const lastTwo = labels.slice(-2).join(".");
  let takeLabels = 2;
  if (labels.length >= 3 && TWO_LEVEL_SUFFIXES.has(lastTwo)) takeLabels = 3;
  const regLabels = labels.slice(-takeLabels);
  const registrable = regLabels.join(".");
  const subLabels = labels.slice(0, labels.length - takeLabels);
  const subdomain = subLabels.join(".");
  const tld = labels[labels.length - 1];
  // The SLD is the label immediately left of the public suffix — the label a DGA
  // actually randomizes and the one scoreDga inspects.
  const sld = regLabels[0];
  return { registrable, subdomain, tld, sld };
}

/** Count vowels / consonants / digits in a label (letters + digits only). */
function letterStats(label) {
  const s = String(label || "").toLowerCase();
  let vowels = 0, consonants = 0, digits = 0, maxConsonantRun = 0, run = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c >= "0" && c <= "9") { digits++; run = 0; continue; }
    if (c >= "a" && c <= "z") {
      if ("aeiou".indexOf(c) !== -1) { vowels++; run = 0; }
      else { consonants++; run++; if (run > maxConsonantRun) maxConsonantRun = run; }
    } else { run = 0; }
  }
  const letters = vowels + consonants;
  return { vowels, consonants, digits, letters, maxConsonantRun, length: s.length };
}

/**
 * Score the SLD label of a FQDN for DGA likelihood. Combines high Shannon entropy,
 * a long consonant run, a high digit ratio, length ≥ 12 and a low vowel ratio into
 * a 0..1 score. `dgaThreshold` (default DEFAULT_DGA_THRESHOLD) gates isDga.
 * Obviously-benign shapes (short labels, whitelisted CDNs/SLDs) score ~0 to cut
 * false positives. Returns { score, isDga, reasons[], sld, entropy }. Never throws.
 */
function scoreDga(fqdn, dgaThreshold) {
  const gate = Number.isFinite(dgaThreshold) ? dgaThreshold : DEFAULT_DGA_THRESHOLD;
  const parts = registrableDomain(fqdn);
  const sld = parts.sld;
  const empty = { score: 0, isDga: false, reasons: [], sld: sld || null, entropy: 0 };
  if (!sld) return empty;
  // Whitelist obviously-benign SLDs (common CDNs / platforms) up front.
  if (BENIGN_SLDS.has(sld)) return { ...empty, entropy: shannonEntropy(sld) };
  const st = letterStats(sld);
  const entropy = shannonEntropy(sld);
  // A short label has too little signal to be a confident DGA — suppress.
  if (st.length < 7) return { score: 0, isDga: false, reasons: [], sld, entropy };

  const reasons = [];
  let score = 0;
  // High entropy — the single strongest DGA signal. Scored on the NORMALIZED
  // ratio entropy/log2(len), not raw bits/char: the max Shannon entropy of an
  // N-char label is log2(N), so a raw ">= 3.8" threshold is UNREACHABLE for
  // labels ≤ 13 chars (log2(13)=3.70) — classic 12-char pure-alpha DGAs
  // (Conficker/Necurs shape) could never reach the high tier. The ratio is ~1.0
  // for a max-entropy label of any length, so short random labels now qualify.
  const entRatio = st.length > 1 ? entropy / Math.log2(st.length) : 0;
  if (entRatio >= 0.93) { score += 0.4; reasons.push(`high-entropy(${entropy.toFixed(2)})`); }
  else if (entRatio >= 0.82) { score += 0.2; reasons.push(`elevated-entropy(${entropy.toFixed(2)})`); }
  // Length ≥ 12 — DGAs favour long labels.
  if (st.length >= 12) { score += 0.15; reasons.push(`long(${st.length})`); }
  // Long consonant run — unpronounceable, random-looking.
  if (st.maxConsonantRun >= 4) { score += 0.15; reasons.push(`consonant-run(${st.maxConsonantRun})`); }
  // High digit ratio — many DGAs mix digits into the label.
  const digitRatio = st.length ? st.digits / st.length : 0;
  if (digitRatio >= 0.3) { score += 0.15; reasons.push(`digit-ratio(${digitRatio.toFixed(2)})`); }
  // Low vowel ratio (over the letters) — random strings under-use vowels.
  const vowelRatio = st.letters ? st.vowels / st.letters : 0;
  if (st.letters >= 6 && vowelRatio <= 0.25) { score += 0.15; reasons.push(`low-vowel(${vowelRatio.toFixed(2)})`); }

  if (score > 1) score = 1;
  const isDga = score >= gate;
  return { score, isDga, reasons, sld, entropy };
}

/**
 * Detect DNS tunneling / exfiltration SHAPE in a FQDN. Flags: any single label
 * ≥ 40 chars, a total qname length ≥ 100, and long hex- or base32-looking labels
 * (/^[a-f0-9]{20,}$/i, /^[a-z2-7]{25,}$/i). If a subdomain-cardinality map is
 * supplied (registrable → count of distinct subdomains seen in the window), a
 * parent with ≥ TUNNEL_SUBDOMAIN_CARDINALITY distinct subdomains is a strong
 * exfil-channel signal. Returns { isTunneling, reasons[] }. Never throws.
 */
function detectTunneling(fqdn, subdomainCountByParent) {
  const norm = normalizeDomain(fqdn);
  const reasons = [];
  if (!norm) return { isTunneling: false, reasons };
  const labels = norm.split(".");
  const maxLabel = labels.reduce((m, l) => Math.max(m, l.length), 0);
  if (maxLabel >= 40) reasons.push(`long-label(${maxLabel})`);
  if (norm.length >= 100) reasons.push(`long-qname(${norm.length})`);
  for (const l of labels) {
    if (/^[a-f0-9]{20,}$/i.test(l)) { reasons.push("hex-label"); break; }
  }
  for (const l of labels) {
    if (/^[a-z2-7]{25,}$/i.test(l)) { reasons.push("base32-label"); break; }
  }
  // Stateful: many distinct subdomains under one registrable parent == a tunnel.
  if (subdomainCountByParent && typeof subdomainCountByParent === "object") {
    const parent = registrableDomain(norm).registrable;
    const count = parent ? (subdomainCountByParent[parent] || 0) : 0;
    if (count >= TUNNEL_SUBDOMAIN_CARDINALITY) {
      reasons.push(`subdomain-cardinality(${count})`);
    }
  }
  return { isTunneling: reasons.length > 0, reasons };
}

/**
 * True when the fqdn (or its registrable parent) matches the blocklist by exact
 * equality or as a domain SUFFIX (so "evil.com" blocks "a.b.evil.com" but not
 * "notevil.com"). `blocklist` is a Set or array of already-normalized domains.
 * Never throws.
 */
function matchesBlocklist(fqdn, blocklist) {
  const norm = normalizeDomain(fqdn);
  if (!norm) return null;
  const set = blocklist instanceof Set ? blocklist
    : new Set((Array.isArray(blocklist) ? blocklist : []).map((d) => normalizeDomain(d)).filter(Boolean));
  if (set.size === 0) return null;
  const reg = registrableDomain(norm).registrable;
  for (const cand of [norm, reg]) {
    if (!cand) continue;
    if (set.has(cand)) return cand;
    // Suffix match: cand ends with ".<blocked>".
    const parts = cand.split(".");
    for (let i = 1; i < parts.length - 1; i++) {
      const suffix = parts.slice(i).join(".");
      if (set.has(suffix)) return suffix;
    }
  }
  return null;
}

/**
 * Top-level combinator. Given a FQDN and { blocklist, seenSubdomainsByParent,
 * dgaThreshold }, returns null when the domain is benign (NO event) or a verdict
 * { severity, techniqueId, techniqueName, reasons[] } when it is suspicious.
 * Precedence (highest signal first):
 *   1. blocklist match         → error,   T1071.004 (known C2 / DNS app-layer)
 *   2. tunneling / exfil       → error|warning, T1048.003
 *   3. DGA                     → warning, T1568.002
 *   4. suspicious-TLD alone    → SKIPPED (too noisy; TLD only elevates the above)
 * Never throws.
 */
function classifyDomain(fqdn, opts = {}) {
  const norm = normalizeDomain(fqdn);
  if (!norm) return null;
  const blocklist = opts.blocklist;
  const dgaThreshold = opts.dgaThreshold;
  const subMap = opts.seenSubdomainsByParent;
  const parts = registrableDomain(norm);
  const suspiciousTld = parts.tld ? SUSPICIOUS_TLDS.has(parts.tld) : false;

  // 1. Blocklist — the highest-confidence signal.
  const hit = matchesBlocklist(norm, blocklist);
  if (hit) {
    return {
      severity: "error",
      techniqueId: "T1071.004",
      techniqueName: TECHNIQUES["T1071.004"],
      reasons: [`blocklist(${hit})`],
    };
  }

  // 2. Tunneling / exfiltration.
  const tun = detectTunneling(norm, subMap);
  if (tun.isTunneling) {
    // A high subdomain cardinality or an outright long label is error-grade; a
    // lone base32/hex label is warning-grade.
    const strong = tun.reasons.some((r) => /^subdomain-cardinality|^long-label|^long-qname/.test(r));
    const reasons = tun.reasons.slice();
    if (suspiciousTld) reasons.push(`suspicious-tld(${parts.tld})`);
    return {
      severity: strong ? "error" : "warning",
      techniqueId: "T1048.003",
      techniqueName: TECHNIQUES["T1048.003"],
      reasons,
    };
  }

  // 3. DGA.
  const dga = scoreDga(norm, dgaThreshold);
  if (dga.isDga) {
    const reasons = [`dga-score(${dga.score.toFixed(2)})`, ...dga.reasons];
    if (suspiciousTld) reasons.push(`suspicious-tld(${parts.tld})`);
    return {
      severity: "warning",
      techniqueId: "T1568.002",
      techniqueName: TECHNIQUES["T1568.002"],
      reasons,
    };
  }

  // 4. Suspicious-TLD alone is deliberately NOT emitted (too noisy).
  return null;
}

// ── Pure source parsers (exported for tests) ──────────────────────────────────

/**
 * Parse `ipconfig /displaydns` text into a deduped list of resolved domains. Each
 * cached record block carries a "Record Name . . . : <domain>" line; those are the
 * names the host resolved. Locale-tolerant (matches the "Record Name" label with
 * any dotted-spacing) and deduped, order preserved. Never throws.
 */
function parseDisplayDns(text) {
  const out = [];
  const seen = new Set();
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    const m = line.match(/Record Name[\s.]*:\s*(.+)$/i);
    if (!m) continue;
    const d = normalizeDomain(m[1]);
    if (!d || seen.has(d)) continue;
    seen.add(d);
    out.push(d);
  }
  return out;
}

/**
 * Parse dnsmasq-style query-log text into a deduped list of resolved domains.
 * Handles both `query[A] <domain> from <ip>` (the client asked) and
 * `reply <domain> is <ip>` (the answer). The record TYPE (A/AAAA/TXT/…) and the
 * client IP are ignored; only the domain is extracted, normalized and deduped,
 * order preserved. Never throws.
 */
function parseDnsmasqLog(text) {
  const out = [];
  const seen = new Set();
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    let domain = null;
    // dnsmasq: "... query[A] example.com from 10.0.0.5"
    let m = line.match(/query\[[A-Za-z0-9]+\]\s+(\S+)\s+from\b/);
    if (m) domain = m[1];
    if (!domain) {
      // dnsmasq: "... reply example.com is 1.2.3.4" (and "is <CNAME>")
      m = line.match(/\breply\s+(\S+)\s+is\b/);
      if (m) domain = m[1];
    }
    if (!domain) continue;
    const d = normalizeDomain(domain);
    if (!d || seen.has(d)) continue;
    seen.add(d);
    out.push(d);
  }
  return out;
}

/**
 * Parse `dscacheutil -cachedump -entries Host` text into a deduped list of host
 * names. Best-effort: the dump is a loose grid; host names appear on "name: <a> <b>"
 * lines (a cache entry can carry several aliases). Only plausible FQDNs are kept.
 * Never throws.
 */
function parseDsCacheHosts(text) {
  const out = [];
  const seen = new Set();
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    const m = line.match(/^\s*name\s*:\s*(.+)$/i);
    if (!m) continue;
    for (const tok of m[1].split(/\s+/)) {
      const d = normalizeDomain(tok);
      if (!d || seen.has(d)) continue;
      seen.add(d);
      out.push(d);
    }
  }
  return out;
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * @param {{
 *   platform?: string,
 *   pollSecs?: number,
 *   log?: (msg: string) => void,
 *   emit?: (event: object) => void,
 *   exec?: (cmd: string, timeoutMs: number) => string,
 *   readFileSync?: (p: string, opts?: any) => string|Buffer,
 *   existsSync?: (p: string) => boolean,
 *   statSync?: (p: string) => { size: number },
 *   now?: () => number,
 *   queryLogPath?: string|null,
 *   blocklist?: string[],
 *   dgaThreshold?: number,
 *   maxEventsPerSec?: number,
 *   seenCap?: number,
 *   tailBytes?: number,
 * }} options
 */
function createDnsMon(options = {}) {
  const platform = options.platform || process.platform;
  const pollSecs = options.pollSecs > 0 ? options.pollSecs : 60;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
  const seenCap = options.seenCap > 0 ? options.seenCap : DEFAULT_SEEN_CAP;
  const tailBytes = options.tailBytes > 0 ? options.tailBytes : DEFAULT_TAIL_BYTES;
  const dgaThreshold = Number.isFinite(options.dgaThreshold) ? options.dgaThreshold : DEFAULT_DGA_THRESHOLD;
  const queryLogPath = options.queryLogPath || null;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[dns-monitor] " + m));
  const emitRaw = typeof options.emit === "function" ? options.emit : () => {};

  // Merge the configured blocklist into a normalized Set once at build. A change
  // to the list requires a rebuild (the agent logs a restart note on push).
  const blocklist = new Set(
    (Array.isArray(options.blocklist) ? options.blocklist : [])
      .map((d) => normalizeDomain(d))
      .filter(Boolean),
  );

  const deps = {
    exec: options.exec || ((cmd, timeoutMs) => {
      try {
        return execSync(cmd, {
          encoding: "utf8",
          timeout: timeoutMs,
          maxBuffer: 16 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch (e) {
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFileSync: options.readFileSync || ((p, opts) => fs.readFileSync(p, opts)),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
    statSync: options.statSync || ((p) => fs.statSync(p)),
  };

  // ── State ──
  let source = null;
  let started = false;
  let seeded = false;                     // has the baseline seed happened?
  const seen = new Set();                 // already-observed domains (bounded)
  const seenOrder = [];                   // insertion order, for oldest-eviction
  // Distinct subdomains observed per registrable parent (tunneling cardinality).
  // Value is a Set of subdomain strings; bounded implicitly by seenCap on domains.
  const subdomainsByParent = new Map();

  // Rate-limit state (same shape as the sibling modules).
  let rateWindowStart = now();
  let rateCount = 0;
  let dropped = 0;
  let lastDropSummaryAt = 0;

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  function safeExec(cmd, name) {
    try { return String(deps.exec(cmd, execTimeoutMs) || ""); }
    catch (e) { warnOnce(name, e); return ""; }
  }
  function exists(p) {
    try { return !!deps.existsSync(p); } catch { return false; }
  }

  // ── Rate limiting ──
  function rateAllows() {
    const t = now();
    if (t - rateWindowStart >= 1000) { rateWindowStart = t; rateCount = 0; }
    if (rateCount >= maxEventsPerSec) return false;
    rateCount++;
    return true;
  }
  function maybeEmitDropSummary() {
    const t = now();
    if (dropped > 0 && t - lastDropSummaryAt >= RATE_SUMMARY_MIN_INTERVAL_MS) {
      const n = dropped;
      dropped = 0;
      lastDropSummaryAt = t;
      try {
        emitRaw({
          message: `dns: rate limit exceeded — dropped ${n} suspicious-domain event${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "dns",
          level: "warning",
          category: "dns",
          timestamp: new Date(t).toISOString(),
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // ── Seen-set maintenance (bounded, oldest-evicted) ──
  /** Record a domain in the seen set + subdomain-cardinality map. Returns true if
   *  the domain is NEW (was not already seen). Evicts oldest when over the cap. */
  function markSeen(domain) {
    if (seen.has(domain)) return false;
    seen.add(domain);
    seenOrder.push(domain);
    // Track the distinct subdomain under its registrable parent — but ONLY when
    // the subdomain itself looks tunnel-shaped (long/hex/base32/high-entropy).
    // This kills the false-positive flood on high-fanout CDNs while keeping the
    // signal for real tunnels, and it naturally bounds the map (ordinary CDN
    // subdomains no longer accumulate).
    const parts = registrableDomain(domain);
    if (parts.registrable && parts.subdomain && looksTunnelSubdomain(parts.subdomain)) {
      let set = subdomainsByParent.get(parts.registrable);
      if (!set) {
        // Bound the number of tracked parents (evict oldest-inserted) so a burst
        // of distinct tunnel-shaped parents can't grow the map without limit.
        if (subdomainsByParent.size >= MAX_TUNNEL_PARENTS) {
          const oldest = subdomainsByParent.keys().next().value;
          if (oldest !== undefined) subdomainsByParent.delete(oldest);
        }
        set = new Set();
        subdomainsByParent.set(parts.registrable, set);
      }
      // We only need to know the count crossed the threshold; cap per-parent at
      // 2× so a single parent's Set can't grow unbounded either.
      if (set.size < TUNNEL_SUBDOMAIN_CARDINALITY * 2) set.add(parts.subdomain);
    }
    // Evict oldest while over the cap.
    while (seenOrder.length > seenCap) {
      const old = seenOrder.shift();
      seen.delete(old);
      // NOTE: subdomainsByParent is intentionally not shrunk per-eviction (its
      // cardinality is the tunneling signal and must survive the domain rolling
      // out); it is cleared wholesale on stop().
    }
    return true;
  }

  /** Snapshot the subdomain-cardinality counts as a plain { parent: count } map. */
  function subdomainCounts() {
    const out = Object.create(null);
    for (const [parent, set] of subdomainsByParent) out[parent] = set.size;
    return out;
  }

  // ── Enumeration dispatch ──────────────────────────────────────────────────
  /**
   * Gather the domains the host has recently resolved into a deduped list. Never
   * throws: each collector is wrapped; a failure warns once and yields []. Capped
   * at DEFAULT_MAX_DOMAINS_PER_POLL. On Linux without a usable query log this
   * returns null to signal "no source available" (an honest no-op) — distinct from
   * an empty [] which means "source present, nothing new".
   */
  function enumerate() {
    let domains = null;
    try {
      if (platform === "win32") domains = collectWindows();
      else if (platform === "linux") domains = collectLinux();
      else if (platform === "darwin") domains = collectMac();
      else domains = null;
    } catch (e) {
      warnOnce("enumerate", e);
      domains = [];
    }
    if (domains == null) return null;
    if (!Array.isArray(domains)) return [];
    if (domains.length > DEFAULT_MAX_DOMAINS_PER_POLL) {
      domains = domains.slice(0, DEFAULT_MAX_DOMAINS_PER_POLL);
    }
    return domains;
  }

  function collectWindows() {
    const text = safeExec("ipconfig /displaydns", "ipconfig-displaydns");
    return parseDisplayDns(text);
  }

  function collectLinux() {
    if (!queryLogPath) return null;             // honest no-op: no source configured
    if (!exists(queryLogPath)) return null;     // configured but absent → no-op
    const text = tailFile(queryLogPath);
    if (text == null) return [];
    return parseDnsmasqLog(text);
  }

  function collectMac() {
    const text = safeExec("dscacheutil -cachedump -entries Host", "dscacheutil");
    return parseDsCacheHosts(text);
  }

  /**
   * Read only the last tailBytes of a (possibly large) file so a big query log is
   * not re-read in full each cycle. Reads the whole file via the injected
   * readFileSync then slices the tail (the injected reader has no offset API; the
   * real fs.readFileSync is bounded here by the caller keeping the log rotated —
   * documented limitation). Returns null on any error. Never throws.
   */
  function tailFile(p) {
    try {
      let size = null;
      try { const st = deps.statSync(p); if (st && Number.isFinite(st.size)) size = st.size; } catch { /* ignore */ }
      // When we can size the file and it exceeds the tail window, read only the
      // trailing tailBytes via a positioned descriptor (real fs). The injected
      // reader path falls back to a full read + string slice.
      if (size != null && size > tailBytes && !options.readFileSync) {
        const fd = fs.openSync(p, "r");
        try {
          const buf = Buffer.alloc(tailBytes);
          fs.readSync(fd, buf, 0, tailBytes, size - tailBytes);
          return buf.toString("utf8");
        } finally { fs.closeSync(fd); }
      }
      const raw = deps.readFileSync(p, "utf8");
      const s = typeof raw === "string" ? raw : String(raw || "");
      return s.length > tailBytes ? s.slice(s.length - tailBytes) : s;
    } catch (e) {
      warnOnce("tail-file", e);
      return null;
    }
  }

  // ── Event emit ──────────────────────────────────────────────────────────────
  function emitDetection(domain, verdict) {
    if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
    const parts = registrableDomain(domain);
    const metadata = {
      domain,
      registrable: parts.registrable,
      subdomain: parts.subdomain || null,
      reasons: verdict.reasons,
      changeType: "observed",
      techniqueId: verdict.techniqueId,
      techniqueName: verdict.techniqueName,
      mitre: { techniqueId: verdict.techniqueId, techniqueName: verdict.techniqueName },
    };
    try {
      emitRaw({
        message: `Suspicious DNS activity [${verdict.techniqueId} ${verdict.techniqueName}]: ${domain} (${verdict.reasons.join(", ")})`,
        source: "dns",
        level: verdict.severity,
        category: "dns",
        timestamp: new Date(now()).toISOString(),
        metadata,
      });
    } catch (e) { warnOnce("emit", e); }
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────
  /**
   * Arm the module. Reports the chosen source per platform (honest about the Linux
   * query-log requirement). Always poll-driven; returns "dns-poll".
   */
  function start() {
    started = true;
    source = "dns-poll";
    if (platform === "win32") {
      log("source: ipconfig /displaydns (Windows DNS resolver cache)");
    } else if (platform === "linux") {
      if (queryLogPath) log(`source: dnsmasq-style query log at ${queryLogPath}`);
      else log("DNS sourcing unavailable on this host: no dnsQueryLogPath configured (Linux needs a query-log path) — emitting nothing");
    } else if (platform === "darwin") {
      log("source: dscacheutil -cachedump -entries Host (best-effort)");
    } else {
      log(`DNS sourcing unavailable on platform '${platform}' — emitting nothing`);
    }
    if (blocklist.size > 0) log(`blocklist active: ${blocklist.size} domain${blocklist.size === 1 ? "" : "s"}`);
    return source;
  }

  /**
   * One observe → diff → flag cycle. The first call SEEDS the seen-set silently
   * (logs a count, emits nothing) — a baseline. Later calls diff the freshly-
   * observed domains against the seen-set to find NEW domains, and emit ONLY those
   * a heuristic flags as suspicious. A benign new domain produces no event. Never
   * throws out.
   */
  function poll() {
    try {
      const domains = enumerate();
      if (domains == null) {
        // No source available (honest no-op). Seed once so we don't log repeatedly.
        if (!seeded) { seeded = true; log("no DNS source available — nothing to observe"); }
        return;
      }
      if (!seeded) {
        // Baseline: seed silently, record cardinality, emit nothing.
        for (const d of domains) markSeen(d);
        seeded = true;
        log(`baseline established: ${seen.size} resolved domain${seen.size === 1 ? "" : "s"} observed`);
        return;
      }
      // Find the NEW domains this cycle (mark them so cardinality updates first),
      // then classify. Classifying AFTER marking means a burst of subdomains in
      // one poll counts toward the cardinality signal within that same poll.
      const fresh = [];
      for (const d of domains) {
        if (markSeen(d)) fresh.push(d);
      }
      if (fresh.length === 0) { maybeEmitDropSummary(); return; }
      const subCounts = subdomainCounts();
      for (const d of fresh) {
        const verdict = classifyDomain(d, {
          blocklist,
          seenSubdomainsByParent: subCounts,
          dgaThreshold,
        });
        if (verdict) emitDetection(d, verdict);
      }
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** DNS monitoring is always agent-driven on a managed interval. */
  function isPollDriven() { return true; }

  /** Stop the module. No timers/rules are owned, so this only clears state. */
  function stop() {
    started = false;
    seeded = false;
    seen.clear();
    seenOrder.length = 0;
    subdomainsByParent.clear();
  }

  return {
    start,
    stop,
    poll,
    isPollDriven,
    getSource: () => source,
    isStarted: () => started,
    isSeeded: () => seeded,
    pollSecs: () => pollSecs,
    seenSize: () => seen.size,
    blocklistSize: () => blocklist.size,
    // Test / introspection hooks
    enumerate,
    subdomainCounts,
  };
}

module.exports = {
  createDnsMon,
  TECHNIQUES,
  DEFAULT_DGA_THRESHOLD,
  DEFAULT_MAX_EVENTS_PER_SEC,
  SUSPICIOUS_TLDS,
  TWO_LEVEL_SUFFIXES,
  // Pure helpers exported for unit tests
  shannonEntropy,
  registrableDomain,
  scoreDga,
  detectTunneling,
  classifyDomain,
  matchesBlocklist,
  normalizeDomain,
  parseDisplayDns,
  parseDnsmasqLog,
  parseDsCacheHosts,
  techniqueFamily,
};
