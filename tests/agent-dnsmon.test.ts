/**
 * Agent DNS-activity Monitor Tests
 * (MITRE T1568.002 Domain Generation Algorithms; T1048.003 Exfiltration Over
 * Unencrypted Non-C2 Protocol; T1071.004 Application Layer Protocol: DNS).
 *
 * Exercises agent/exsiem-dnsmon.js with fully injected exec / fs / clock
 * collaborators — no live OS needed:
 *  - pure heuristics (the core value): shannonEntropy (bits/char), normalizeDomain,
 *    registrableDomain (incl. co.uk / com.au two-level suffixes + subdomain split),
 *    scoreDga (real DGA-looking vs benign/whitelisted/short SLDs), detectTunneling
 *    (long label, long qname, base32-, hex-labels, distinct-subdomain cardinality),
 *    matchesBlocklist (exact + suffix, no false suffix), classifyDomain precedence
 *    (blocklist > tunneling > DGA > benign→null)
 *  - pure source parsers: parseDisplayDns (Windows "Record Name . . . :" lines,
 *    deduped), parseDnsmasqLog (query[A] + reply lines), parseDsCacheHosts (macOS)
 *  - the observe→flag lifecycle: first poll seeds the seen-set SILENTLY (no events,
 *    a baseline log), later polls emit ONLY the NEW domains a heuristic flags
 *    (benign new lookups produce no event) — per platform (Windows displaydns;
 *    Linux dnsmasq query log; macOS dscacheutil)
 *  - honest no-op on Linux with no dnsQueryLogPath configured (emits nothing, logs)
 *  - each emitted event carries source/category 'dns'/'dns' + level + MITRE
 *    techniqueId + mitre{} + reasons + changeType:'observed'
 *  - the emit path is rate-limited with a drop-count summary
 *  - the bounded seen-set evicts oldest past its cap
 *  - this module does NOT feed pre-detection (no evalProcess dependency)
 *  - garbage / throwing exec never propagate out of poll()/enumerate()
 *
 * Same standalone style as tests/agent-fwmon.test.ts / agent-usbmon.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createDnsMon,
  TECHNIQUES,
  DEFAULT_DGA_THRESHOLD,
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
} = requireCjs("../agent/exsiem-dnsmon.js");

// ── Test framework ────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── Harness: injectable exec + fs + clock ─────────────────────────────────────
interface Sys {
  platform?: string;
  exec?: Record<string, string>;    // command-substring -> output
  files?: Record<string, string>;   // path -> file contents (Linux query log)
  queryLogPath?: string | null;
  blocklist?: string[];
  dgaThreshold?: number;
  maxEventsPerSec?: number;
  seenCap?: number;
  startAt?: number;
}
interface Harness {
  p: any;
  events: any[];
  logs: string[];
  clock: { t: number };
  execMap: Record<string, string>;
  files: Record<string, string>;
}
function makeDns(sys: Sys = {}): Harness {
  const events: any[] = [];
  const logs: string[] = [];
  const clock = { t: sys.startAt ?? 1_800_000_000_000 };
  const execMap = sys.exec || {};
  const files = sys.files || {};
  const p = createDnsMon({
    platform: sys.platform || "win32",
    now: () => clock.t,
    queryLogPath: sys.queryLogPath === undefined ? null : sys.queryLogPath,
    blocklist: sys.blocklist,
    dgaThreshold: sys.dgaThreshold,
    maxEventsPerSec: sys.maxEventsPerSec,
    seenCap: sys.seenCap,
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
    exec: (cmd: string) => {
      for (const key of Object.keys(execMap)) if (cmd.includes(key)) return execMap[key];
      return "";
    },
    readFileSync: (path: string) => {
      if (Object.prototype.hasOwnProperty.call(files, path)) return files[path];
      throw new Error("ENOENT " + path);
    },
    existsSync: (path: string) => Object.prototype.hasOwnProperty.call(files, path),
    statSync: (path: string) => {
      if (Object.prototype.hasOwnProperty.call(files, path)) return { size: files[path].length };
      throw new Error("ENOENT " + path);
    },
  });
  return { p, events, logs, clock, execMap, files };
}

const detections = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.changeType === "observed");
const dropSummaries = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.droppedCount != null);

// ── shannonEntropy ────────────────────────────────────────────────────────────
section("shannonEntropy");
{
  assertEq(shannonEntropy(""), 0, "entropy: empty -> 0");
  assertEq(shannonEntropy("a"), 0, "entropy: single char -> 0");
  assertEq(shannonEntropy("aaaa"), 0, "entropy: all-same -> 0");
  assertEq(shannonEntropy("ab"), 1, "entropy: two distinct equal -> 1 bit/char");
  assertEq(shannonEntropy("abcd"), 2, "entropy: 4 distinct equal -> 2 bits/char");
  assert(shannonEntropy("xkwqzvbnmlprst") > 3.5, "entropy: random-ish label is high (> 3.5)");
  assert(shannonEntropy("google") < shannonEntropy("xq3v9z7wp2"), "entropy: dictionary < random");
  assertEq(shannonEntropy(null as any), 0, "entropy: null -> 0 (no throw)");
  assertEq(shannonEntropy(undefined as any), 0, "entropy: undefined -> 0 (no throw)");
}

// ── normalizeDomain ───────────────────────────────────────────────────────────
section("normalizeDomain");
{
  assertEq(normalizeDomain("Example.COM"), "example.com", "normalize: lower-cased");
  assertEq(normalizeDomain("example.com."), "example.com", "normalize: trailing dot stripped");
  assertEq(normalizeDomain("  a.b.com  "), "a.b.com", "normalize: trimmed");
  assertEq(normalizeDomain("localhost"), null, "normalize: bare label -> null");
  assertEq(normalizeDomain(""), null, "normalize: empty -> null");
  assertEq(normalizeDomain("a..b.com"), null, "normalize: double dot -> null");
  assertEq(normalizeDomain(".com"), null, "normalize: leading dot -> null");
  assertEq(normalizeDomain("bad domain.com"), null, "normalize: space -> null (illegal)");
  assertEq(normalizeDomain("under_score.example.com"), "under_score.example.com", "normalize: underscore allowed (SRV/DKIM)");
  assertEq(normalizeDomain("a".repeat(300) + ".com"), null, "normalize: over-long -> null");
  assertEq(normalizeDomain(null as any), null, "normalize: null -> null (no throw)");
}

// ── registrableDomain ─────────────────────────────────────────────────────────
section("registrableDomain");
{
  const a = registrableDomain("foo.example.com");
  assertEq(a.registrable, "example.com", "registrable: last two labels");
  assertEq(a.subdomain, "foo", "registrable: subdomain captured");
  assertEq(a.sld, "example", "registrable: sld is the label left of the suffix");
  assertEq(a.tld, "com", "registrable: tld captured");

  const b = registrableDomain("a.b.example.co.uk");
  assertEq(b.registrable, "example.co.uk", "registrable: co.uk two-level suffix -> three labels");
  assertEq(b.subdomain, "a.b", "registrable: co.uk subdomain captured");
  assertEq(b.sld, "example", "registrable: co.uk sld is 'example'");
  assertEq(b.tld, "uk", "registrable: co.uk tld is uk");

  assertEq(registrableDomain("shop.example.com.au").registrable, "example.com.au", "registrable: com.au two-level suffix");
  assertEq(registrableDomain("x.example.co.jp").registrable, "example.co.jp", "registrable: co.jp two-level suffix");
  assertEq(registrableDomain("example.com").subdomain, "", "registrable: no subdomain -> ''");
  assertEq(registrableDomain("example.com").registrable, "example.com", "registrable: apex unchanged");
  // A three-label domain whose last two are NOT a known public suffix -> two labels.
  assertEq(registrableDomain("mail.example.org").registrable, "example.org", "registrable: unknown penult -> last two");
  assertEq(registrableDomain("notadomain").registrable, null, "registrable: bare label -> null");
  assertEq(registrableDomain(null as any).registrable, null, "registrable: null -> null (no throw)");
}

// ── scoreDga ──────────────────────────────────────────────────────────────────
section("scoreDga");
{
  const dga1 = scoreDga("xkwqzvbnmlprst.net");
  assert(dga1.isDga, "dga: high-entropy all-consonant SLD flagged");
  assert(dga1.score >= DEFAULT_DGA_THRESHOLD, "dga: score >= threshold");
  assert(dga1.reasons.some((r: string) => /entropy/.test(r)), "dga: entropy reason present");
  assert(dga1.reasons.some((r: string) => /consonant-run/.test(r)), "dga: consonant-run reason present");

  const dga2 = scoreDga("1a2b3c4d5e6f7g8h.xyz");
  assert(dga2.isDga, "dga: digit-heavy random SLD flagged");
  assert(dga2.reasons.some((r: string) => /digit-ratio/.test(r)), "dga: digit-ratio reason present");

  // Benign / whitelisted SLDs score ~0.
  assertEq(scoreDga("www.google.com").isDga, false, "dga: google whitelisted -> not DGA");
  assertEq(scoreDga("cdn.cloudflare.net").isDga, false, "dga: cloudflare whitelisted -> not DGA");
  assertEq(scoreDga("api.github.com").isDga, false, "dga: github whitelisted -> not DGA");
  assertEq(scoreDga("example.com").isDga, false, "dga: short dictionary SLD -> not DGA");
  assertEq(scoreDga("news.bbc.co.uk").isDga, false, "dga: bbc.co.uk -> not DGA");

  // Short labels are suppressed (too little signal) even if odd-looking.
  assertEq(scoreDga("xkcd.com").isDga, false, "dga: short (<7) SLD suppressed");
  assertEq(scoreDga("abc.com").score, 0, "dga: 3-char SLD scores 0");

  // Threshold is tunable — a low threshold flags a borderline label.
  const borderline = scoreDga("zxprtk8q.com");
  assert(!borderline.isDga, "dga: borderline label below default threshold");
  assert(scoreDga("zxprtk8q.com", 0.5).isDga, "dga: same label flagged at a lower threshold");

  assertEq(scoreDga(null as any).isDga, false, "dga: null -> not DGA (no throw)");
  assertEq(scoreDga("notadomain").isDga, false, "dga: bare label -> not DGA");
  assert(scoreDga("xkwqzvbnmlprst.net").score <= 1, "dga: score capped at 1");
}

// ── detectTunneling ───────────────────────────────────────────────────────────
section("detectTunneling");
{
  // A long single label (>= 40).
  const longLabel = "a".repeat(45) + ".tunnel.example.com";
  const t1 = detectTunneling(longLabel);
  assert(t1.isTunneling, "tunnel: label >= 40 chars flagged");
  assert(t1.reasons.some((r: string) => /long-label/.test(r)), "tunnel: long-label reason");

  // A very long total qname (>= 100).
  const longQname = ["p1", "p2", "p3", "p4", "p5"].map((s) => s + "x".repeat(20)).join(".") + ".example.com";
  const t2 = detectTunneling(longQname);
  assert(t2.isTunneling, "tunnel: qname >= 100 chars flagged");
  assert(t2.reasons.some((r: string) => /long-qname/.test(r)), "tunnel: long-qname reason");

  // A base32-looking long label.
  const b32 = detectTunneling("mfrggzdfmztwq2lknnwg23tpoaqgezltonyw.t.evil.com");
  assert(b32.isTunneling, "tunnel: base32-looking label flagged");
  assert(b32.reasons.includes("base32-label"), "tunnel: base32-label reason");

  // A hex-looking long label.
  const hex = detectTunneling("deadbeefcafebabe0123456789abcdef99.evil.com");
  assert(hex.isTunneling, "tunnel: hex-looking label flagged");
  assert(hex.reasons.includes("hex-label"), "tunnel: hex-label reason");

  // Distinct-subdomain cardinality under one parent (stateful).
  const counts: Record<string, number> = { "evil.com": 35 };
  const card = detectTunneling("s123.evil.com", counts);
  assert(card.isTunneling, "tunnel: high subdomain cardinality flagged");
  assert(card.reasons.some((r: string) => /subdomain-cardinality/.test(r)), "tunnel: cardinality reason");
  const lowCard = detectTunneling("s1.evil.com", { "evil.com": 3 });
  assertEq(lowCard.isTunneling, false, "tunnel: low cardinality NOT flagged");

  // A benign short FQDN is not tunneling.
  assertEq(detectTunneling("www.google.com").isTunneling, false, "tunnel: benign FQDN not flagged");
  assertEq(detectTunneling(null as any).isTunneling, false, "tunnel: null -> not tunneling (no throw)");
}

// ── matchesBlocklist ──────────────────────────────────────────────────────────
section("matchesBlocklist");
{
  assertEq(matchesBlocklist("evil.com", ["evil.com"]), "evil.com", "blocklist: exact match");
  assertEq(matchesBlocklist("a.b.evil.com", ["evil.com"]), "evil.com", "blocklist: suffix match");
  assertEq(matchesBlocklist("notevil.com", ["evil.com"]), null, "blocklist: NOT a false suffix (notevil != evil)");
  assertEq(matchesBlocklist("good.com", ["evil.com"]), null, "blocklist: no match -> null");
  assertEq(matchesBlocklist("bad.example.com", ["EVIL.com", "bad.example.com"]), "bad.example.com", "blocklist: case-insensitive entry");
  assertEq(matchesBlocklist("x.com", []), null, "blocklist: empty list -> null");
  assertEq(matchesBlocklist("x.com", new Set(["x.com"])), "x.com", "blocklist: accepts a Set");
  assertEq(matchesBlocklist(null as any, ["evil.com"]), null, "blocklist: null domain -> null (no throw)");
}

// ── classifyDomain (precedence) ───────────────────────────────────────────────
section("classifyDomain precedence");
{
  // Benign -> null (NO event).
  assertEq(classifyDomain("www.google.com", {}), null, "classify: benign -> null");
  assertEq(classifyDomain("example.com", {}), null, "classify: apex dictionary -> null");
  assertEq(classifyDomain("suspicious.tk", {}), null, "classify: suspicious-TLD ALONE -> null (not emitted)");
  assertEq(classifyDomain(null as any, {}), null, "classify: null -> null (no throw)");

  // Blocklist wins (highest signal) even over a DGA-looking name.
  const bl = classifyDomain("xkwqzvbnmlprst.net", { blocklist: ["xkwqzvbnmlprst.net"] });
  assertEq(bl.techniqueId, "T1071.004", "classify: blocklist -> T1071.004");
  assertEq(bl.severity, "error", "classify: blocklist -> error");
  assert(bl.reasons.some((r: string) => /blocklist/.test(r)), "classify: blocklist reason");

  // Tunneling (over DGA).
  const tun = classifyDomain("deadbeefcafebabe0123456789abcdef99.evil.com", {});
  assertEq(tun.techniqueId, "T1048.003", "classify: tunneling -> T1048.003");
  assert(["error", "warning"].includes(tun.severity), "classify: tunneling severity error|warning");

  // A high-cardinality subdomain channel is error-grade tunneling.
  const card = classifyDomain("s1.evil.com", { seenSubdomainsByParent: { "evil.com": 40 } });
  assertEq(card.techniqueId, "T1048.003", "classify: cardinality -> T1048.003");
  assertEq(card.severity, "error", "classify: high cardinality -> error");

  // DGA.
  const dga = classifyDomain("xkwqzvbnmlprst.net", {});
  assertEq(dga.techniqueId, "T1568.002", "classify: DGA -> T1568.002");
  assertEq(dga.severity, "warning", "classify: DGA -> warning");
  assert(dga.reasons.some((r: string) => /dga-score/.test(r)), "classify: DGA reason carries score");

  // A DGA on a suspicious TLD carries the TLD as an extra reason (but TLD alone did not fire).
  const dgaTld = classifyDomain("xkwqzvbnmlprst.tk", {});
  assert(dgaTld && dgaTld.reasons.some((r: string) => /suspicious-tld/.test(r)), "classify: DGA + suspicious-TLD annotates the TLD");
  assertEq(techniqueFamily("T1071.004"), "T1071", "techniqueFamily: sub -> base");
}

// ── parseDisplayDns (Windows) ─────────────────────────────────────────────────
section("parseDisplayDns");
{
  const text = [
    "Windows IP Configuration",
    "",
    "    example.com",
    "    ----------------------------------------",
    "    Record Name . . . . . : example.com",
    "    Record Type . . . . . : 1",
    "    Time To Live  . . . . : 3600",
    "    Data Length . . . . . : 4",
    "    Section . . . . . . . : Answer",
    "    A (Host) Record . . . : 93.184.216.34",
    "",
    "    www.microsoft.com",
    "    ----------------------------------------",
    "    Record Name . . . . . : www.microsoft.com",
    "    Record Type . . . . . : 5",
    "",
    "    Record Name . . . . . : example.com",   // duplicate -> deduped
  ].join("\n");
  const d = parseDisplayDns(text);
  assertEq(d, ["example.com", "www.microsoft.com"], "displaydns: Record Name lines extracted + deduped");
  assertEq(parseDisplayDns("").length, 0, "displaydns: empty -> []");
  assertEq(parseDisplayDns(null as any).length, 0, "displaydns: null -> [] (no throw)");
  // A localhost/non-FQDN record name is dropped by normalization.
  const local = parseDisplayDns("    Record Name . . . . . : localhost\n    Record Name . . . . . : a.b.com");
  assertEq(local, ["a.b.com"], "displaydns: non-FQDN record name dropped");
}

// ── parseDnsmasqLog (Linux) ───────────────────────────────────────────────────
section("parseDnsmasqLog");
{
  const text = [
    "Jul  4 10:00:00 dnsmasq[123]: query[A] example.com from 10.0.0.5",
    "Jul  4 10:00:00 dnsmasq[123]: forwarded example.com to 1.1.1.1",
    "Jul  4 10:00:00 dnsmasq[123]: reply example.com is 93.184.216.34",
    "Jul  4 10:00:01 dnsmasq[123]: query[AAAA] ipv6.google.com from 10.0.0.6",
    "Jul  4 10:00:02 dnsmasq[123]: query[A] example.com from 10.0.0.7",  // dup
    "Jul  4 10:00:03 dnsmasq[123]: reply cdn.evil.co.uk is <CNAME>",
    "garbage line with no domain",
  ].join("\n");
  const d = parseDnsmasqLog(text);
  assert(d.includes("example.com"), "dnsmasq: query[A] domain extracted");
  assert(d.includes("ipv6.google.com"), "dnsmasq: query[AAAA] domain extracted");
  assert(d.includes("cdn.evil.co.uk"), "dnsmasq: reply domain extracted");
  assertEq(d.filter((x: string) => x === "example.com").length, 1, "dnsmasq: duplicates deduped");
  assertEq(parseDnsmasqLog("").length, 0, "dnsmasq: empty -> []");
  assertEq(parseDnsmasqLog(null as any).length, 0, "dnsmasq: null -> [] (no throw)");
}

// ── parseDsCacheHosts (macOS) ─────────────────────────────────────────────────
section("parseDsCacheHosts");
{
  const text = [
    "name: example.com www.example.com",
    "ip_address: 93.184.216.34",
    "",
    "name: cdn.apple.com",
    "ipv6_address: ::1",
    "name: localhost",   // dropped by normalization
  ].join("\n");
  const d = parseDsCacheHosts(text);
  assert(d.includes("example.com") && d.includes("www.example.com"), "dscache: multiple names per entry extracted");
  assert(d.includes("cdn.apple.com"), "dscache: second entry extracted");
  assert(!d.includes("localhost"), "dscache: non-FQDN name dropped");
  assertEq(parseDsCacheHosts(null as any).length, 0, "dscache: null -> [] (no throw)");
}

// ── Windows observe→flag lifecycle ────────────────────────────────────────────
section("Windows lifecycle: baseline silent -> flag suspicious new only");
{
  const baseText = [
    "    Record Name . . . . . : www.google.com",
    "    Record Name . . . . . : github.com",
  ].join("\n");
  const h = makeDns({ platform: "win32", exec: { "displaydns": baseText } });
  assertEq(h.p.isPollDriven(), true, "win: isPollDriven true");
  assertEq(h.p.start(), "dns-poll", "win: start() source dns-poll");
  assertEq(h.p.getSource(), "dns-poll", "win: getSource dns-poll");
  assert(h.logs.some((l) => /ipconfig \/displaydns/.test(l)), "win: start logs the displaydns source");

  h.p.poll(); // baseline seed (silent)
  assertEq(detections(h).length, 0, "win: first poll emits nothing (baseline)");
  assert(h.p.isSeeded(), "win: seeded after first poll");
  assert(h.logs.some((l) => /baseline established/.test(l)), "win: baseline summary logged");
  assert(h.p.seenSize() >= 2, "win: baseline seeded the seen-set");

  // A new BENIGN domain appears -> still no event.
  h.execMap["displaydns"] = baseText + "\n    Record Name . . . . . : cdn.cloudflare.net";
  h.p.poll();
  assertEq(detections(h).length, 0, "win: a new benign domain produces NO event");

  // A new SUSPICIOUS (DGA) domain appears -> exactly one event.
  h.execMap["displaydns"] = h.execMap["displaydns"] + "\n    Record Name . . . . . : xkwqzvbnmlprst.net";
  h.p.poll();
  const det = detections(h);
  assertEq(det.length, 1, "win: exactly one event for the new suspicious domain");
  assertEq(det[0].source, "dns", "win: event source dns");
  assertEq(det[0].category, "dns", "win: event category dns");
  assertEq(det[0].level, "warning", "win: DGA event level warning");
  assertEq(det[0].metadata.domain, "xkwqzvbnmlprst.net", "win: event carries the domain");
  assertEq(det[0].metadata.registrable, "xkwqzvbnmlprst.net", "win: event carries the registrable");
  assertEq(det[0].metadata.changeType, "observed", "win: changeType observed");
  assertEq(det[0].metadata.techniqueId, "T1568.002", "win: DGA -> T1568.002");
  assertEq(det[0].metadata.mitre.techniqueName, TECHNIQUES["T1568.002"], "win: mitre{} name present");
  assert(Array.isArray(det[0].metadata.reasons) && det[0].metadata.reasons.length > 0, "win: reasons present");
  assert(/Suspicious DNS activity/.test(det[0].message), "win: message names the detection");
  assert(typeof det[0].timestamp === "string", "win: event carries a timestamp");

  // Re-poll unchanged -> no churn (already seen).
  h.events.length = 0;
  h.p.poll();
  assertEq(detections(h).length, 0, "win: unchanged re-poll emits nothing (domain already seen)");
}

// ── Blocklist precedence in the lifecycle ─────────────────────────────────────
section("Windows lifecycle: blocklist hit -> error, T1071.004");
{
  const h = makeDns({
    platform: "win32",
    exec: { "displaydns": "    Record Name . . . . . : www.google.com" },
    blocklist: ["c2.badguy.example"],
  });
  assertEq(h.p.blocklistSize(), 1, "blocklist: merged into the module");
  h.p.start();
  assert(h.logs.some((l) => /blocklist active/.test(l)), "blocklist: start logs the active blocklist");
  h.p.poll(); // baseline
  h.execMap["displaydns"] = "    Record Name . . . . . : www.google.com\n    Record Name . . . . . : beacon.c2.badguy.example";
  h.p.poll();
  const det = detections(h);
  assertEq(det.length, 1, "blocklist: one event for the blocklisted lookup");
  assertEq(det[0].level, "error", "blocklist: level error");
  assertEq(det[0].metadata.techniqueId, "T1071.004", "blocklist: T1071.004");
  assert(det[0].metadata.reasons.some((r: string) => /blocklist/.test(r)), "blocklist: reason names the block");
}

// ── Linux honest no-op (no queryLogPath) ──────────────────────────────────────
section("Linux honest no-op when no query log configured");
{
  const h = makeDns({ platform: "linux", queryLogPath: null });
  h.p.start();
  assert(h.logs.some((l) => /sourcing unavailable/i.test(l)), "linux-noop: start logs sourcing unavailable");
  h.p.poll();
  h.p.poll();
  assertEq(detections(h).length, 0, "linux-noop: emits nothing without a query log");
  assertEq(h.p.enumerate(), null, "linux-noop: enumerate() returns null (no source)");

  // Configured but the file is absent -> still an honest no-op.
  const h2 = makeDns({ platform: "linux", queryLogPath: "/var/log/dnsmasq.log" }); // no files -> existsSync false
  h2.p.start();
  h2.p.poll();
  assertEq(detections(h2).length, 0, "linux-noop: configured-but-absent file emits nothing");
  assertEq(h2.p.enumerate(), null, "linux-noop: absent file -> enumerate() null");
}

// ── Linux dnsmasq query-log lifecycle ─────────────────────────────────────────
section("Linux dnsmasq query-log lifecycle");
{
  const LOG = "/var/log/dnsmasq.log";
  const base = "query[A] www.google.com from 10.0.0.5\nquery[A] github.com from 10.0.0.5\n";
  const h = makeDns({ platform: "linux", queryLogPath: LOG, files: { [LOG]: base } });
  h.p.start();
  assert(h.logs.some((l) => /dnsmasq-style query log/.test(l)), "linux: start logs the query-log source");
  h.p.poll(); // baseline
  assertEq(detections(h).length, 0, "linux: baseline silent");
  assert(h.p.seenSize() >= 2, "linux: baseline seeded from the query log");

  // Append a DGA lookup to the log tail.
  h.files[LOG] = base + "query[A] xkwqzvbnmlprst.net from 10.0.0.5\n";
  h.p.poll();
  const det = detections(h);
  assertEq(det.length, 1, "linux: one event for the new DGA lookup");
  assertEq(det[0].metadata.techniqueId, "T1568.002", "linux: DGA event T1568.002");
  assertEq(det[0].source, "dns", "linux: event source dns");
}

// ── Linux subdomain-cardinality tunneling ─────────────────────────────────────
section("Linux subdomain-cardinality -> tunneling / exfil");
{
  const LOG = "/var/log/dnsmasq.log";
  const h = makeDns({ platform: "linux", queryLogPath: LOG, files: { [LOG]: "query[A] www.example.com from 10.0.0.5\n" } });
  h.p.start();
  h.p.poll(); // baseline (one benign domain)

  // A burst of 40 distinct TUNNEL-SHAPED subdomains (20-char alpha labels) under
  // one parent. These pass the tunnel-shape gate (len >= 20) but are NOT
  // hex/base32/>=40, so the per-label tunneling rules DON'T fire — the
  // cardinality signal is exercised in isolation.
  const base = "qwertyuiopasdfghjkl"; // 19 distinct-ish chars
  const lines: string[] = [];
  for (let i = 0; i < 40; i++) lines.push(`query[A] ${base}${i}.exfil.example from 10.0.0.5`);
  h.files[LOG] = lines.join("\n") + "\n";
  h.p.poll();
  const det = detections(h);
  assert(det.length >= 1, "cardinality: at least one tunneling event emitted once cardinality crosses the threshold");
  const tunnel = det.find((e) => e.metadata.techniqueId === "T1048.003" &&
    (e.metadata.reasons || []).some((r: string) => /subdomain-cardinality/.test(r)));
  assert(!!tunnel, "cardinality: a T1048.003 exfil event with the cardinality reason is present");
  assertEq(h.p.subdomainCounts()["exfil.example"], 40, "cardinality: 40 distinct tunnel-shaped subdomains tracked under the parent");
}

// ── Ordinary high-fanout CDN subdomains must NOT trip exfil (false-positive fix) ─
section("Linux subdomain-cardinality — no false positive on ordinary CDN fan-out");
{
  const LOG = "/var/log/dnsmasq.log";
  const h = makeDns({ platform: "linux", queryLogPath: LOG, files: { [LOG]: "query[A] www.example.com from 10.0.0.5\n" } });
  h.p.start();
  h.p.poll(); // baseline
  // 60 distinct SHORT subdomains (CDN shape, e.g. rr1---sn-...) under one parent.
  const lines: string[] = [];
  for (let i = 0; i < 60; i++) lines.push(`query[A] rr${i}.cdnedge.example from 10.0.0.5`);
  h.files[LOG] = lines.join("\n") + "\n";
  h.p.poll();
  const det = detections(h);
  assert(!det.some((e) => e.metadata.techniqueId === "T1048.003"),
    "cdn-fanout: ordinary short subdomains do NOT raise a T1048.003 exfil event");
  assertEq(h.p.subdomainCounts()["cdnedge.example"] || 0, 0,
    "cdn-fanout: short subdomains are not counted toward cardinality");
}

// ── macOS best-effort ─────────────────────────────────────────────────────────
section("macOS dscacheutil best-effort");
{
  const h = makeDns({ platform: "darwin", exec: { "dscacheutil": "name: www.google.com" } });
  h.p.start();
  assert(h.logs.some((l) => /dscacheutil/.test(l)), "macos: start logs the dscacheutil source");
  h.p.poll(); // baseline
  assertEq(detections(h).length, 0, "macos: baseline silent");
  h.execMap["dscacheutil"] = "name: www.google.com\nname: xkwqzvbnmlprst.net";
  h.p.poll();
  assertEq(detections(h).length, 1, "macos: one event for the new suspicious host");
  assertEq(detections(h)[0].metadata.techniqueId, "T1568.002", "macos: DGA -> T1568.002");
}

// ── Rate limiting ─────────────────────────────────────────────────────────────
section("Rate limiting");
{
  const LOG = "/var/log/dnsmasq.log";
  const h = makeDns({ platform: "linux", queryLogPath: LOG, maxEventsPerSec: 2, files: { [LOG]: "query[A] www.example.com from 10.0.0.5\n" } });
  h.p.start();
  h.p.poll(); // baseline
  // Six DGA-looking domains in one poll -> only 2 emit, the rest are summarized.
  const dgaHosts = ["xkwqzvbnmlprst", "zzxqvbnmlkjhgf", "qwrtplkjhgfdsz", "mnbvcxzlkjhgfd", "plkjhgfdszxcvb", "wqrtzxcvbnmlkj"];
  h.files[LOG] = dgaHosts.map((d) => `query[A] ${d}.net from 10.0.0.5`).join("\n") + "\n";
  h.p.poll();
  assertEq(detections(h).length, 2, "rate-limit: at most 2 detection events/sec");
  assert(dropSummaries(h).length >= 1, "rate-limit: a drop-count summary is emitted");
  assertEq(dropSummaries(h)[0].source, "dns", "rate-limit: drop summary source dns");
  assertEq(dropSummaries(h)[0].category, "dns", "rate-limit: drop summary category dns");
}

// ── Bounded seen-set eviction ─────────────────────────────────────────────────
section("Bounded seen-set eviction");
{
  const base = "    Record Name . . . . . : a.example.com\n    Record Name . . . . . : b.example.com\n    Record Name . . . . . : c.example.com";
  const h = makeDns({ platform: "win32", seenCap: 2, exec: { "displaydns": base } });
  h.p.start();
  h.p.poll(); // seeds 3 domains but cap is 2 -> oldest evicted down to 2
  assert(h.p.seenSize() <= 2, "seen-cap: seen-set bounded to the cap");
}

// ── No pre-detection dependency + event shape ─────────────────────────────────
section("No evalProcess / pre-detection feed");
{
  const events: any[] = [];
  const p = createDnsMon({
    platform: "win32",
    now: () => 1_800_000_000_000,
    emit: (ev: any) => events.push(ev),
    exec: (cmd: string) => (cmd.includes("displaydns") ? "    Record Name . . . . . : www.google.com" : ""),
  });
  p.start();
  p.poll(); // baseline
  assert(!events.some((e) => e.source === "pre-detection"), "no-predetect: never emits pre-detection events");
  assert(events.every((e) => e.source === undefined || e.source === "dns"), "no-predetect: only dns-source events");
}

// ── Resilience ────────────────────────────────────────────────────────────────
section("Resilience — throwing / empty exec + garbage isolated");
{
  // Empty exec (Windows, no cache) never throws and emits nothing.
  const h = makeDns({ platform: "win32" });
  let threw = false;
  try {
    h.p.start();
    h.p.poll(); // baseline (empty)
    h.p.poll(); // diff (empty)
    h.p.enumerate();
    h.p.stop();
  } catch { threw = true; }
  assert(!threw, "resilience: empty exec never throws out of poll()/enumerate()");
  assertEq(detections(h).length, 0, "resilience: no spurious detections");
  assertEq(h.p.seenSize(), 0, "resilience: stop() clears the seen-set");
  assertEq(h.p.isSeeded(), false, "resilience: stop() clears the seeded flag");

  // A throwing exec is caught.
  const events: any[] = [];
  const bad = createDnsMon({
    platform: "win32",
    emit: (ev: any) => events.push(ev),
    log: () => {},
    exec: () => { throw new Error("exec blew up"); },
  });
  let threw2 = false;
  try { bad.start(); bad.poll(); bad.poll(); } catch { threw2 = true; }
  assert(!threw2, "resilience: a throwing exec is isolated");

  // Unknown platform -> no source, no throw.
  const other = makeDns({ platform: "freebsd" });
  other.p.start();
  other.p.poll();
  assertEq(other.p.enumerate(), null, "resilience: unknown platform -> enumerate() null");
  assertEq(detections(other).length, 0, "resilience: unknown platform emits nothing");

  // Garbage inputs to the pure functions never throw.
  let threw3 = false;
  try {
    shannonEntropy(null as any);
    normalizeDomain(null as any);
    registrableDomain(undefined as any);
    scoreDga(null as any);
    detectTunneling(undefined as any);
    classifyDomain(null as any, {});
    matchesBlocklist(null as any, null as any);
    parseDisplayDns(null as any);
    parseDnsmasqLog(undefined as any);
    parseDsCacheHosts(null as any);
  } catch { threw3 = true; }
  assert(!threw3, "resilience: pure functions tolerate null/garbage");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${"═".repeat(60)}`);
console.log(`DNS-monitor tests: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  ❌ ${f}`);
  process.exit(1);
}
console.log("All DNS-monitor tests passed ✅");
